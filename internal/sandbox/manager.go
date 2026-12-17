//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
)

// =============================================================================
// Types & constructors
// =============================================================================

// Manager implements `transport.SandboxHook` for Linux `stdio` upstreams,
// wiring Bubblewrap (`bwrap`) seccomp-BPF pipes, Landlock VFS + rlimit shim
// execution, and `--unshare-net` UDS [EgressProxy] instances.
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewManager] and attached
// to `transport.StdioTransport` via `SetSandboxHook`. Safe for concurrent use
// and nil-receiver calls on [Manager.SetShimExecutable] and
// [Manager.PrepareCommand].
type Manager struct {
	auditLog *audit.Logger

	mu      sync.RWMutex
	shimExe string
}

// NewManager returns a [Manager] that records denied egress attempts to
// auditLog and uses the current executable (`os.Executable`) as the in-sandbox
// shim binary mounted at [ContainerShimPath].
//
// Called by `internal/daemon.New` at startup.
func NewManager(auditLog *audit.Logger) *Manager {
	exe, _ := os.Executable()
	return &Manager{
		auditLog: auditLog,
		shimExe:  exe,
	}
}

// SetShimExecutable overrides the host binary bind-mounted at
// [ContainerShimPath] inside `bwrap`.
//
// Primarily used by tests (where the compiled test binary handles
// `__sandbox-exec` in `TestMain`) instead of the `outpost` CLI binary.
func (m *Manager) SetShimExecutable(exe string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.shimExe = exe
	m.mu.Unlock()
}

// =============================================================================
// Command preparation
// =============================================================================

// PrepareCommand constructs additional `bwrap` flags, inherited pipe files,
// environment overrides, an optional command wrapper (`/.outpost-exec
// __sandbox-exec ... --`), and an idempotent LIFO cleanup callback for
// starting a sandboxed `stdio` upstream.
//
// Implements `transport.SandboxHook` and is called by `StdioTransport.Start` in
// `internal/transport` before spawning `bwrap`. Fails closed if Landlock,
// egress proxying, or resource limits are requested while `shimExe` is empty.
// Callers must invoke cleanup if `bwrap` startup fails or when the upstream
// transport closes.
func (m *Manager) PrepareCommand(upstream string, cfg config.UpstreamConfig) (
	extraBwrapArgs []string,
	extraFiles []*os.File,
	envOverrides map[string]string,
	wrapCmd func(cmd string, args []string) (string, []string),
	cleanup func(),
	err error,
) {
	if m == nil {
		return nil, nil, nil, nil, nil, errors.New("sandbox manager is nil")
	}

	m.mu.RLock()
	shimExe := m.shimExe
	m.mu.RUnlock()

	var cleanups []func()
	var cleanOnce sync.Once
	cleanup = func() {
		cleanOnce.Do(func() {
			for i := len(cleanups) - 1; i >= 0; i-- {
				cleanups[i]()
			}
		})
	}

	// Attach seccomp-BPF filter via ExtraFiles fd (3 + len(extraFiles)).
	if config.BoolVal(cfg.Sandbox.Seccomp, true) {
		seccompFile, sErr := NewSeccompPipe()
		if sErr != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("build seccomp bpf: %w", sErr)
		}
		seccompFD := strconv.Itoa(3 + len(extraFiles))
		extraFiles = append(extraFiles, seccompFile)
		extraBwrapArgs = append(extraBwrapArgs, "--seccomp", seccompFD)
	}

	// Start UDS egress proxy when network + allowed_domains are set.
	hasEgressProxy := false
	if cfg.Sandbox.Network && len(cfg.Sandbox.AllowedDomains) > 0 {
		ep, pErr := StartEgressProxy(
			upstream, cfg.Sandbox.AllowedDomains, cfg.AllowLoopback, m.auditLog,
		)
		if pErr != nil {
			for _, f := range extraFiles {
				_ = f.Close()
			}
			return nil, nil, nil, nil, nil, fmt.Errorf("start egress proxy: %w", pErr)
		}
		cleanups = append(cleanups, func() { _ = ep.Close() })
		extraBwrapArgs = append(
			extraBwrapArgs, "--ro-bind", ep.SocketPath(), ContainerEgressSockPath,
		)
		hasEgressProxy = true
	}

	useLandlock := config.BoolVal(cfg.Sandbox.Landlock, true) && LandlockABIVersion() > 0
	hasLimits := cfg.Sandbox.MemoryMaxMB > 0 || cfg.Sandbox.MaxOpenFiles > 0
	needsShim := useLandlock || hasEgressProxy || hasLimits
	hasShimExe := strings.TrimSpace(shimExe) != ""

	if needsShim && !hasShimExe {
		for _, f := range extraFiles {
			_ = f.Close()
		}
		cleanup()
		return nil, nil, nil, nil, nil, errors.New("sandbox shim executable path unavailable")
	}

	if hasShimExe {
		extraBwrapArgs = append(extraBwrapArgs, "--ro-bind", shimExe, ContainerShimPath)
		shimFlags := buildShimFlags(cfg, useLandlock, hasEgressProxy)
		wrapCmd = func(cmd string, args []string) (string, []string) {
			outArgs := make([]string, 0, len(shimFlags)+1+len(args))
			outArgs = append(outArgs, shimFlags...)
			outArgs = append(outArgs, cmd)
			outArgs = append(outArgs, args...)
			return ContainerShimPath, outArgs
		}
	}

	return extraBwrapArgs, extraFiles, envOverrides, wrapCmd, cleanup, nil
}

// buildShimFlags constructs the `__sandbox-exec` flags passed to [RunShim].
func buildShimFlags(
	cfg config.UpstreamConfig,
	useLandlock bool,
	hasEgressProxy bool,
) []string {
	shimFlags := []string{"__sandbox-exec"}
	if useLandlock {
		shimFlags = append(shimFlags, "--landlock")
		for _, ro := range cfg.Sandbox.ROBinds {
			expanded := config.ExpandPath(strings.TrimSpace(ro))
			if expanded == "" {
				continue
			}
			if _, stErr := os.Stat(expanded); stErr == nil {
				shimFlags = append(shimFlags, "--ro", expanded)
			}
		}
		for _, rw := range cfg.Sandbox.RWBinds {
			expanded := config.ExpandPath(strings.TrimSpace(rw))
			if expanded == "" {
				continue
			}
			shimFlags = append(shimFlags, "--rw", expanded)
		}
	}
	if hasEgressProxy {
		shimFlags = append(shimFlags, "--egress-sock", ContainerEgressSockPath)
	}
	if cfg.Sandbox.MemoryMaxMB > 0 {
		shimFlags = append(shimFlags, "--mem-mb", strconv.Itoa(cfg.Sandbox.MemoryMaxMB))
	}
	if cfg.Sandbox.MaxOpenFiles > 0 {
		shimFlags = append(shimFlags, "--max-files", strconv.Itoa(cfg.Sandbox.MaxOpenFiles))
	}
	return append(shimFlags, "--")
}
