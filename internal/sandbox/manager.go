//go:build linux

package sandbox

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"golang.org/x/sys/unix"
)

const (
	// ContainerShimPath is the fixed read-only mount path inside `bwrap` for the
	// Outpost binary (`/.outpost-exec`) when [RunShim] is enabled.
	ContainerShimPath = "/.outpost-exec"
	// ContainerEgressSockPath is the fixed read-only mount path inside `bwrap`
	// for the host [EgressProxy] Unix domain socket.
	ContainerEgressSockPath = "/.outpost-egress.sock"
)

// Manager implements `transport.SandboxHook` for Linux `stdio` upstreams,
// wiring Bubblewrap (`bwrap`) seccomp-BPF pipes, Landlock VFS + rlimit shim
// execution, and `--unshare-net` UDS [EgressProxy] instances.
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewManager] and attached
// to `transport.StdioTransport` via `SetSandboxHook`. Safe for concurrent use
// and nil-receiver checks on [Manager.SetShimExecutable] and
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

// PrepareCommand constructs additional `bwrap` flags, inherited pipe files,
// environment overrides, an optional command wrapper (`/.outpost-exec
// __sandbox-exec ... --`), and an idempotent cleanup callback for starting a
// sandboxed `stdio` upstream.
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
	cleanup = func() {
		for _, fn := range cleanups {
			fn()
		}
	}

	// 1. Attach seccomp-bpf filter via next ExtraFiles fd (3 + len(extraFiles))
	if config.BoolVal(cfg.Sandbox.Seccomp, true) {
		seccompFile, sErr := NewSeccompPipe()
		if sErr != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("build seccomp bpf: %w", sErr)
		}
		seccompFD := strconv.Itoa(3 + len(extraFiles))
		extraFiles = append(extraFiles, seccompFile)
		extraBwrapArgs = append(extraBwrapArgs, "--seccomp", seccompFD)
	}

	// 2. Start UDS egress proxy when network + allowed_domains are set
	hasEgressProxy := false
	if cfg.Sandbox.Network && len(cfg.Sandbox.AllowedDomains) > 0 {
		ep, pErr := StartEgressProxy(upstream, cfg.Sandbox.AllowedDomains, cfg.AllowLoopback, m.auditLog)
		if pErr != nil {
			for _, f := range extraFiles {
				_ = f.Close()
			}
			return nil, nil, nil, nil, nil, fmt.Errorf("start egress proxy: %w", pErr)
		}
		cleanups = append(cleanups, func() { _ = ep.Close() })
		extraBwrapArgs = append(extraBwrapArgs, "--ro-bind", ep.SocketPath(), ContainerEgressSockPath)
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

		var shimFlags []string
		shimFlags = append(shimFlags, "__sandbox-exec")
		if useLandlock {
			shimFlags = append(shimFlags, "--landlock")
			for _, ro := range cfg.Sandbox.ROBinds {
				expanded := config.ExpandPath(ro)
				if expanded == "" {
					continue
				}
				if _, stErr := os.Stat(expanded); stErr == nil {
					shimFlags = append(shimFlags, "--ro", expanded)
				}
			}
			for _, rw := range cfg.Sandbox.RWBinds {
				expanded := config.ExpandPath(rw)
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
			shimFlags = append(shimFlags, "--mem-mb", fmt.Sprintf("%d", cfg.Sandbox.MemoryMaxMB))
		}
		if cfg.Sandbox.MaxOpenFiles > 0 {
			shimFlags = append(shimFlags, "--max-files", fmt.Sprintf("%d", cfg.Sandbox.MaxOpenFiles))
		}
		shimFlags = append(shimFlags, "--")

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

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// RunShim is the in-sandbox entrypoint executed inside `bwrap` as
// `/.outpost-exec __sandbox-exec [flags] -- <cmd> [args...]`.
//
// Called by `internal/cli` (`outpost __sandbox-exec`) and test `TestMain`
// harnesses. It disables core dumps (`RLIMIT_CORE=0`), enforces optional
// `--max-files` (`RLIMIT_NOFILE`) and `--mem-mb` (`RLIMIT_AS`) limits (clamped
// to any tighter hard limit), applies [ApplyLandlock] when `--landlock` is set,
// and either executes `<cmd>` via `syscall.Exec` or launches a local loopback
// TCP bridge to `--egress-sock` with proxy environment variables replaced.
func RunShim(args []string) error {
	runtime.LockOSThread()
	fs := flag.NewFlagSet("__sandbox-exec", flag.ContinueOnError)
	var (
		useLandlock bool
		roBinds     stringListFlag
		rwBinds     stringListFlag
		egressSock  string
		memMB       int
		maxFiles    int
	)
	fs.BoolVar(&useLandlock, "landlock", false, "")
	fs.Var(&roBinds, "ro", "")
	fs.Var(&rwBinds, "rw", "")
	fs.StringVar(&egressSock, "egress-sock", "", "")
	fs.IntVar(&memMB, "mem-mb", 0, "")
	fs.IntVar(&maxFiles, "max-files", 0, "")

	if err := fs.Parse(args); err != nil {
		return err
	}
	target := fs.Args()
	if len(target) == 0 {
		return fmt.Errorf("missing target command after --")
	}

	// Harden process limits (never dump core secrets).
	_ = applyRlimit(unix.RLIMIT_CORE, 0)
	if maxFiles > 0 {
		if err := applyRlimit(unix.RLIMIT_NOFILE, uint64(maxFiles)); err != nil {
			return fmt.Errorf("apply max-files rlimit: %w", err)
		}
	}
	if memMB > 0 {
		if uint64(memMB) > math.MaxUint64/(1024*1024) {
			return fmt.Errorf("mem-mb value %d overflows address space limit", memMB)
		}
		if err := applyRlimit(unix.RLIMIT_AS, uint64(memMB)*1024*1024); err != nil {
			return fmt.Errorf("apply mem-mb rlimit: %w", err)
		}
	}

	// Enforce Landlock before spawning/execing target MCP binary.
	if useLandlock {
		ro := append([]string{
			"/proc", "/dev", "/home", ContainerShimPath, ContainerEgressSockPath,
		}, roBinds...)
		rw := append([]string{"/tmp", "/dev/null"}, rwBinds...)
		if err := ApplyLandlock(ro, rw); err != nil {
			return fmt.Errorf("apply landlock: %w", err)
		}
	}

	if egressSock != "" {
		return runWithLocalEgressBridge(egressSock, target[0], target[1:])
	}

	binPath, err := exec.LookPath(target[0])
	if err != nil {
		return fmt.Errorf("lookup %q: %w", target[0], err)
	}
	return syscall.Exec(binPath, target, os.Environ())
}

func applyRlimit(resource int, limit uint64) error {
	var cur unix.Rlimit
	if err := unix.Getrlimit(resource, &cur); err == nil {
		if cur.Max != unix.RLIM_INFINITY && limit > cur.Max {
			limit = cur.Max
		}
	}
	return unix.Setrlimit(resource, &unix.Rlimit{Cur: limit, Max: limit})
}

func runWithLocalEgressBridge(egressSock, targetCmd string, targetArgs []string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen loopback bridge: %w", err)
	}
	defer ln.Close()

	proxyURL := "http://" + ln.Addr().String()
	sem := make(chan struct{}, egressMaxConns)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case sem <- struct{}{}:
			default:
				_ = c.Close()
				continue
			}
			go func(client net.Conn) {
				defer func() { <-sem }()
				defer client.Close()
				up, err := net.DialTimeout("unix", egressSock, 5*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, client)
					closeWrite(up)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(client, up)
					closeWrite(client)
				}()
				wg.Wait()
			}(c)
		}
	}()

	cmd := exec.Command(targetCmd, targetArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = buildBridgeEnv(os.Environ(), proxyURL)

	if err := cmd.Start(); err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	err = cmd.Wait()
	signal.Stop(sigCh)
	close(sigCh)
	return err
}

func buildBridgeEnv(base []string, proxyURL string) []string {
	out := make([]string, 0, len(base)+6)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			switch strings.ToUpper(k) {
			case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
				continue
			}
		}
		out = append(out, entry)
	}
	return append(out,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"ALL_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
		"all_proxy="+proxyURL,
	)
}
