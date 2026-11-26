//go:build linux

package sandbox

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"golang.org/x/sys/unix"
)

const (
	ContainerShimPath       = "/.outpost-exec"
	ContainerEgressSockPath = "/.outpost-egress.sock"
)

// Manager implements transport.SandboxHook for Linux bwrap + seccomp + Landlock +
// domain-allowlisted netns UDS egress proxies.
type Manager struct {
	auditLog *audit.Logger
	shimExe  string
}

func NewManager(auditLog *audit.Logger) *Manager {
	exe, _ := os.Executable()
	return &Manager{
		auditLog: auditLog,
		shimExe:  exe,
	}
}

// SetShimExecutable overrides the binary mounted at /.outpost-exec inside bwrap (used in tests).
func (m *Manager) SetShimExecutable(exe string) {
	m.shimExe = exe
}

func (m *Manager) PrepareCommand(upstream string, cfg config.UpstreamConfig) (
	extraBwrapArgs []string,
	extraFiles []*os.File,
	envOverrides map[string]string,
	wrapCmd func(cmd string, args []string) (string, []string),
	cleanup func(),
	err error,
) {
	var cleanups []func()
	cleanup = func() {
		for _, fn := range cleanups {
			fn()
		}
	}

	// 1. Attach seccomp-bpf filter via fd 3
	if config.BoolVal(cfg.Sandbox.Seccomp, true) {
		seccompFile, sErr := NewSeccompPipe()
		if sErr != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("build seccomp bpf: %w", sErr)
		}
		extraFiles = append(extraFiles, seccompFile)
		extraBwrapArgs = append(extraBwrapArgs, "--seccomp", "3")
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

	if m.shimExe != "" && (useLandlock || hasEgressProxy || hasLimits) {
		extraBwrapArgs = append(extraBwrapArgs, "--ro-bind", m.shimExe, ContainerShimPath)

		var shimFlags []string
		shimFlags = append(shimFlags, "__sandbox-exec")
		if useLandlock {
			shimFlags = append(shimFlags, "--landlock")
			for _, ro := range cfg.Sandbox.ROBinds {
				expanded := config.ExpandPath(ro)
				if _, stErr := os.Stat(expanded); stErr == nil {
					shimFlags = append(shimFlags, "--ro", expanded)
				}
			}
			for _, rw := range cfg.Sandbox.RWBinds {
				shimFlags = append(shimFlags, "--rw", config.ExpandPath(rw))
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

// RunShim is the in-sandbox entrypoint executed as `/.outpost-exec __sandbox-exec ...`.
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
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	if maxFiles > 0 {
		lim := uint64(maxFiles)
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: lim, Max: lim})
	}
	if memMB > 0 {
		bytesLim := uint64(memMB) * 1024 * 1024
		_ = unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: bytesLim, Max: bytesLim})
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

func runWithLocalEgressBridge(egressSock, targetCmd string, targetArgs []string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen loopback bridge: %w", err)
	}
	defer ln.Close()

	proxyURL := "http://" + ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.Dial("unix", egressSock)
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
	env := os.Environ()
	env = append(env,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"ALL_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
	)
	cmd.Env = env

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
