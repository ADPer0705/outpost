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
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// =============================================================================
// Entrypoint & flags
// =============================================================================

// stringListFlag accumulates repeatable string flags (such as `--ro`/`--rw`).
type stringListFlag []string

// String returns the comma-joined flag values to satisfy [flag.Value].
func (s *stringListFlag) String() string { return strings.Join(*s, ",") }

// Set appends v to the accumulated flag list to satisfy [flag.Value].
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
	defer runtime.UnlockOSThread()
	fs := flag.NewFlagSet("__sandbox-exec", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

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
		return errors.New("missing target command after --")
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

	// Enforce Landlock before spawning or execing target MCP binary.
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

// =============================================================================
// Limits & bridge
// =============================================================================

// applyRlimit sets soft and hard resource limits clamped to the hard ceiling.
func applyRlimit(resource int, limit uint64) error {
	var cur unix.Rlimit
	if err := unix.Getrlimit(resource, &cur); err == nil {
		if cur.Max != unix.RLIM_INFINITY && limit > cur.Max {
			limit = cur.Max
		}
	}
	return unix.Setrlimit(resource, &unix.Rlimit{Cur: limit, Max: limit})
}

// runWithLocalEgressBridge spawns targetCmd behind an ephemeral loopback HTTP
// proxy that relays traffic over egressSock, forwarding SIGINT and SIGTERM.
func runWithLocalEgressBridge(
	egressSock, targetCmd string,
	targetArgs []string,
) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen loopback bridge: %w", err)
	}
	defer ln.Close()

	proxyURL := "http://" + ln.Addr().String()
	sem := make(chan struct{}, egressMaxConns)
	go acceptBridgeConns(ln, egressSock, sem)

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

// acceptBridgeConns accepts bridge connections up to egressMaxConns and
// relays each stream to the host-side egressSock Unix domain socket.
func acceptBridgeConns(ln net.Listener, egressSock string, sem chan struct{}) {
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
			relayBridgeStreams(client, up)
		}(c)
	}
}

// relayBridgeStreams copies bytes bidirectionally between client and up,
// half-closing each write direction on EOF.
func relayBridgeStreams(client, up net.Conn) {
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
}

// buildBridgeEnv replaces proxy and no-proxy environment variables in base with
// both uppercase and lowercase entries pointing at proxyURL.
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
