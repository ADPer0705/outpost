//go:build linux

package sandbox

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestMain dispatches internal helper subcommands when the compiled test
// binary is invoked inside `bwrap` (`__sandbox-exec`) or isolated child
// probes (`__test-landlock`, `__test-bridge-client`).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__sandbox-exec":
			if err := RunShim(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "shim error: %v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "__test-landlock":
			if len(os.Args) != 4 {
				os.Exit(2)
			}
			if err := runLandlockProbe(os.Args[2], os.Args[3]); err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "__test-bridge-client":
			if err := runBridgeProbeClient(); err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func runBridgeProbeClient() error {
	proxyURL := os.Getenv("HTTP_PROXY")
	if proxyURL == "" || os.Getenv("NO_PROXY") != "" {
		return fmt.Errorf(
			"unexpected proxy env HTTP_PROXY=%q NO_PROXY=%q",
			proxyURL, os.Getenv("NO_PROXY"),
		)
	}
	addr := strings.TrimPrefix(proxyURL, "http://")
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := io.WriteString(c, "bridge-ping"); err != nil {
		return err
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != "bridge-pong" {
		return fmt.Errorf("unexpected reply %q", string(buf))
	}
	return nil
}

func TestBuildBridgeEnv(t *testing.T) {
	env := buildBridgeEnv([]string{
		"PATH=/usr/bin",
		"HTTP_PROXY=http://bad:1",
		"http_proxy=http://bad:2",
		"HTTPS_PROXY=http://bad:3",
		"ALL_PROXY=socks5://bad:4",
		"NO_PROXY=*",
		"no_proxy=localhost",
		"KEEP_ME=ok",
	}, "http://127.0.0.1:4321")
	joined := strings.Join(env, "\n")
	for _, bad := range []string{"bad:1", "bad:2", "bad:3", "bad:4", "NO_PROXY", "no_proxy"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("bridge env retained conflicting proxy var %q:\n%s", bad, joined)
		}
	}
	for _, want := range []string{
		"PATH=/usr/bin",
		"KEEP_ME=ok",
		"HTTP_PROXY=http://127.0.0.1:4321",
		"HTTPS_PROXY=http://127.0.0.1:4321",
		"ALL_PROXY=http://127.0.0.1:4321",
		"http_proxy=http://127.0.0.1:4321",
		"https_proxy=http://127.0.0.1:4321",
		"all_proxy=http://127.0.0.1:4321",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("bridge env missing %q:\n%s", want, joined)
		}
	}
}

func TestRunShimErrorsAndApplyRlimit(t *testing.T) {
	err := RunShim([]string{"--"})
	if err == nil || !strings.Contains(err.Error(), "missing target") {
		t.Fatalf("expected missing target error, got %v", err)
	}
	if err := RunShim([]string{"--unknown-flag", "--", "/bin/true"}); err == nil {
		t.Fatal("expected flag parse error for unknown flag")
	}

	var orig unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatalf("Getrlimit: %v", err)
	}
	defer func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &orig) }()

	// Request above hard Max when bounded; verify clamping succeeds.
	if orig.Max != unix.RLIM_INFINITY {
		if err := applyRlimit(unix.RLIMIT_NOFILE, orig.Max+128); err != nil {
			t.Fatalf("applyRlimit clamping failed: %v", err)
		}
	}
}

func TestRunWithLocalEgressBridge(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "mock-egress.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 11)
				if _, rErr := io.ReadFull(conn, buf); rErr == nil && string(buf) == "bridge-ping" {
					_, _ = io.WriteString(conn, "bridge-pong")
				}
			}(c)
		}
	}()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("NO_PROXY", "*")
	err = runWithLocalEgressBridge(sockPath, exe, []string{"__test-bridge-client"})
	if err != nil {
		t.Fatalf("runWithLocalEgressBridge: %v", err)
	}
}
