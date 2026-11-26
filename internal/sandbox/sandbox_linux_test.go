//go:build linux

package sandbox

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/transport"
)

// TestMain intercepts `/.outpost-exec __sandbox-exec ...` when this test binary
// is bind-mounted inside bwrap during Linux kernel sandbox integration tests.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__sandbox-exec" {
		if err := RunShim(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "shim error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestKernelSandboxSeccompLandlockAndEgressProxy(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	// Verify user namespaces work on this runner
	if err := exec.Command("bwrap", "--ro-bind", "/", "/", "--unshare-pid", "--die-with-parent", "true").Run(); err != nil {
		t.Skipf("bwrap user namespaces unavailable: %v", err)
	}

	rwDir := t.TempDir()
	roDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(roDir, "data.txt"), []byte("readonly"), 0o644)

	// Start local HTTP server representing an allowed external service.
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ALLOWED_OK"))
	}))
	defer allowedSrv.Close()
	parsedAllowed, _ := url.Parse(allowedSrv.URL)

	// Test binary acts as the `/.outpost-exec` shim!
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	mgr := NewManager(nil)
	mgr.SetShimExecutable(selfExe)

	uCfg := config.UpstreamConfig{
		Transport:     "stdio",
		AllowLoopback: true,
		Command:       "python3",
		Args: []string{"-c", `
import ctypes, json, os, socket, sys, urllib.request, urllib.error

res = {}

# 1. seccomp check: ptrace(PTRACE_TRACEME, 0, 0, 0) must fail with EPERM (1)
libc = ctypes.CDLL("libc.so.6", use_errno=True)
ret = libc.ptrace(0, 0, 0, 0)
res["ptrace_errno"] = ctypes.get_errno() if ret != 0 else 0

# 2. Landlock / mount check: write outside rw_binds (/home/pwn) must fail; inside rwDir must succeed
try:
    open("/home/pwn", "w").write("x")
    res["home_write"] = "ok"
except Exception as e:
    res["home_write"] = type(e).__name__

try:
    open(sys.argv[1] + "/ok.txt", "w").write("ok")
    res["rw_write"] = "ok"
except Exception as e:
    res["rw_write"] = str(e)

# 3. Direct TCP to 169.254.169.254:80 must fail inside --unshare-net
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect(("169.254.169.254", 80))
    res["direct_meta"] = "connected"
except Exception as e:
    res["direct_meta"] = type(e).__name__

# 4. Egress proxy allows configured domain and blocks evil.example.com (403)
try:
    res["allowed_proxy"] = urllib.request.urlopen(sys.argv[2], timeout=2).read().decode()
except Exception as e:
    res["allowed_proxy"] = str(e)

try:
    urllib.request.urlopen("http://evil.example.com/", timeout=2).read()
    res["evil_proxy"] = "allowed"
except urllib.error.HTTPError as e:
    res["evil_proxy"] = e.code
except Exception as e:
    res["evil_proxy"] = str(e)

print(json.dumps(res))
`, rwDir, allowedSrv.URL},
		Sandbox: config.SandboxConfig{
			Enabled:        true,
			ROBinds:        []string{"/usr", "/lib", "/lib64", "/bin", "/etc", roDir},
			RWBinds:        []string{rwDir},
			Network:        true,
			AllowedDomains: []string{parsedAllowed.Hostname()},
			Seccomp:        config.BoolPtr(true),
			Landlock:       config.BoolPtr(true),
		},
	}

	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed for sandbox probe")
	}

	st := transport.NewStdioTransport("probe", uCfg, map[string]string{"CANARY_ENV": "secret_xyz"})
	st.SetSandboxHook(mgr)
	if err := st.Start(t.Context()); err != nil {
		t.Fatalf("StdioTransport.Start: %v", err)
	}
	defer st.Close()

	// Verify host /proc/<pid>/cmdline contains zero secrets
	cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", st.PID()))
	if strings.Contains(string(cmdline), "secret_xyz") {
		t.Fatalf("secret leaked in /proc/%d/cmdline: %q", st.PID(), string(cmdline))
	}

	line, ok := <-st.Receive()
	if !ok {
		t.Fatalf("sandbox probe exited without output (stderr=%s)", st.LastStderr())
	}

	out := string(line)
	t.Logf("kernel sandbox probe result: %s", out)

	if !strings.Contains(out, `"ptrace_errno": 1`) && !strings.Contains(out, `"ptrace_errno":1`) {
		t.Fatalf("expected seccomp to return EPERM(1) on ptrace, got %s", out)
	}
	if !strings.Contains(out, `"home_write": "PermissionError"`) && !strings.Contains(out, `"home_write":"PermissionError"`) {
		t.Fatalf("expected Landlock PermissionError writing /home/pwn, got %s", out)
	}
	if !strings.Contains(out, `"rw_write": "ok"`) && !strings.Contains(out, `"rw_write":"ok"`) {
		t.Fatalf("expected write inside rw_binds to succeed, got %s", out)
	}
	if !strings.Contains(out, `"direct_meta": "OSError"`) && !strings.Contains(out, `"direct_meta":"OSError"`) {
		t.Fatalf("expected --unshare-net to block 169.254.169.254, got %s", out)
	}
	if !strings.Contains(out, `"allowed_proxy": "ALLOWED_OK"`) && !strings.Contains(out, `"allowed_proxy":"ALLOWED_OK"`) {
		t.Fatalf("expected allowlisted proxy request to succeed, got %s", out)
	}
	if !strings.Contains(out, `"evil_proxy": 403`) && !strings.Contains(out, `"evil_proxy":403`) {
		t.Fatalf("expected unallowlisted domain blocked with 403, got %s", out)
	}
	_ = io.Discard
}
