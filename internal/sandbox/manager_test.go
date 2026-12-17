//go:build linux

package sandbox

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/transport"
)

func TestManager_PrepareCommandAndCleanup(t *testing.T) {
	var nilMgr *Manager
	nilMgr.SetShimExecutable("/bin/true")
	if _, _, _, _, _, err := nilMgr.PrepareCommand("u", config.UpstreamConfig{}); err == nil {
		t.Fatal("expected error from nil Manager.PrepareCommand")
	}

	// Fail closed when shimExe is empty and limits/egress require the shim.
	mgr := NewManager(nil)
	mgr.SetShimExecutable("")
	_, _, _, _, _, err := mgr.PrepareCommand("u-fail", config.UpstreamConfig{
		Sandbox: config.SandboxConfig{
			Enabled:        true,
			Network:        true,
			AllowedDomains: []string{"example.com"},
			MemoryMaxMB:    64,
			Seccomp:        new(true),
			Landlock:       new(false),
		},
	})
	if err == nil || !strings.Contains(err.Error(), "shim executable") {
		t.Fatalf("expected missing shim error, got %v", err)
	}

	// Valid PrepareCommand trims paths, sets rlimit flags, and cleans up once.
	roDir := t.TempDir()
	rwDir := t.TempDir()
	mgr.SetShimExecutable("/bin/true")
	upCfg := config.UpstreamConfig{
		AllowLoopback: true,
		Sandbox: config.SandboxConfig{
			Enabled:        true,
			ROBinds:        []string{"  " + roDir + "  ", filepath.Join(roDir, "missing"), ""},
			RWBinds:        []string{"  " + rwDir + "  ", ""},
			Network:        true,
			AllowedDomains: []string{"127.0.0.1"},
			MemoryMaxMB:    128,
			MaxOpenFiles:   256,
			Seccomp:        new(true),
			Landlock:       new(true),
		},
	}
	extraArgs, extraFiles, _, wrapCmd, cleanup, err := mgr.PrepareCommand("u-ok", upCfg)
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	for _, f := range extraFiles {
		_ = f.Close()
	}

	if len(extraFiles) != 1 || len(extraArgs) < 2 ||
		extraArgs[0] != "--seccomp" || extraArgs[1] != "3" {
		t.Fatalf("unexpected seccomp args/files: args=%v files=%d", extraArgs, len(extraFiles))
	}
	if wrapCmd == nil {
		t.Fatal("expected non-nil wrapCmd when shimExe is configured")
	}
	wBin, wArgs := wrapCmd("/bin/echo", []string{"hi"})
	if wBin != ContainerShimPath || wArgs[0] != "__sandbox-exec" {
		t.Fatalf("unexpected wrapCmd output: bin=%q args=%v", wBin, wArgs)
	}
	if !slices.Contains(wArgs, rwDir) || !slices.Contains(wArgs, "--mem-mb") ||
		!slices.Contains(wArgs, "--max-files") || !slices.Contains(wArgs, "--egress-sock") {
		t.Fatalf("shim flags missing expected trimmed/limit options: %v", wArgs)
	}
	if LandlockABIVersion() > 0 && !slices.Contains(wArgs, roDir) {
		t.Fatalf("shim flags missing trimmed roDir %q: %v", roDir, wArgs)
	}

	// Double cleanup must remain idempotent.
	cleanup()
	cleanup()
}

func TestKernelSandboxSeccompLandlockAndEgressProxy(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	probeCmd := exec.Command(
		"bwrap", "--ro-bind", "/", "/", "--unshare-pid", "--die-with-parent", "true",
	)
	if err := probeCmd.Run(); err != nil {
		t.Skipf("bwrap user namespaces unavailable: %v", err)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed for sandbox probe")
	}

	rwDir := t.TempDir()
	roDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(roDir, "data.txt"), []byte("readonly"), 0o644)

	allowedSrv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redir" {
				http.Redirect(w, r, "http://evil.example.com/pwn", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("ALLOWED_OK"))
		},
	))
	defer allowedSrv.Close()
	parsedAllowed, _ := url.Parse(allowedSrv.URL)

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
libc = ctypes.CDLL("libc.so.6", use_errno=True)
ret = libc.ptrace(0, 0, 0, 0)
res["ptrace_errno"] = ctypes.get_errno() if ret != 0 else 0

ret_sock = libc.socket(17, 3, 0)
res["af_packet_errno"] = ctypes.get_errno() if ret_sock < 0 else 0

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

try:
    open("/dev/null", "w").write("discard")
    res["dev_null_trunc"] = "ok"
except Exception as e:
    res["dev_null_trunc"] = str(e)

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect(("169.254.169.254", 80))
    res["direct_meta"] = "connected"
except Exception as e:
    res["direct_meta"] = type(e).__name__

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

try:
    urllib.request.urlopen(sys.argv[2] + "/redir", timeout=2).read()
    res["redir_follow"] = "allowed"
except urllib.error.HTTPError as e:
    res["redir_follow"] = e.code
except Exception as e:
    res["redir_follow"] = str(e)

print(json.dumps(res))
`, rwDir, allowedSrv.URL},
		Sandbox: config.SandboxConfig{
			Enabled:        true,
			ROBinds:        []string{"/usr", "/lib", "/lib64", "/bin", "/etc", roDir},
			RWBinds:        []string{rwDir},
			Network:        true,
			AllowedDomains: []string{parsedAllowed.Hostname()},
			Seccomp:        new(true),
			Landlock:       new(true),
		},
	}

	st := transport.NewStdioTransport("probe", uCfg, map[string]string{
		"CANARY_ENV": "secret_xyz",
		"HTTP_PROXY": "http://127.0.0.1:1",
		"NO_PROXY":   "*",
	})
	st.SetSandboxHook(mgr)
	if err := st.Start(t.Context()); err != nil {
		t.Fatalf("StdioTransport.Start: %v", err)
	}
	defer st.Close()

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

	for _, want := range []string{
		`"ptrace_errno": 1`,
		`"af_packet_errno": 1`,
		`"home_write": "PermissionError"`,
		`"rw_write": "ok"`,
		`"dev_null_trunc": "ok"`,
		`"direct_meta": "OSError"`,
		`"allowed_proxy": "ALLOWED_OK"`,
		`"evil_proxy": 403`,
		`"redir_follow": 403`,
	} {
		compact := strings.ReplaceAll(want, ": ", ":")
		if !strings.Contains(out, want) && !strings.Contains(out, compact) {
			t.Fatalf("missing %s in kernel probe output: %s", want, out)
		}
	}
}
