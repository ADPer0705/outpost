//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/transport"
	"golang.org/x/sys/unix"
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

func evalSeccompBPF(t *testing.T, prog []byte, arch, nr uint32, arg0 uint64) uint32 {
	t.Helper()
	var insns []unix.SockFilter
	n := len(prog) / 8
	insns = make([]unix.SockFilter, n)
	if err := binary.Read(bytes.NewReader(prog), binary.LittleEndian, insns); err != nil {
		t.Fatalf("decode BPF: %v", err)
	}

	var acc uint32
	pc := 0
	for steps := 0; steps < 1024; steps++ {
		if pc < 0 || pc >= len(insns) {
			t.Fatalf("BPF pc out of bounds: %d", pc)
		}
		in := insns[pc]
		switch in.Code {
		case bpfLD | bpfW | bpfABS:
			switch in.K {
			case 0:
				acc = nr
			case 4:
				acc = arch
			case 16:
				acc = uint32(arg0)
			default:
				t.Fatalf("unexpected seccomp_data offset %d", in.K)
			}
			pc++
		case bpfJMP | bpfJEQ | bpfK:
			if acc == in.K {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfJMP | bpfJGE | bpfK:
			if acc >= in.K {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfRET | bpfK:
			return in.K
		default:
			t.Fatalf("unsupported BPF opcode %#x at pc=%d", in.Code, pc)
		}
	}
	t.Fatal("BPF evaluator exceeded step limit")
	return 0
}

func TestBuildSeccompBPF_EvaluatorAndPipe(t *testing.T) {
	prog, err := BuildSeccompBPF()
	if err != nil {
		t.Fatalf("BuildSeccompBPF: %v", err)
	}
	arch, err := expectedAuditArch()
	if err != nil {
		t.Fatalf("expectedAuditArch: %v", err)
	}

	if got := evalSeccompBPF(t, prog, 0xdeadbeef, uint32(unix.SYS_READ), 0); got != seccompRetKillProcess {
		t.Fatalf("wrong arch returned %#x, want KILL_PROCESS (%#x)", got, seccompRetKillProcess)
	}
	if runtime.GOARCH == "amd64" {
		x32Nr := uint32(unix.SYS_PTRACE) | x32SyscallBit
		if got := evalSeccompBPF(t, prog, arch, x32Nr, 0); got != seccompRetKillProcess {
			t.Fatalf("x32 syscall returned %#x, want KILL_PROCESS (%#x)", got, seccompRetKillProcess)
		}
	}

	wantEPERM := uint32(seccompRetErrno | uint32(unix.EPERM))
	for _, nr := range blockedSyscallNumbers() {
		if got := evalSeccompBPF(t, prog, arch, nr, 0); got != wantEPERM {
			t.Fatalf("blocked syscall %d returned %#x, want EPERM (%#x)", nr, got, wantEPERM)
		}
	}

	if got := evalSeccompBPF(t, prog, arch, uint32(unix.SYS_SOCKET), unix.AF_PACKET); got != wantEPERM {
		t.Fatalf("socket(AF_PACKET) returned %#x, want EPERM (%#x)", got, wantEPERM)
	}
	if got := evalSeccompBPF(t, prog, arch, uint32(unix.SYS_SOCKET), unix.AF_INET); got != seccompRetAllow {
		t.Fatalf("socket(AF_INET) returned %#x, want ALLOW (%#x)", got, seccompRetAllow)
	}
	if got := evalSeccompBPF(t, prog, arch, uint32(unix.SYS_SOCKET), unix.AF_UNIX); got != seccompRetAllow {
		t.Fatalf("socket(AF_UNIX) returned %#x, want ALLOW (%#x)", got, seccompRetAllow)
	}
	if got := evalSeccompBPF(t, prog, arch, uint32(unix.SYS_READ), 0); got != seccompRetAllow {
		t.Fatalf("SYS_READ returned %#x, want ALLOW (%#x)", got, seccompRetAllow)
	}

	pipeFile, err := NewSeccompPipe()
	if err != nil {
		t.Fatalf("NewSeccompPipe: %v", err)
	}
	defer pipeFile.Close()
	pipeBytes, err := io.ReadAll(pipeFile)
	if err != nil {
		t.Fatalf("ReadAll pipeFile: %v", err)
	}
	if !bytes.Equal(pipeBytes, prog) {
		t.Fatalf("NewSeccompPipe bytes (%d) != BuildSeccompBPF (%d)", len(pipeBytes), len(prog))
	}
}

func TestManager_PrepareCommandAndBridgeEnv(t *testing.T) {
	var nilMgr *Manager
	nilMgr.SetShimExecutable("/bin/true")
	if _, _, _, _, _, err := nilMgr.PrepareCommand("u", config.UpstreamConfig{}); err == nil {
		t.Fatal("expected error from nil Manager.PrepareCommand")
	}

	// Fail closed when shimExe is empty and limits/egress/Landlock require the shim,
	// cleaning up any started egress proxy and seccomp pipe.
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

	// Valid PrepareCommand emits --seccomp 3 and closes cleanly.
	mgr.SetShimExecutable("/bin/true")
	extraArgs, extraFiles, _, wrapCmd, cleanup, err := mgr.PrepareCommand("u-ok", config.UpstreamConfig{
		Sandbox: config.SandboxConfig{
			Enabled:  true,
			Seccomp:  new(true),
			Landlock: new(false),
		},
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer func() {
		for _, f := range extraFiles {
			_ = f.Close()
		}
		if cleanup != nil {
			cleanup()
		}
	}()
	if len(extraFiles) != 1 || len(extraArgs) < 2 || extraArgs[0] != "--seccomp" || extraArgs[1] != "3" {
		t.Fatalf("unexpected seccomp args/files: args=%v files=%d", extraArgs, len(extraFiles))
	}
	if wrapCmd == nil {
		t.Fatalf("expected non-nil wrapCmd when shimExe is configured")
	}
	wBin, wArgs := wrapCmd("/bin/echo", []string{"hi"})
	if wBin != ContainerShimPath || len(wArgs) < 4 || wArgs[0] != "__sandbox-exec" || wArgs[len(wArgs)-2] != "/bin/echo" {
		t.Fatalf("unexpected wrapCmd output: bin=%q args=%v", wBin, wArgs)
	}

	// buildBridgeEnv strips conflicting proxy/no-proxy vars and sets all 6 bridge vars.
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
	for _, forbidden := range []string{"bad:1", "bad:2", "bad:3", "bad:4", "NO_PROXY", "no_proxy"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("bridge env retained conflicting proxy var %q:\n%s", forbidden, joined)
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
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://evil.example.com/pwn", http.StatusFound)
			return
		}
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

# 1. seccomp check: ptrace(PTRACE_TRACEME, 0, 0, 0) and socket(AF_PACKET, SOCK_RAW, 0) must fail with EPERM (1)
libc = ctypes.CDLL("libc.so.6", use_errno=True)
ret = libc.ptrace(0, 0, 0, 0)
res["ptrace_errno"] = ctypes.get_errno() if ret != 0 else 0

ret_sock = libc.socket(17, 3, 0) # AF_PACKET=17, SOCK_RAW=3
res["af_packet_errno"] = ctypes.get_errno() if ret_sock < 0 else 0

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

# 4. Egress proxy allows configured domain, blocks evil.example.com (403), and blocks 302 redirect to evil server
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

	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed for sandbox probe")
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
	if !strings.Contains(out, `"af_packet_errno": 1`) && !strings.Contains(out, `"af_packet_errno":1`) {
		t.Fatalf("expected seccomp to return EPERM(1) on socket(AF_PACKET), got %s", out)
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
	if !strings.Contains(out, `"redir_follow": 403`) && !strings.Contains(out, `"redir_follow":403`) {
		t.Fatalf("expected 302 redirect to unallowlisted server blocked with 403, got %s", out)
	}
}
