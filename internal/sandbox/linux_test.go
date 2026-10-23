//go:build linux

package sandbox

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

// TestMain lets the test binary act as the hidden sandbox probe/exec helper.
// Preflight and Command execute the current executable under Bubblewrap.
func TestMain(m *testing.M) {
	if handled, code := HelperMain(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestPreflight(t *testing.T) {
	status, err := Preflight()
	if err != nil {
		t.Skipf("sandbox unavailable on this host: %v", err)
	}
	if status.BwrapVersion == "" || !status.UserNamespaces || !status.Seccomp {
		t.Fatalf("incomplete preflight status: %+v", status)
	}
}

func TestCommandProvidesIsolation(t *testing.T) {
	if _, err := Preflight(); err != nil {
		t.Skipf("sandbox unavailable on this host: %v", err)
	}
	base := t.TempDir()
	configPath := filepath.Join(base, "config.yaml")
	readPath := filepath.Join(base, "read.txt")
	writeDir := filepath.Join(base, "write")
	secretPath := filepath.Join(base, "host-secret.txt")
	hostTmp, err := os.CreateTemp("", "outpost-host-tmp-")
	if err != nil {
		t.Fatal(err)
	}
	hostTmpPath := hostTmp.Name()
	if _, err := hostTmp.WriteString("host-tmp"); err != nil {
		t.Fatal(err)
	}
	if err := hostTmp.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hostTmpPath) })
	if err := os.WriteFile(readPath, []byte("grant-read"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, []byte("host-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(writeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OUTPOST_TEST_LEAK", "must-not-appear")
	script := `set -e
echo "home=$HOME"
echo "cwd=$PWD"
echo "caps=$(awk '/CapEff/{print $2}' /proc/self/status)"
echo "nnp=$(awk '/NoNewPrivs/{print $2}' /proc/self/status)"
echo "seccomp=$(awk '/Seccomp:/{print $2}' /proc/self/status)"
test "$HOME" = /home/sandbox
test "$PWD" = /home/sandbox
test -z "${OUTPOST_TEST_LEAK:-}"
test "$EXTRA_VALUE" = extra
test ! -e /etc/shadow
test ! -e "$HOST_SECRET"
test ! -e "$HOST_TMP"
test -z "$(find /home -maxdepth 1 -mindepth 1 ! -name sandbox 2>/dev/null)"
test "$(awk '/Max open files/{print $4}' /proc/self/limits)" = "$(awk '/Max open files/{print $5}' /proc/self/limits)"
test "$(awk '/Max open files/{print $5}' /proc/self/limits)" != unlimited
test "$(awk '/Max core file size/{print $5}' /proc/self/limits)" = 0
test "$(cat "$GRANT_READ")" = grant-read
printf written > "$GRANT_WRITE/out.txt"
if printf x > /proc/self/comm 2>/dev/null; then
  echo proc-write-allowed
  exit 9
else
  echo proc-write-blocked
fi
if unshare -U true 2>/dev/null; then
  echo unshare-allowed
  exit 10
else
  echo unshare-blocked
fi
test "$(grep -c ':' /proc/net/dev)" = 1
echo isolation-ok
`
	cmd, cleanup, err := Command(CommandOptions{
		Name: "isolation",
		Server: config.Server{
			Transport: config.TransportStdio,
			Command:   "/bin/sh",
			Args:      []string{"-c", script},
			Env:       map[string]string{"EXTRA_VALUE": "extra"},
			Sandbox: &config.Sandbox{
				Read:  []string{readPath},
				Write: []string{writeDir},
			},
		},
		Global: config.Sandbox{
			Mode:    config.SandboxModeEnforce,
			Network: config.SandboxNetworkNone,
		},
		ConfigPath: configPath,
		ExtraEnv: map[string]string{
			"EXTRA_VALUE": "extra",
			"GRANT_READ":  readPath,
			"GRANT_WRITE": writeDir,
			"HOST_SECRET": secretPath,
			"HOST_TMP":    hostTmpPath,
		},
		StripEnv: []string{"OUTPOST_TEST_LEAK"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		t.Fatalf("sandboxed command failed: %v\n%s", err, output.String())
	}
	text := output.String()
	for _, want := range []string{
		"home=/home/sandbox",
		"cwd=/home/sandbox",
		"caps=0000000000000000",
		"nnp=1",
		"seccomp=2",
		"proc-write-blocked",
		"unshare-blocked",
		"isolation-ok",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}
	data, err := os.ReadFile(filepath.Join(writeDir, "out.txt"))
	if err != nil {
		t.Fatalf("sandbox write did not reach the grant: %v", err)
	}
	if string(data) != "written" {
		t.Fatalf("grant content = %q", data)
	}
	if data, err := os.ReadFile(secretPath); err != nil || string(data) != "host-secret" {
		t.Fatalf("host secret changed unexpectedly: %q, %v", data, err)
	}
}

func TestCommandRejectsSensitiveGrant(t *testing.T) {
	if _, err := Preflight(); err != nil {
		t.Skipf("sandbox unavailable on this host: %v", err)
	}
	_, cleanup, err := Command(CommandOptions{
		Name: "sensitive",
		Server: config.Server{
			Transport: config.TransportStdio,
			Command:   "/bin/true",
			Sandbox:   &config.Sandbox{Read: []string{"/etc/shadow"}},
		},
		Global:     config.Sandbox{Mode: config.SandboxModeEnforce, Network: config.SandboxNetworkNone},
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
	})
	if cleanup != nil {
		defer cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("expected a sensitive-path rejection, got %v", err)
	}
}

func TestCommandRejectsWritableConfigPath(t *testing.T) {
	base := t.TempDir()
	configPath := filepath.Join(base, "config.yaml")
	if err := os.WriteFile(configPath, []byte("servers: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cleanup, err := Command(CommandOptions{
		Name: "control",
		Server: config.Server{
			Transport: config.TransportStdio,
			Command:   "/bin/true",
			Sandbox:   &config.Sandbox{Write: []string{base}},
		},
		Global:     config.Sandbox{Mode: config.SandboxModeEnforce, Network: config.SandboxNetworkNone},
		ConfigPath: configPath,
	})
	if cleanup != nil {
		defer cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), "outpost config") {
		t.Fatalf("expected a control-path rejection, got %v", err)
	}
}

func TestRejectWritableControlPathsProtectsBubblewrap(t *testing.T) {
	helperDir := t.TempDir()
	configDir := t.TempDir()
	bwrapDir := t.TempDir()
	err := rejectWritableControlPaths(
		filepath.Join(helperDir, "outpost"),
		filepath.Join(bwrapDir, "bwrap"),
		filepath.Join(configDir, "config.yaml"),
		"",
		"",
		[]string{bwrapDir},
	)
	if err == nil || !strings.Contains(err.Error(), "bubblewrap") {
		t.Fatalf("expected a bubblewrap control-path rejection, got %v", err)
	}
}

func TestHomeRuntimePrefixIsNotAutoMounted(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, command := range []string{
		filepath.Join(home, ".local", "bin", "node"),
		filepath.Join(home, "project", "bin", "tool"),
	} {
		prefix, _ := runtimePrefix(command)
		if prefix == "" || !homeRuntimePrefix(prefix) {
			t.Fatalf("runtimePrefix(%q) = %q, not detected as a home prefix", command, prefix)
		}
	}
	if homeRuntimePrefix("/usr") {
		t.Fatal("/usr was classified as a home runtime prefix")
	}
}

func TestRejectWorkDir(t *testing.T) {
	for _, dir := range []string{"/", "/etc", "/etc/outpost", "/usr/local/share", "/run/user/1000", "/root/project"} {
		if err := rejectWorkDir(dir); err == nil {
			t.Fatalf("rejectWorkDir(%q) = nil, want error", dir)
		}
	}
	for _, dir := range []string{"/tmp/project", "/var/lib/outpost", "/srv/project", "/opt/project"} {
		if err := rejectWorkDir(dir); err != nil {
			t.Fatalf("rejectWorkDir(%q) = %v", dir, err)
		}
	}
}

func TestResolveGrantsWriteSupersedesRead(t *testing.T) {
	dir := t.TempDir()
	read, write, err := resolveGrants(EffectiveConfig{Read: []string{dir}, Write: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 0 || len(write) != 1 || write[0] != dir {
		t.Fatalf("grants: read=%v write=%v", read, write)
	}
}

func TestEffectiveMergesGlobalAndServer(t *testing.T) {
	server := &config.Server{
		Transport: config.TransportStdio,
		Sandbox: &config.Sandbox{
			Network: config.SandboxNetworkHost,
			Env:     config.SandboxEnv{Inherit: []string{"CUSTOM"}},
			Read:    []string{"/tmp/read"},
			Limits:  config.SandboxLimits{MemoryMB: 256},
		},
	}
	got := EffectiveFrom(config.Sandbox{
		Mode:    config.SandboxModeEnforce,
		Network: config.SandboxNetworkNone,
		Env:     config.SandboxEnv{Inherit: []string{"LANG", "CUSTOM"}},
		Limits:  config.SandboxLimits{CPUSeconds: 30, OpenFiles: 123},
	}, server)
	if got.Mode != config.SandboxModeEnforce || got.Network != config.SandboxNetworkHost {
		t.Fatalf("mode/network = %+v", got)
	}
	if got.Limits.CPUSeconds != 30 || got.Limits.MemoryMB != 256 || got.Limits.OpenFiles != 123 {
		t.Fatalf("limits = %+v", got.Limits)
	}
	if strings.Join(got.Inherit, ",") != "LANG,CUSTOM" {
		t.Fatalf("inherit = %v", got.Inherit)
	}
}
