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

func TestPreflight(t *testing.T) {
	status, err := Preflight()
	if err != nil {
		t.Skipf("sandbox unavailable on this host: %v", err)
	}
	if status.BwrapVersion == "" || !status.UserNamespaces || !status.Seccomp {
		t.Fatalf("incomplete preflight status: %+v", status)
	}
}

func TestCommandUsesCgroupLimits(t *testing.T) {
	if _, _, err := cgroupAvailable(); err != nil {
		t.Skipf("cgroup unavailable: %v", err)
	}
	cmd, cleanup, err := Command(CommandOptions{
		Name: "cgroup",
		Server: config.Server{
			Transport: config.TransportStdio,
			Command:   "/bin/sh",
			Args:      []string{"-c", `test "$HOME" = /home/sandbox && echo cgroup-ok`},
		},
		Global: config.Sandbox{
			Mode:    config.SandboxModeEnforce,
			Network: config.SandboxNetworkNone,
			Limits:  config.SandboxLimits{MemoryMB: 128, Processes: 32},
		},
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		t.Fatalf("cgroup sandbox failed: %v\n%s", err, output.String())
	}
	if !strings.Contains(output.String(), "cgroup-ok") {
		t.Fatalf("cgroup output = %q", output.String())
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
