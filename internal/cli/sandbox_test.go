package cli

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/sandbox"
)

func TestServerAddSandboxFlags(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	readPath := filepath.Join(dir, "data")
	writePath := filepath.Join(dir, "cache")

	out, errOut, code := runCLI(t,
		"server", "add", "filesystem", "--config", cfgPath,
		"--command", "/bin/echo",
		"--sandbox-mode", "enforce",
		"--sandbox-network", "host",
		"--sandbox-read", readPath,
		"--sandbox-write", writePath,
		"--sandbox-inherit-env", "LANG",
	)
	if code != 0 {
		t.Fatalf("server add: code=%d out=%q err=%q", code, out, errOut)
	}
	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	server := cfg.Servers["filesystem"]
	if server == nil || server.Sandbox == nil {
		t.Fatalf("server sandbox = %+v", server)
	}
	if server.Sandbox.Mode != config.SandboxModeEnforce || server.Sandbox.Network != config.SandboxNetworkHost {
		t.Fatalf("sandbox = %+v", server.Sandbox)
	}
	if len(server.Sandbox.Read) != 1 || server.Sandbox.Read[0] != readPath {
		t.Fatalf("read grants = %v", server.Sandbox.Read)
	}
	if len(server.Sandbox.Write) != 1 || server.Sandbox.Write[0] != writePath {
		t.Fatalf("write grants = %v", server.Sandbox.Write)
	}
	if len(server.Sandbox.Env.Inherit) != 1 || server.Sandbox.Env.Inherit[0] != "LANG" {
		t.Fatalf("inherit = %v", server.Sandbox.Env.Inherit)
	}

	out, _, code = runCLI(t, "server", "list", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "enforce:host") {
		t.Fatalf("server list did not show the sandbox: code=%d out=%q", code, out)
	}

	if _, errOut, code := runCLI(t, "server", "add", "unsafe", "--config", cfgPath,
		"--command", "/bin/echo", "--no-sandbox"); code != 0 {
		t.Fatalf("server add --no-sandbox: code=%d err=%q", code, errOut)
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Servers["unsafe"].Sandbox == nil || cfg.Servers["unsafe"].Sandbox.Mode != config.SandboxModeOff {
		t.Fatalf("no-sandbox server = %+v", cfg.Servers["unsafe"])
	}
}

func TestServerAddRejectsSandboxFlagsForHTTP(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	_, errOut, code := runCLI(t, "server", "add", "remote", "--config", cfgPath,
		"--transport", "http", "--url", "https://example.com/mcp", "--no-sandbox")
	if code != 2 || !strings.Contains(errOut, "sandbox flags") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
}

func TestSandboxCheckJSON(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sandbox check is Linux-specific")
	}
	out, errOut, code := runCLI(t, "sandbox", "check", "--json")
	var result sandboxCheckResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("sandbox check produced invalid JSON: %v\nout=%q err=%q", err, out, errOut)
	}
	if result.Status.OS != "linux" {
		t.Fatalf("sandbox status = %+v", result.Status)
	}
	if code != 0 {
		if result.Error == "" {
			t.Fatalf("code=%d result=%+v", code, result)
		}
		if _, err := sandbox.Preflight(); err == nil {
			t.Fatalf("sandbox check failed but direct preflight succeeded: %q", errOut)
		}
	}
}
