package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestServerManagement(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	if _, errOut, code := runCLI(t, "server", "add", "echo", "--config", cfgPath, "--command", "/bin/echo", "--arg", "hi"); code != 0 {
		t.Fatalf("server add exit code = %d, stderr = %s", code, errOut)
	}
	if out, _, code := runCLI(t, "server", "list", "--config", cfgPath); code != 0 || !strings.Contains(out, "echo") {
		t.Fatalf("server list = %q, code = %d", out, code)
	}
	if _, errOut, code := runCLI(t, "server", "disable", "echo", "--config", cfgPath); code != 0 {
		t.Fatalf("server disable exit code = %d, stderr = %s", code, errOut)
	}

	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	srv := cfg.Servers["echo"]
	if srv == nil || srv.Command != "/bin/echo" || len(srv.Args) != 1 || srv.Args[0] != "hi" || srv.Enabled {
		t.Fatalf("server = %+v", srv)
	}

	if _, errOut, code := runCLI(t, "server", "remove", "echo", "--config", cfgPath); code != 0 {
		t.Fatalf("server remove exit code = %d, stderr = %s", code, errOut)
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if len(cfg.Servers) != 0 {
		t.Fatalf("servers not empty after removal: %+v", cfg.Servers)
	}
}

func TestServerAddInfersTransport(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	if _, errOut, code := runCLI(t, "server", "add", "remote", "--config", cfgPath,
		"--url", "https://example.com/mcp", "--header", "Authorization=Bearer token",
		"--restart", "always"); code != 0 {
		t.Fatalf("server add http exit code = %d, stderr = %s", code, errOut)
	}
	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	remote := cfg.Servers["remote"]
	if remote == nil || remote.Transport != config.TransportHTTP || remote.URL != "https://example.com/mcp" {
		t.Fatalf("remote server = %+v", remote)
	}
	if got := remote.Headers["Authorization"]; got != "Bearer token" {
		t.Fatalf("authorization header = %q", got)
	}
	if remote.Restart != config.RestartAlways {
		t.Fatalf("remote restart policy = %q", remote.Restart)
	}

	if _, errOut, code := runCLI(t, "server", "add", "bad", "--config", cfgPath,
		"--command", "/bin/echo", "--url", "https://example.com/mcp"); code == 0 || !strings.Contains(errOut, "not both") {
		t.Fatalf("contradictory add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "server", "add", "badhttp", "--config", cfgPath,
		"--transport", "http", "--command", "/bin/echo", "--url", "https://example.com/mcp"); code == 0 || !strings.Contains(errOut, "only valid") {
		t.Fatalf("http+command add: code=%d stderr=%q", code, errOut)
	}
}

func TestServerAddRejectsInvalidURL(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	_, errOut, code := runCLI(t, "server", "add", "remote", "--config", cfgPath,
		"--transport", "http", "--url", "localhost:3000/mcp")
	if code != 1 {
		t.Fatalf("server add exit code = %d, stderr=%q", code, errOut)
	}
	if !strings.Contains(errOut, "http or https") {
		t.Fatalf("server add stderr = %q, want URL scheme error", errOut)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("invalid server add wrote config: %v", err)
	}
}

func TestServerRemoveCleansAuthorizationRules(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Servers["echo"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportStdio,
		Command:   "/bin/echo",
	}
	cfg.Authorization.Roles = map[string]*config.AuthorizationRole{
		"reader": {
			Allow: []config.AuthorizationRule{{Server: "echo"}},
		},
	}
	cfg.Authorization.Stdio = &config.AuthorizationPrincipal{
		Allow: []config.AuthorizationRule{{Server: "echo"}, {Server: "*"}},
		Deny:  []config.AuthorizationRule{{Server: "echo", Kinds: []string{config.AuthorizationKindTool}}},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	if _, errOut, code := runCLI(t, "server", "remove", "echo", "--config", cfgPath); code != 0 {
		t.Fatalf("server remove exit code = %d, stderr = %s", code, errOut)
	}
	loaded, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("reloading config: %v", err)
	}
	if _, ok := loaded.Servers["echo"]; ok {
		t.Fatal("server survived removal")
	}
	if len(loaded.Authorization.Roles["reader"].Allow) != 0 {
		t.Fatalf("role rule survived removal: %+v", loaded.Authorization.Roles["reader"])
	}
	if len(loaded.Authorization.Stdio.Allow) != 1 || loaded.Authorization.Stdio.Allow[0].Server != "*" {
		t.Fatalf("stdio allow rules = %+v, want only wildcard", loaded.Authorization.Stdio.Allow)
	}
	if len(loaded.Authorization.Stdio.Deny) != 0 {
		t.Fatalf("stdio deny rules = %+v, want none", loaded.Authorization.Stdio.Deny)
	}
}
