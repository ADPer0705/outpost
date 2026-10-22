// ============================================================================
// File: commands_test.go
// Purpose: Test agent and server management commands end to end.
// ============================================================================

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

// TestAgentAndServerManagement exercises add, list, rotate, enable/disable, and
// remove for the management command groups.
func TestAgentAndServerManagement(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	run := func(args ...string) (string, string, int) {
		var out, errOut bytes.Buffer
		code := New(&out, &errOut).Run(args)
		return out.String(), errOut.String(), code
	}

	out, errOut, code := run("agent", "add", "alice", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("agent add exit code = %d, stderr = %s", code, errOut)
	}
	token := outputToken(t, out)
	if out, _, code := run("agent", "list", "--config", cfgPath); code != 0 || !strings.Contains(out, "alice") {
		t.Fatalf("agent list = %q, code = %d", out, code)
	} else if strings.Contains(out, token) {
		t.Fatalf("agent list leaked the raw token: %q", out)
	}

	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if len(cfg.Agents) != 1 {
		t.Fatalf("agents = %+v", cfg.Agents)
	}
	if cfg.Agents[0].TokenHash == token {
		t.Fatal("config stored the raw token")
	}
	oldHash, err := credential.ParseHash(cfg.Agents[0].TokenHash)
	if err != nil {
		t.Fatalf("parsing token hash: %v", err)
	}
	if !oldHash.Verify(token) {
		t.Fatal("stored hash does not verify the generated token")
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), token) {
		t.Fatal("config file contains the raw token")
	}
	cfg.Authorization.Agents = map[string]*config.AuthorizationPrincipal{
		"alice": {Allow: []config.AuthorizationRule{{Server: "*", Kinds: []string{config.AuthorizationKindTool}}}},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("saving authorization: %v", err)
	}

	out, errOut, code = run("agent", "rotate", "alice", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("agent rotate exit code = %d, stderr = %s", code, errOut)
	}
	newToken := outputToken(t, out)
	if newToken == token {
		t.Fatal("rotate returned the previous token")
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading rotated config: %v", err)
	}
	newHash, err := credential.ParseHash(cfg.Agents[0].TokenHash)
	if err != nil {
		t.Fatalf("parsing rotated token hash: %v", err)
	}
	if !newHash.Verify(newToken) {
		t.Fatal("rotated hash does not verify the new token")
	}
	if newHash.Verify(token) {
		t.Fatal("rotated hash still verifies the old token")
	}

	if _, errOut, code := run("server", "add", "echo", "--config", cfgPath, "--command", "/bin/echo", "--arg", "hi"); code != 0 {
		t.Fatalf("server add exit code = %d, stderr = %s", code, errOut)
	}
	if out, _, code := run("server", "list", "--config", cfgPath); code != 0 || !strings.Contains(out, "echo") {
		t.Fatalf("server list = %q, code = %d", out, code)
	}
	if _, errOut, code := run("server", "disable", "echo", "--config", cfgPath); code != 0 {
		t.Fatalf("server disable exit code = %d, stderr = %s", code, errOut)
	}

	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	srv := cfg.Servers["echo"]
	if srv == nil || srv.Command != "/bin/echo" || len(srv.Args) != 1 || srv.Args[0] != "hi" || srv.Enabled {
		t.Fatalf("server = %+v", srv)
	}

	if _, errOut, code := run("server", "remove", "echo", "--config", cfgPath); code != 0 {
		t.Fatalf("server remove exit code = %d, stderr = %s", code, errOut)
	}
	if _, errOut, code := run("agent", "remove", "alice", "--config", cfgPath); code != 0 {
		t.Fatalf("agent remove exit code = %d, stderr = %s", code, errOut)
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if len(cfg.Agents) != 0 || len(cfg.Servers) != 0 {
		t.Fatalf("config not empty after removals: %+v", cfg)
	}
	if len(cfg.Authorization.Agents) != 0 {
		t.Fatalf("agent authorization entry survived removal: %+v", cfg.Authorization.Agents)
	}
}

// outputToken extracts the one-time token from an agent add/rotate result.
func outputToken(t *testing.T, out string) string {
	t.Helper()
	for line := range strings.SplitSeq(out, "\n") {
		if token, ok := strings.CutPrefix(line, "token: "); ok && token != "" {
			return token
		}
	}
	t.Fatalf("no token in output: %q", out)
	return ""
}

func TestServerAddInfersTransport(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	run := func(args ...string) (string, string, int) {
		var out, errOut bytes.Buffer
		code := New(&out, &errOut).Run(args)
		return out.String(), errOut.String(), code
	}

	if _, errOut, code := run("server", "add", "remote", "--config", cfgPath,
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

	if _, errOut, code := run("server", "add", "bad", "--config", cfgPath,
		"--command", "/bin/echo", "--url", "https://example.com/mcp"); code == 0 || !strings.Contains(errOut, "not both") {
		t.Fatalf("contradictory add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := run("server", "add", "badhttp", "--config", cfgPath,
		"--transport", "http", "--command", "/bin/echo", "--url", "https://example.com/mcp"); code == 0 || !strings.Contains(errOut, "only valid") {
		t.Fatalf("http+command add: code=%d stderr=%q", code, errOut)
	}
}

func TestServerAddRejectsInvalidURL(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{
		"server", "add", "remote", "--config", cfgPath,
		"--transport", "http", "--url", "localhost:3000/mcp",
	})
	if code != 1 {
		t.Fatalf("server add exit code = %d, stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "http or https") {
		t.Fatalf("server add stderr = %q, want URL scheme error", errOut.String())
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

	var out, errOut bytes.Buffer
	if code := New(&out, &errOut).Run([]string{"server", "remove", "echo", "--config", cfgPath}); code != 0 {
		t.Fatalf("server remove exit code = %d, stderr = %s", code, errOut.String())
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
