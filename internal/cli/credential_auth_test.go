package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/oauth"
	"golang.org/x/oauth2"
)

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run(args)
	return out.String(), errOut.String(), code
}

func TestCredentialCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	t.Setenv("OUTPOST_TEST_CLI_SECRET", "super-secret-value")

	out, errOut, code := runCLI(t, "credential", "add", "api", "--config", cfgPath, "--env", "OUTPOST_TEST_CLI_SECRET")
	if code != 0 {
		t.Fatalf("credential add: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out+errOut, "super-secret-value") {
		t.Fatalf("credential add leaked the secret: %q %q", out, errOut)
	}
	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Credentials["api"]; got == nil || got.Source != config.CredentialSourceEnv || got.Name != "OUTPOST_TEST_CLI_SECRET" {
		t.Fatalf("credential = %+v", got)
	}

	out, errOut, code = runCLI(t, "credential", "list", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("credential list: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "api") || !strings.Contains(out, "OUTPOST_TEST_CLI_SECRET") || !strings.Contains(out, "ok") {
		t.Fatalf("credential list = %q", out)
	}
	if strings.Contains(out, "super-secret-value") {
		t.Fatalf("credential list leaked the secret: %q", out)
	}

	if _, errOut, code := runCLI(t, "credential", "add", "file", "--config", cfgPath, "--file", "relative.json"); code != 2 {
		t.Fatalf("relative file add: code=%d stderr=%q", code, errOut)
	}

	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := runCLI(t, "credential", "add", "file", "--config", cfgPath, "--file", secretFile); code != 0 {
		t.Fatalf("file credential add: code=%d stderr=%q", code, errOut)
	}
	out, _, _ = runCLI(t, "credential", "list", "--config", cfgPath)
	if !strings.Contains(out, secretFile) {
		t.Fatalf("credential list did not show the file path: %q", out)
	}
}

func TestCredentialRemoveRejectsReferences(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, errOut, code := runCLI(t, "credential", "add", "api", "--config", cfgPath, "--env", "OUTPOST_TEST_REMOVE"); code != 0 {
		t.Fatalf("credential add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "server", "add", "remote", "--config", cfgPath,
		"--url", "https://example.com/mcp", "--bearer-credential", "api"); code != 0 {
		t.Fatalf("server add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "credential", "remove", "api", "--config", cfgPath); code == 0 || !strings.Contains(errOut, "unknown credential") {
		t.Fatalf("referenced remove: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "server", "remove", "remote", "--config", cfgPath); code != 0 {
		t.Fatalf("server remove: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "credential", "remove", "api", "--config", cfgPath); code != 0 {
		t.Fatalf("credential remove: code=%d stderr=%q", code, errOut)
	}
}

func TestServerAddStructuredAuth(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, errOut, code := runCLI(t, "credential", "add", "api", "--config", cfgPath, "--env", "OUTPOST_TEST_AUTH"); code != 0 {
		t.Fatalf("credential add: code=%d stderr=%q", code, errOut)
	}

	out, errOut, code := runCLI(t, "server", "add", "bearer", "--config", cfgPath,
		"--url", "https://bearer.example/mcp", "--bearer-credential", "api")
	if code != 0 {
		t.Fatalf("bearer server add: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out+errOut, "OUTPOST_TEST_AUTH") {
		t.Fatal("server add output leaked a credential name or value")
	}
	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	bearer := cfg.Servers["bearer"]
	if bearer == nil || bearer.Auth.Type != config.AuthTypeBearer || bearer.Auth.Token != "${credential:api}" {
		t.Fatalf("bearer server = %+v", bearer)
	}

	if _, errOut, code := runCLI(t, "server", "add", "oauth", "--config", cfgPath,
		"--url", "https://oauth.example/mcp", "--oauth", "--client-id", "client",
		"--client-secret-credential", "api", "--scope", "read", "--scope", "write",
		"--redirect-url", "http://127.0.0.1:0/callback", "--token-file", "tokens/oauth.json"); code != 0 {
		t.Fatalf("oauth server add: code=%d stderr=%q", code, errOut)
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	remote := cfg.Servers["oauth"]
	if remote == nil || remote.Auth.Type != config.AuthTypeOAuth || remote.Auth.ClientID != "client" ||
		remote.Auth.ClientSecret != "${credential:api}" || len(remote.Auth.Scopes) != 2 ||
		remote.Auth.TokenFile != "tokens/oauth.json" {
		t.Fatalf("oauth server = %+v", remote)
	}

	out, _, code = runCLI(t, "server", "list", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "bearer api") || !strings.Contains(out, "oauth client") {
		t.Fatalf("server list = %q, code=%d", out, code)
	}

	if _, errOut, code := runCLI(t, "server", "add", "bad", "--config", cfgPath,
		"--url", "https://bad.example/mcp", "--oauth", "--bearer-credential", "api"); code != 2 {
		t.Fatalf("conflicting auth: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "server", "add", "bad", "--config", cfgPath,
		"--url", "https://bad.example/mcp", "--client-id", "client"); code != 2 {
		t.Fatalf("OAuth flag without --oauth: code=%d stderr=%q", code, errOut)
	}
}

func TestAuthStatusAndLogout(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Auth:      config.Auth{Type: config.AuthTypeOAuth, ClientID: "client"},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	out, _, code := runCLI(t, "auth", "status", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "not logged in") {
		t.Fatalf("auth status = %q, code=%d", out, code)
	}
	if strings.Contains(out, "access_token") || strings.Contains(out, "refresh_token") {
		t.Fatalf("auth status leaked token fields: %q", out)
	}

	tokenPath := filepath.Join(dir, "oauth", "remote.json")
	store := oauth.NewStore(tokenPath, "remote", "https://example.com/mcp")
	if err := store.Save(&oauth.TokenFile{
		Server:   "remote",
		Resource: "https://example.com/mcp",
		Client: oauth.ClientConfig{
			ClientID: "client",
			TokenURL: "https://auth.example/token",
		},
		Token: oauth2.Token{
			AccessToken:  "access-value",
			RefreshToken: "refresh-value",
			Expiry:       time.Now().Add(time.Hour),
		},
	}); err != nil {
		t.Fatal(err)
	}
	out, _, code = runCLI(t, "auth", "status", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "logged in") {
		t.Fatalf("auth status after login = %q, code=%d", out, code)
	}
	if strings.Contains(out, "access-value") || strings.Contains(out, "refresh-value") {
		t.Fatalf("auth status leaked token values: %q", out)
	}

	if _, errOut, code := runCLI(t, "auth", "logout", "remote", "--config", cfgPath); code != 0 {
		t.Fatalf("auth logout: code=%d stderr=%q", code, errOut)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("token file still exists: %v", err)
	}
	out, _, code = runCLI(t, "auth", "status", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "not logged in") {
		t.Fatalf("auth status after logout = %q, code=%d", out, code)
	}
}

func TestAuthRejectsNonOAuthServer(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, errOut, code := runCLI(t, "server", "add", "local", "--config", cfgPath, "--command", "/bin/echo"); code != 0 {
		t.Fatalf("server add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "auth", "status", "local", "--config", cfgPath); code == 0 || !strings.Contains(errOut, "does not use OAuth") {
		t.Fatalf("auth status non-oauth: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "auth", "logout", "local", "--config", cfgPath); code == 0 || !strings.Contains(errOut, "does not use OAuth") {
		t.Fatalf("auth logout non-oauth: code=%d stderr=%q", code, errOut)
	}
}
