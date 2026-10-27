package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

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
