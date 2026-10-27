package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/oauth"
	"golang.org/x/oauth2"
)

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
