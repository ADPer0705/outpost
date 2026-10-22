package oauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func testToken(access string) *TokenFile {
	return &TokenFile{
		Server:   "remote",
		Resource: "https://example.com/mcp",
		Client: ClientConfig{
			ClientID: "client",
			TokenURL: "https://auth.example/token",
		},
		Token: oauth2.Token{
			AccessToken:  access,
			TokenType:    "Bearer",
			RefreshToken: "refresh",
			Expiry:       time.Now().Add(time.Hour),
		},
	}
}

func TestStoreRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oauth", "remote.json")
	store := NewStore(path, "remote", "https://example.com/mcp")
	if err := store.Save(testToken("access-one")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("token mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("token directory mode = %o, want 700", dirInfo.Mode().Perm())
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Version != tokenFileVersion || loaded.Token.AccessToken != "access-one" {
		t.Fatalf("loaded token file = %+v", loaded)
	}
	if loaded.Server != "remote" || loaded.Resource != "https://example.com/mcp" {
		t.Fatalf("metadata = %q, %q", loaded.Server, loaded.Resource)
	}

	if err := store.Save(testToken("access-two")); err != nil {
		t.Fatal(err)
	}
	loaded, err = store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Token.AccessToken != "access-two" {
		t.Fatalf("replaced token = %q", loaded.Token.AccessToken)
	}
}

func TestSaveFromConfigOmitsConfiguredClientSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remote.json")
	store := NewStore(path, "remote", "https://example.com/mcp")
	store.omitClientSecret = true
	cfg := &oauth2.Config{
		ClientID:     "client",
		ClientSecret: "configured-client-secret",
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://auth.example/authorize",
			TokenURL: "https://auth.example/token",
		},
	}
	token := &oauth2.Token{
		AccessToken:  "access",
		TokenType:    "Bearer",
		RefreshToken: "refresh",
		Expiry:       time.Now().Add(time.Hour),
	}
	if err := store.saveFromConfig(cfg, token); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Client.ClientSecret != "" {
		t.Fatal("configured client secret was persisted in the token file")
	}

	// A dynamically registered secret has no external source and must survive
	// a restart so the refresh token remains usable.
	store.omitClientSecret = false
	if err := store.saveFromConfig(cfg, token); err != nil {
		t.Fatal(err)
	}
	loaded, err = store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Client.ClientSecret != "configured-client-secret" {
		t.Fatalf("dynamic client secret = %q", loaded.Client.ClientSecret)
	}
}

func TestStoreRejectsInsecurePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not use Unix permission bits")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "remote.json")
	store := NewStore(path, "remote", "https://example.com/mcp")
	if err := store.Save(testToken("access")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("Load error = %v", err)
	}
}

func TestStoreRejectsVersionAndIdentityMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remote.json")
	store := NewStore(path, "remote", "https://example.com/mcp")
	if err := store.Save(testToken("access")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["version"] = 99
	data, err = json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "unsupported version") {
		t.Fatalf("version error = %v", err)
	}

	if err := store.Save(testToken("access")); err != nil {
		t.Fatal(err)
	}
	other := NewStore(path, "other", "https://example.com/mcp")
	if _, err := other.Load(); err == nil || !strings.Contains(err.Error(), "belongs to server") {
		t.Fatalf("server mismatch error = %v", err)
	}
}

func TestStoreRemoveAndStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remote.json")
	store := NewStore(path, "remote", "https://example.com/mcp")
	if _, err := store.LoadStatus(); err != ErrNotLoggedIn {
		t.Fatalf("missing token error = %v", err)
	}
	if err := store.Remove(); err != ErrNotLoggedIn {
		t.Fatalf("remove missing token error = %v", err)
	}
	if err := store.Save(testToken("access")); err != nil {
		t.Fatal(err)
	}
	status, err := store.LoadStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.Path != path || status.ClientID != "client" || !status.HasRefreshToken || status.Expired {
		t.Fatalf("status = %+v", status)
	}
	if err := store.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("token file still exists: %v", err)
	}
}

func TestStoreRejectsEmptyAccessToken(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "remote.json"), "remote", "https://example.com/mcp")
	tf := testToken("")
	if err := store.Save(tf); err == nil {
		t.Fatal("expected an error for an empty access token")
	}
}

func TestStoreRejectsGroupWritableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not use Unix permission bits")
	}
	dir := t.TempDir()
	tokenDir := filepath.Join(dir, "tokens")
	if err := os.Mkdir(tokenDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tokenDir, 0o770); err != nil {
		t.Fatal(err)
	}
	store := NewStore(filepath.Join(tokenDir, "remote.json"), "remote", "https://example.com/mcp")
	if err := store.Save(testToken("access")); err == nil || !strings.Contains(err.Error(), "group- or world-writable") {
		t.Fatalf("Save error = %v", err)
	}
}
