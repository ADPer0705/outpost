package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type trackingBody struct{ closed bool }

func (b *trackingBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *trackingBody) Close() error {
	b.closed = true
	return nil
}

func TestRuntimeHandlerMissingToken(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "missing.json"), "remote", "https://example.com/mcp")
	h := NewRuntimeHandler(RuntimeOptions{
		Store:    store,
		Server:   "remote",
		Resource: "https://example.com/mcp",
	})
	if !h.AuthRequired() {
		t.Fatal("missing token should require authorization")
	}
	if !strings.Contains(h.Reason(), "outpost auth login remote") {
		t.Fatalf("reason = %q", h.Reason())
	}
	source, err := h.TokenSource(context.Background())
	if err != nil || source != nil {
		t.Fatalf("TokenSource = %v, %v; want nil, nil", source, err)
	}
	body := &trackingBody{}
	resp := &http.Response{Body: body}
	err = h.Authorize(context.Background(), nil, resp)
	if !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("Authorize error = %v", err)
	}
	if !body.closed {
		t.Fatal("Authorize did not close the rejected response body")
	}
}

func TestRuntimeHandlerMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remote.json")
	store := NewStore(path, "remote", "https://example.com/mcp")
	if err := store.Save(testToken("access")); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		opts RuntimeOptions
		want string
	}{
		{
			name: "resource",
			opts: RuntimeOptions{Store: store, Server: "remote", Resource: "https://other.example/mcp"},
			want: "does not match the configured resource",
		},
		{
			name: "client",
			opts: RuntimeOptions{Store: store, Server: "remote", Resource: "https://example.com/mcp", ClientID: "other-client"},
			want: "different OAuth client",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewRuntimeHandler(tt.opts)
			if !h.AuthRequired() || !strings.Contains(h.Reason(), tt.want) {
				t.Fatalf("handler reason = %q", h.Reason())
			}
			if source, err := h.TokenSource(context.Background()); err != nil || source != nil {
				t.Fatalf("TokenSource = %v, %v", source, err)
			}
		})
	}
}

func TestRuntimeHandlerUsesStoredToken(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "remote.json"), "remote", "https://example.com/mcp")
	if err := store.Save(testToken("access")); err != nil {
		t.Fatal(err)
	}
	h := NewRuntimeHandler(RuntimeOptions{
		Store:    store,
		Server:   "remote",
		Resource: "https://example.com/mcp",
	})
	if h.AuthRequired() {
		t.Fatalf("unexpected auth requirement: %s", h.Reason())
	}
	source, err := h.TokenSource(context.Background())
	if err != nil || source == nil {
		t.Fatalf("TokenSource = %v, %v", source, err)
	}
	tok, err := source.Token()
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "access" {
		t.Fatalf("access token = %q", tok.AccessToken)
	}
	if err := h.Authorize(context.Background(), nil, nil); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("Authorize error = %v", err)
	}
}

func TestRuntimeHandlerRefreshesAndPersists(t *testing.T) {
	var sawRefresh bool
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/token" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "old-refresh" {
			http.Error(w, "unexpected grant", http.StatusBadRequest)
			return
		}
		sawRefresh = true
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-access",
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": "new-refresh",
		})
	}))
	defer tokenServer.Close()

	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "remote.json"), "remote", "https://example.com/mcp")
	tf := testToken("old-access")
	tf.Client.TokenURL = tokenServer.URL + "/token"
	tf.Token.RefreshToken = "old-refresh"
	tf.Token.Expiry = time.Now().Add(-time.Hour)
	if err := store.Save(tf); err != nil {
		t.Fatal(err)
	}
	h := NewRuntimeHandler(RuntimeOptions{
		Store:      store,
		Server:     "remote",
		Resource:   "https://example.com/mcp",
		HTTPClient: tokenServer.Client(),
	})
	if h.AuthRequired() {
		t.Fatalf("unexpected auth requirement: %s", h.Reason())
	}
	source, err := h.TokenSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := source.Token()
	if err != nil {
		t.Fatal(err)
	}
	if !sawRefresh || tok.AccessToken != "new-access" || tok.RefreshToken != "new-refresh" {
		t.Fatalf("refresh = %v, token = %+v", sawRefresh, tok)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Token.AccessToken != "new-access" || loaded.Token.RefreshToken != "new-refresh" {
		t.Fatalf("persisted token = %+v", loaded.Token)
	}
}

func TestRuntimeHandlerExpiredWithoutRefresh(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "remote.json"), "remote", "https://example.com/mcp")
	tf := testToken("access")
	tf.Token.RefreshToken = ""
	tf.Token.Expiry = time.Now().Add(-time.Hour)
	if err := store.Save(tf); err != nil {
		t.Fatal(err)
	}
	h := NewRuntimeHandler(RuntimeOptions{
		Store:    store,
		Server:   "remote",
		Resource: "https://example.com/mcp",
	})
	if !h.AuthRequired() || !strings.Contains(h.Reason(), "expired") {
		t.Fatalf("reason = %q", h.Reason())
	}
}

func TestRuntimeHandlerInvalidTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remote.json")
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewStore(path, "remote", "https://example.com/mcp")
	h := NewRuntimeHandler(RuntimeOptions{Store: store, Server: "remote", Resource: "https://example.com/mcp"})
	if !h.AuthRequired() || !strings.Contains(h.Reason(), "unavailable") {
		t.Fatalf("reason = %q", h.Reason())
	}
}
