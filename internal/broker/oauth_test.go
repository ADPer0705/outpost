package broker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func TestOAuthBrokerRFC8707CachingAndNoRawPassthrough(t *testing.T) {
	dir := t.TempDir()
	kp := filepath.Join(dir, "master.key")
	vp := filepath.Join(dir, "secrets.enc")
	_ = secrets.GenerateMasterKey(kp)
	vault, _ := secrets.OpenVault(kp, vp)
	_ = vault.Set("oauth_secret", "super_client_secret")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "client_credentials" ||
			r.FormValue("resource") != "https://mcp.example.com" ||
			r.FormValue("client_secret") != "super_client_secret" {
			http.Error(w, "invalid oauth form", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "brokered_tok_123",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	mgr := NewManager(vault)
	uCfg := config.UpstreamConfig{
		Transport:     "streamable_http",
		AllowLoopback: true,
		OAuth: &config.OAuthConfig{
			TokenURL:     srv.URL,
			ClientID:     "outpost-client",
			ClientSecret: "secret://oauth_secret",
			Resource:     "https://mcp.example.com",
			Scopes:       []string{"mcp:read"},
		},
	}

	prov := mgr.HeaderProvider("remote", uCfg)
	hdrs1, err := prov(context.Background())
	if err != nil || hdrs1["Authorization"] != "Bearer brokered_tok_123" {
		t.Fatalf("first HeaderProvider call failed: %+v, err=%v", hdrs1, err)
	}
	hdrs2, err := prov(context.Background())
	if err != nil || hdrs2["Authorization"] != "Bearer brokered_tok_123" {
		t.Fatalf("second HeaderProvider call failed: %+v, err=%v", hdrs2, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached token reuse (1 hit), got %d", hits.Load())
	}

	// Non-loopback http:// token endpoint must be rejected
	badCfg := uCfg
	badCfg.AllowLoopback = false
	if _, err := mgr.GetToken(context.Background(), "remote", badCfg); err == nil {
		t.Fatal("expected http:// token_url rejected when AllowLoopback=false")
	}
}
