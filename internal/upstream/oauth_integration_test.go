package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential/resolver"
	"github.com/ADPer0705/outpost/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestOAuthLoginAndRuntimeRefresh exercises the complete OAuth lifecycle
// against a fake authorization server and MCP resource. The login command
// obtains a dynamically registered client, exchanges an authorization code,
// and saves a token. A fresh runtime transport then starts with an expired
// token, refreshes it without prompting, and uses the new access token.
func TestOAuthLoginAndRuntimeRefresh(t *testing.T) {
	as := newFakeOAuthServer(t)
	defer as.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	tokenRel := filepath.Join("tokens", "remote.json")
	tokenPath := filepath.Join(dir, tokenRel)

	cfg := config.Default()
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       as.Resource,
		Auth: config.Auth{
			Type:      config.AuthTypeOAuth,
			Scopes:    []string{"read"},
			TokenFile: tokenRel,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}

	output := newURLWriter()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	loginDone := make(chan error, 1)
	go func() {
		loginDone <- LoginOAuth(ctx, cfg, cfgPath, "remote", OAuthLoginOptions{
			Output:      output,
			OpenBrowser: false,
			Timeout:     10 * time.Second,
		})
	}()

	var authURL string
	select {
	case authURL = <-output.urls:
	case <-ctx.Done():
		t.Fatal("timed out waiting for the authorization URL")
	}
	if !strings.Contains(authURL, "/authorize?") {
		t.Fatalf("authorization URL = %q", authURL)
	}
	resp, err := http.Get(authURL)
	if err != nil {
		t.Fatalf("following authorization URL: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}
	select {
	case err := <-loginDone:
		if err != nil {
			t.Fatalf("LoginOAuth: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for LoginOAuth")
	}

	if !strings.Contains(output.String(), "logged in to \"remote\"") {
		t.Fatalf("login output = %q", output.String())
	}
	store := oauth.NewStore(tokenPath, "remote", as.Resource)
	tf, err := store.Load()
	if err != nil {
		t.Fatalf("loading saved token: %v", err)
	}
	if tf.Token.AccessToken != "access-1" || tf.Token.RefreshToken != "refresh-1" {
		t.Fatalf("saved token = %+v", tf.Token)
	}
	if tf.Client.ClientID == "" {
		t.Fatal("dynamic client ID was not saved")
	}
	if info, err := os.Stat(tokenPath); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 600", info.Mode().Perm())
	}
	if info, err := os.Stat(filepath.Dir(tokenPath)); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o700 {
		t.Fatalf("token directory mode = %o, want 700", info.Mode().Perm())
	}

	// Simulate a restart with an expired token. The runtime handler must refresh
	// it before contacting the protected resource, and persist the rotation.
	tf.Token.Expiry = time.Now().Add(-time.Hour)
	if err := store.Save(tf); err != nil {
		t.Fatalf("expiring token: %v", err)
	}
	runtimeCfg := cfg.Expanded()
	creds, err := resolver.New(runtimeCfg, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := buildTransport(ctx, "remote", *runtimeCfg.Servers["remote"], creds, cfgPath, config.Sandbox{Mode: config.SandboxModeOff}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("buildTransport: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "outpost-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connecting with refreshed token: %v", err)
	}
	defer session.Close()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError || len(result.Content) != 1 {
		t.Fatalf("result = %+v", result)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || text.Text != "ok" {
		t.Fatalf("tool content = %+v", result.Content)
	}
	tf, err = store.Load()
	if err != nil {
		t.Fatalf("loading refreshed token: %v", err)
	}
	if tf.Token.AccessToken != "access-2" || tf.Token.RefreshToken != "refresh-2" {
		t.Fatalf("refreshed token = %+v", tf.Token)
	}
	if as.RefreshCount() != 1 {
		t.Fatalf("refresh count = %d, want 1", as.RefreshCount())
	}
}

// urlWriter captures the first authorization URL printed by LoginOAuth while
// retaining the complete output for assertions.
type urlWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	urls chan string
	once sync.Once
}

func newURLWriter() *urlWriter {
	return &urlWriter{urls: make(chan string, 1)}
}

func (w *urlWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	_, _ = w.buf.Write(p)
	text := w.buf.String()
	w.mu.Unlock()
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			w.once.Do(func() { w.urls <- line })
		}
	}
	return len(p), nil
}

func (w *urlWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// fakeOAuthServer implements the subset of OAuth discovery, dynamic client
// registration, authorization, token, and MCP resource behavior needed by the
// integration test.
type fakeOAuthServer struct {
	t        *testing.T
	server   *httptest.Server
	Resource string

	mu           sync.Mutex
	challenge    string
	access       string
	refresh      string
	refreshCount int
	mcp          http.Handler
}

func newFakeOAuthServer(t *testing.T) *fakeOAuthServer {
	t.Helper()
	s := &fakeOAuthServer{t: t, access: "access-1", refresh: "refresh-1"}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	s.Resource = s.server.URL + "/mcp"
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "remote", Version: "1.0.0"}, nil)
	mcpServer.AddTool(&mcp.Tool{Name: "whoami", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	s.mcp = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return mcpServer },
		&mcp.StreamableHTTPOptions{Stateless: true},
	)
	return s
}

func (s *fakeOAuthServer) Close() {
	s.server.CloseClientConnections()
	s.server.Close()
}

func (s *fakeOAuthServer) RefreshCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshCount
}

func (s *fakeOAuthServer) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp":
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":              s.Resource,
			"authorization_servers": []string{s.server.URL},
			"scopes_supported":      []string{"read"},
		})
	case "/.well-known/oauth-authorization-server":
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                s.server.URL,
			"authorization_endpoint":                s.server.URL + "/authorize",
			"token_endpoint":                        s.server.URL + "/token",
			"registration_endpoint":                 s.server.URL + "/register",
			"jwks_uri":                              s.server.URL + "/jwks",
			"scopes_supported":                      []string{"read", "offline_access"},
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_methods_supported": []string{"none"},
			"code_challenge_methods_supported":      []string{"S256"},
			// Exercise issuer validation in the SDK.
			"authorization_response_iss_parameter_supported": true,
		})
	case "/register":
		var meta map[string]any
		if err := json.NewDecoder(r.Body).Decode(&meta); err != nil {
			http.Error(w, "bad registration", http.StatusBadRequest)
			return
		}
		redirects, _ := meta["redirect_uris"].([]any)
		if len(redirects) == 0 {
			http.Error(w, "missing redirect_uris", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"client_id":                  "dynamic-client",
			"token_endpoint_auth_method": "none",
			"redirect_uris":              redirects,
		})
	case "/authorize":
		q := r.URL.Query()
		redirect := q.Get("redirect_uri")
		state := q.Get("state")
		if redirect == "" || state == "" || q.Get("code_challenge") == "" {
			http.Error(w, "incomplete authorization request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.challenge = q.Get("code_challenge")
		s.mu.Unlock()
		u, err := url.Parse(redirect)
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		query := u.Query()
		query.Set("code", "code-1")
		query.Set("state", state)
		query.Set("iss", s.server.URL)
		u.RawQuery = query.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	case "/token":
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad token request", http.StatusBadRequest)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "code-1" {
				http.Error(w, "bad code", http.StatusBadRequest)
				return
			}
			verifier := r.Form.Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			s.mu.Lock()
			challenge := s.challenge
			s.mu.Unlock()
			if challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				http.Error(w, "bad PKCE verifier", http.StatusBadRequest)
				return
			}
			writeToken(w, "access-1", "refresh-1")
		case "refresh_token":
			if r.Form.Get("refresh_token") != "refresh-1" {
				http.Error(w, "bad refresh token", http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.access = "access-2"
			s.refresh = "refresh-2"
			s.refreshCount++
			s.mu.Unlock()
			writeToken(w, "access-2", "refresh-2")
		default:
			http.Error(w, "unsupported grant", http.StatusBadRequest)
		}
	case "/jwks":
		writeJSON(w, http.StatusOK, map[string]any{"keys": []any{}})
	case "/mcp":
		s.mu.Lock()
		access := s.access
		s.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+access {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource/mcp"`, s.server.URL))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.mcp.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeToken(w http.ResponseWriter, access, refresh string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": refresh,
	})
}
