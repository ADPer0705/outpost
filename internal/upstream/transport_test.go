package upstream

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential/resolver"
	"github.com/ADPer0705/outpost/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestHeaderTransportAddsHeadersWithoutMutatingRequest(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	transport := &headerTransport{
		base:    http.DefaultTransport,
		headers: map[string]string{"Authorization": "Bearer test", "X-Outpost": "yes"},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = nil // round-tripping must tolerate a request with no header map
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got.Get("Authorization") != "Bearer test" || got.Get("X-Outpost") != "yes" {
		t.Fatalf("upstream headers = %v", got)
	}
	if req.Header != nil {
		t.Fatalf("RoundTrip mutated the caller's headers: %v", req.Header)
	}
}

func TestMergeEnvOverridesAndIsDeterministic(t *testing.T) {
	got := mergeEnv([]string{"B=2", "A=1"}, map[string]string{"A": "override", "C": "3"})
	want := []string{"B=2", "A=override", "C=3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeEnv = %v, want %v", got, want)
	}
}

func TestBuildTransportRejectsInvalidHTTPURL(t *testing.T) {
	if _, err := buildTransport(context.Background(), "remote", config.Server{
		Transport: config.TransportHTTP,
		URL:       "localhost:3000/mcp",
	}, nil, "", config.Sandbox{Mode: config.SandboxModeOff}, slog.Default()); err == nil {
		t.Fatal("expected an error for a relative HTTP URL")
	}
}

func TestStripEnvRemovesCredentialNames(t *testing.T) {
	got := stripEnv([]string{"A=1", "SECRET=value", "B=2"}, []string{"SECRET"})
	want := []string{"A=1", "B=2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stripEnv = %v, want %v", got, want)
	}
}

func TestBuildTransportStripsCredentialEnvironment(t *testing.T) {
	t.Setenv("OUTPOST_TEST_STRIP", "strip-secret")
	t.Setenv("OUTPOST_TEST_UNUSED", "unused-secret")
	t.Setenv("OUTPOST_TEST_KEEP", "keep")
	cfg := config.Default()
	cfg.Credentials["api"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_STRIP"}
	cfg.Credentials["unused"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_UNUSED"}
	cfg.Servers["local"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportStdio,
		Command:   "/bin/echo",
		Env:       map[string]string{"API_KEY": "${credential:api}", "KEPT": "configured"},
	}
	creds, err := resolver.New(cfg.Expanded(), "/tmp/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := buildTransport(context.Background(), "local", *cfg.Servers["local"], creds, "/tmp/config.yaml", config.Sandbox{Mode: config.SandboxModeOff}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	managed, ok := transport.(*managedCommandTransport)
	if !ok {
		t.Fatalf("transport type = %T", transport)
	}
	command, ok := managed.inner.(*mcp.CommandTransport)
	if !ok {
		t.Fatalf("inner type = %T", managed.inner)
	}
	env := envMap(command.Command.Env)
	if _, ok := env["OUTPOST_TEST_STRIP"]; ok {
		t.Fatal("referenced credential variable leaked into the child environment")
	}
	if _, ok := env["OUTPOST_TEST_UNUSED"]; ok {
		t.Fatal("declared credential variable leaked into the child environment")
	}
	if env["OUTPOST_TEST_KEEP"] != "keep" {
		t.Fatal("non-credential environment variable was removed")
	}
	if env["API_KEY"] != "strip-secret" {
		t.Fatalf("API_KEY = %q", env["API_KEY"])
	}
	if env["KEPT"] != "configured" {
		t.Fatalf("KEPT = %q", env["KEPT"])
	}
}

func TestBuildTransportBearerAuth(t *testing.T) {
	t.Setenv("OUTPOST_TEST_BEARER", "bearer-secret")
	cfg := config.Default()
	cfg.Credentials["token"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_BEARER"}
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Auth:      config.Auth{Type: config.AuthTypeBearer, Token: "${credential:token}"},
	}
	creds, err := resolver.New(cfg.Expanded(), "/tmp/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := buildTransport(context.Background(), "remote", *cfg.Servers["remote"], creds, "/tmp/config.yaml", config.Sandbox{Mode: config.SandboxModeOff}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	streamable, ok := transport.(*mcp.StreamableClientTransport)
	if !ok {
		t.Fatalf("transport type = %T", transport)
	}
	header, ok := streamable.HTTPClient.Transport.(*headerTransport)
	if !ok {
		t.Fatalf("HTTP transport type = %T", streamable.HTTPClient.Transport)
	}
	if header.headers["Authorization"] != "Bearer bearer-secret" {
		t.Fatalf("Authorization = %q", header.headers["Authorization"])
	}
}

func TestBuildTransportConvertsURLUserinfo(t *testing.T) {
	srv := config.Server{
		Transport: config.TransportHTTP,
		URL:       "https://user:pass@example.com/mcp",
	}
	transport, err := buildTransport(context.Background(), "remote", srv, nil, "/tmp/config.yaml", config.Sandbox{Mode: config.SandboxModeOff}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	streamable, ok := transport.(*mcp.StreamableClientTransport)
	if !ok {
		t.Fatalf("transport type = %T", transport)
	}
	if strings.Contains(streamable.Endpoint, "pass") {
		t.Fatalf("endpoint still contains userinfo: %q", streamable.Endpoint)
	}
	header, ok := streamable.HTTPClient.Transport.(*headerTransport)
	if !ok {
		t.Fatalf("HTTP transport type = %T", streamable.HTTPClient.Transport)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
	if header.headers["Authorization"] != want {
		t.Fatalf("Authorization = %q", header.headers["Authorization"])
	}
}

func TestBuildTransportOAuthRuntimeHandler(t *testing.T) {
	cfg := config.Default()
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Auth:      config.Auth{Type: config.AuthTypeOAuth, ClientID: "client"},
	}
	creds, err := resolver.New(cfg.Expanded(), "/tmp/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := buildTransport(context.Background(), "remote", *cfg.Servers["remote"], creds, "/tmp/config.yaml", config.Sandbox{Mode: config.SandboxModeOff}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	streamable, ok := transport.(*mcp.StreamableClientTransport)
	if !ok {
		t.Fatalf("transport type = %T", transport)
	}
	handler, ok := streamable.OAuthHandler.(*oauth.RuntimeHandler)
	if !ok {
		t.Fatalf("OAuth handler type = %T", streamable.OAuthHandler)
	}
	if !handler.AuthRequired() {
		t.Fatal("expected the missing token to require authorization")
	}
}

func envMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			out[kv[:i]] = kv[i+1:]
		}
	}
	return out
}
