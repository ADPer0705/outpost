package resolver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

func testConfig(t *testing.T) (*config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Servers = map[string]*config.Server{}
	return cfg, path
}

func TestResolveEnvAndStripNames(t *testing.T) {
	t.Setenv("OUTPOST_TEST_API_KEY", "api-secret")
	cfg, path := testConfig(t)
	cfg.Credentials["api"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_API_KEY"}
	cfg.Servers["echo"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportStdio,
		Command:   "/bin/echo",
		Env:       map[string]string{"API_KEY": "Bearer ${credential:api}"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	values, err := r.Resolve(context.Background(), "echo")
	if err != nil {
		t.Fatal(err)
	}
	if got := values.Env["API_KEY"]; got != "Bearer api-secret" {
		t.Fatalf("env = %q", got)
	}
	names := r.EnvNamesToStrip()
	if len(names) != 1 || names[0] != "OUTPOST_TEST_API_KEY" {
		t.Fatalf("strip names = %v", names)
	}
}

func TestResolveFileRotation(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretPath, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, path := testConfig(t)
	cfg.Credentials["api"] = &config.Credential{Source: config.CredentialSourceFile, Path: secretPath}
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Headers:   map[string]string{"X-API-Key": "${credential:api}"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	values, err := r.Resolve(context.Background(), "remote")
	if err != nil {
		t.Fatal(err)
	}
	if values.Headers["X-API-Key"] != "first" {
		t.Fatalf("first value = %q", values.Headers["X-API-Key"])
	}
	if err := os.WriteFile(secretPath, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err = r.Resolve(context.Background(), "remote")
	if err != nil {
		t.Fatal(err)
	}
	if values.Headers["X-API-Key"] != "second" {
		t.Fatalf("rotated value = %q", values.Headers["X-API-Key"])
	}
}

func TestResolveBearerAndOAuthSecrets(t *testing.T) {
	t.Setenv("OUTPOST_TEST_BEARER", "bearer-secret")
	t.Setenv("OUTPOST_TEST_CLIENT", "client-secret")
	cfg, path := testConfig(t)
	cfg.Credentials["bearer"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_BEARER"}
	cfg.Credentials["client"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_CLIENT"}
	cfg.Servers["bearer"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Auth:      config.Auth{Type: config.AuthTypeBearer, Token: "${credential:bearer}"},
	}
	cfg.Servers["oauth"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.org/mcp",
		Auth: config.Auth{
			Type:         config.AuthTypeOAuth,
			ClientID:     "client-id",
			ClientSecret: "${credential:client}",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := r.Resolve(context.Background(), "bearer")
	if err != nil {
		t.Fatal(err)
	}
	if bearer.BearerToken != credential.Secret("bearer-secret") {
		t.Fatal("bearer token was not resolved")
	}
	oauthValues, err := r.Resolve(context.Background(), "oauth")
	if err != nil {
		t.Fatal(err)
	}
	if !oauthValues.HasOAuthClientSecret || oauthValues.OAuthClientSecret != credential.Secret("client-secret") {
		t.Fatal("OAuth client secret was not resolved")
	}
}

func TestPreflightOnlyEnabledServers(t *testing.T) {
	cfg, path := testConfig(t)
	cfg.Credentials["api"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_MISSING_PREFLIGHT"}
	cfg.Servers["enabled"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Headers:   map[string]string{"X-API-Key": "${credential:api}"},
	}
	cfg.Servers["disabled"] = &config.Server{
		Enabled:   false,
		Transport: config.TransportHTTP,
		URL:       "https://example.org/mcp",
		Headers:   map[string]string{"X-API-Key": "${credential:api}"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	err = r.Preflight(context.Background())
	if err == nil || !strings.Contains(err.Error(), "enabled") {
		t.Fatalf("Preflight error = %v", err)
	}
	cfg.Servers["enabled"].Enabled = false
	r, err = New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Preflight(context.Background()); err != nil {
		t.Fatalf("disabled preflight: %v", err)
	}
}

func TestResolveRejectsControlCharacters(t *testing.T) {
	t.Setenv("OUTPOST_TEST_CONTROL", "bad\r\nvalue")
	cfg, path := testConfig(t)
	cfg.Credentials["api"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_CONTROL"}
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Headers:   map[string]string{"X-API-Key": "${credential:api}"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), "remote"); err == nil {
		t.Fatal("expected an error for a header value containing CRLF")
	}
}

func TestResolveIgnoresIrrelevantFields(t *testing.T) {
	cfg, path := testConfig(t)
	cfg.Credentials["missing"] = &config.Credential{Source: config.CredentialSourceEnv, Name: "OUTPOST_TEST_IRRELEVANT_MISSING"}
	cfg.Servers["remote"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
		Env:       map[string]string{"KEY": "${credential:missing}"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg.Expanded(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), "remote"); err != nil {
		t.Fatalf("HTTP env should not be resolved: %v", err)
	}
}

func TestNewRejectsUnexpandedPath(t *testing.T) {
	cfg, path := testConfig(t)
	cfg.Credentials["api"] = &config.Credential{Source: config.CredentialSourceFile, Path: "${OUTPOST_TEST_FILE}"}
	if _, err := New(cfg, path); err == nil {
		t.Fatal("expected an error for an unexpanded file path")
	}
}
