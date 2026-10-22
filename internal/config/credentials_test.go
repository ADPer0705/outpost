package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialConfigRoundTripAndExpansion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	secretPath := filepath.Join(dir, "secret")
	cfg := Default()
	cfg.Credentials["env"] = &Credential{Source: CredentialSourceEnv, Name: "OUTPOST_TEST_ENV"}
	cfg.Credentials["file"] = &Credential{Source: CredentialSourceFile, Path: "${OUTPOST_TEST_CRED_DIR}/secret"}
	t.Setenv("OUTPOST_TEST_CRED_DIR", dir)
	cfg.Servers["local"] = &Server{
		Enabled:   true,
		Transport: TransportStdio,
		Command:   "/bin/echo",
		Env:       map[string]string{"API_KEY": "${credential:env}"},
	}
	cfg.Servers["remote"] = &Server{
		Enabled:   true,
		Transport: TransportHTTP,
		URL:       "https://example.com/mcp",
		Headers:   map[string]string{"X-API-Key": "${credential:file}"},
		Auth:      Auth{Type: AuthTypeBearer, Token: "${credential:env}"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "${credential:env}") || !strings.Contains(string(data), "${credential:file}") {
		t.Fatalf("saved config lost credential references:\n%s", data)
	}
	if !strings.Contains(string(data), "${OUTPOST_TEST_CRED_DIR}") {
		t.Fatalf("saved config lost environment reference:\n%s", data)
	}

	loaded, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Credentials["file"].Path; got != "${OUTPOST_TEST_CRED_DIR}/secret" {
		t.Fatalf("loaded path = %q", got)
	}
	expanded := loaded.Expanded()
	if got := expanded.Credentials["file"].Path; got != secretPath {
		t.Fatalf("expanded path = %q, want %q", got, secretPath)
	}
	if got := expanded.Servers["remote"].Auth.Token; got != "${credential:env}" {
		t.Fatalf("expanded auth token = %q", got)
	}
	if got := loaded.Credentials["file"].Path; got != "${OUTPOST_TEST_CRED_DIR}/secret" {
		t.Fatalf("Expanded mutated the loaded config: %q", got)
	}
}

func TestValidateCredentialReferences(t *testing.T) {
	base := func() *Config {
		cfg := Default()
		cfg.Credentials["api"] = &Credential{Source: CredentialSourceEnv, Name: "OUTPOST_TEST_API"}
		return cfg
	}

	valid := base()
	valid.Servers["local"] = &Server{
		Enabled:   true,
		Transport: TransportStdio,
		Command:   "/bin/echo",
		Env:       map[string]string{"API_KEY": "${credential:api}"},
	}
	valid.Servers["remote"] = &Server{
		Enabled:   true,
		Transport: TransportHTTP,
		URL:       "https://example.com/mcp",
		Headers:   map[string]string{"X-Key": "prefix-${credential:api}-suffix"},
		Auth:      Auth{Type: AuthTypeBearer, Token: "${credential:api}"},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid references rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name: "unknown env reference",
			mutate: func(cfg *Config) {
				cfg.Servers["local"] = &Server{Enabled: true, Transport: TransportStdio, Command: "/bin/echo", Env: map[string]string{"KEY": "${credential:missing}"}}
			},
			want: "unknown credential",
		},
		{
			name: "malformed reference",
			mutate: func(cfg *Config) {
				cfg.Servers["local"] = &Server{Enabled: true, Transport: TransportStdio, Command: "/bin/echo", Env: map[string]string{"KEY": "${credential:}"}}
			},
			want: "malformed",
		},
		{
			name: "command",
			mutate: func(cfg *Config) {
				cfg.Servers["local"] = &Server{Enabled: true, Transport: TransportStdio, Command: "${credential:api}"}
			},
			want: "command must not contain",
		},
		{
			name: "url",
			mutate: func(cfg *Config) {
				cfg.Servers["remote"] = &Server{Enabled: true, Transport: TransportHTTP, URL: "https://${credential:api}@example.com/mcp"}
			},
			want: "url must not contain",
		},
		{
			name: "argument",
			mutate: func(cfg *Config) {
				cfg.Servers["local"] = &Server{Enabled: true, Transport: TransportStdio, Command: "/bin/echo", Args: []string{"${credential:api}"}}
			},
			want: "args[0] must not contain",
		},
		{
			name: "env key",
			mutate: func(cfg *Config) {
				cfg.Servers["local"] = &Server{Enabled: true, Transport: TransportStdio, Command: "/bin/echo", Env: map[string]string{"${credential:api}": "x"}}
			},
			want: "env variable name must not contain",
		},
		{
			name: "credential file path",
			mutate: func(cfg *Config) {
				cfg.Credentials["file"] = &Credential{Source: CredentialSourceFile, Path: "${credential:api}"}
			},
			want: "path must not contain",
		},
		{
			name: "client id",
			mutate: func(cfg *Config) {
				cfg.Servers["remote"] = &Server{Enabled: true, Transport: TransportHTTP, URL: "https://example.com/mcp", Auth: Auth{Type: AuthTypeOAuth, ClientID: "${credential:api}"}}
			},
			want: "client_id must not contain",
		},
		{
			name: "scope",
			mutate: func(cfg *Config) {
				cfg.Servers["remote"] = &Server{Enabled: true, Transport: TransportHTTP, URL: "https://example.com/mcp", Auth: Auth{Type: AuthTypeOAuth, Scopes: []string{"${credential:api}"}}}
			},
			want: "scopes[0] must not contain",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base()
			cfg.Servers["placeholder"] = &Server{Enabled: false, Transport: TransportHTTP, URL: "https://example.com/mcp"}
			tt.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestValidateAuth(t *testing.T) {
	base := func() *Config {
		cfg := Default()
		cfg.Credentials["api"] = &Credential{Source: CredentialSourceEnv, Name: "OUTPOST_TEST_API"}
		cfg.Servers["remote"] = &Server{
			Enabled:   true,
			Transport: TransportHTTP,
			URL:       "https://example.com/mcp",
		}
		return cfg
	}
	tests := []struct {
		name   string
		auth   Auth
		mutate func(*Config)
		want   string
	}{
		{name: "bearer ok", auth: Auth{Type: AuthTypeBearer, Token: "${credential:api}"}},
		{name: "bearer multiple", auth: Auth{Type: AuthTypeBearer, Token: "${credential:api}${credential:api}"}, want: "exactly one"},
		{name: "bearer unknown", auth: Auth{Type: AuthTypeBearer, Token: "${credential:missing}"}, want: "unknown credential"},
		{name: "bearer client id", auth: Auth{Type: AuthTypeBearer, Token: "${credential:api}", ClientID: "x"}, want: "only supports auth.token"},
		{name: "oauth dcr ok", auth: Auth{Type: AuthTypeOAuth}},
		{name: "oauth preregistered ok", auth: Auth{Type: AuthTypeOAuth, ClientID: "client"}},
		{name: "oauth secret without id", auth: Auth{Type: AuthTypeOAuth, ClientSecret: "${credential:api}"}, want: "requires auth.client_id"},
		{name: "oauth secret ok", auth: Auth{Type: AuthTypeOAuth, ClientID: "client", ClientSecret: "${credential:api}"}},
		{name: "oauth redirect remote", auth: Auth{Type: AuthTypeOAuth, RedirectURL: "https://example.com/callback"}, want: "scheme must be http"},
		{name: "oauth redirect https", auth: Auth{Type: AuthTypeOAuth, RedirectURL: "https://127.0.0.1/callback"}, want: "scheme must be http"},
		{name: "oauth redirect query", auth: Auth{Type: AuthTypeOAuth, RedirectURL: "http://127.0.0.1/callback?x=1"}, want: "query and fragment"},
		{name: "oauth duplicate scope", auth: Auth{Type: AuthTypeOAuth, Scopes: []string{"read", "read"}}, want: "duplicate"},
		{name: "oauth scope whitespace", auth: Auth{Type: AuthTypeOAuth, Scopes: []string{"read write"}}, want: "not a valid scope"},
		{name: "unknown type", auth: Auth{Type: "basic"}, want: "unknown auth type"},
		{
			name: "authorization header conflict",
			auth: Auth{Type: AuthTypeBearer, Token: "${credential:api}"},
			mutate: func(cfg *Config) {
				cfg.Servers["remote"].Headers = map[string]string{"authorization": "Bearer x"}
			},
			want: "must not set Authorization",
		},
		{
			name: "url userinfo conflict",
			auth: Auth{Type: AuthTypeBearer, Token: "${credential:api}"},
			mutate: func(cfg *Config) {
				cfg.Servers["remote"].URL = "https://user:pass@example.com/mcp"
			},
			want: "url userinfo",
		},
		{
			name: "url userinfo with authorization header",
			mutate: func(cfg *Config) {
				cfg.Servers["remote"].URL = "https://user:pass@example.com/mcp"
				cfg.Servers["remote"].Headers = map[string]string{"Authorization": "Bearer legacy"}
			},
			want: "url userinfo cannot be combined with an Authorization header",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base()
			cfg.Servers["remote"].Auth = tt.auth
			if tt.mutate != nil {
				tt.mutate(cfg)
			}
			err := cfg.Validate()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("valid auth rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestOAuthTokenPath(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	got, err := OAuthTokenPath(configPath, Auth{Type: AuthTypeOAuth}, "remote")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, DefaultOAuthDir, "remote.json"); got != want {
		t.Fatalf("default path = %q, want %q", got, want)
	}
	got, err = OAuthTokenPath(configPath, Auth{Type: AuthTypeOAuth, TokenFile: "tokens/remote.json"}, "remote")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "tokens", "remote.json"); got != want {
		t.Fatalf("relative path = %q, want %q", got, want)
	}
	absolute := filepath.Join(dir, "absolute.json")
	got, err = OAuthTokenPath(configPath, Auth{Type: AuthTypeOAuth, TokenFile: absolute}, "remote")
	if err != nil {
		t.Fatal(err)
	}
	if got != absolute {
		t.Fatalf("absolute path = %q, want %q", got, absolute)
	}
}

func TestValidateOAuthTokenPaths(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	cfg := Default()
	cfg.Servers["a"] = &Server{Enabled: true, Transport: TransportHTTP, URL: "https://a.example/mcp", Auth: Auth{Type: AuthTypeOAuth}}
	cfg.Servers["b"] = &Server{Enabled: true, Transport: TransportHTTP, URL: "https://b.example/mcp", Auth: Auth{Type: AuthTypeOAuth, TokenFile: "oauth/a.json"}}
	if err := cfg.ValidateOAuthTokenPaths(configPath); err == nil {
		t.Fatal("expected a duplicate token path error")
	}
	cfg.Servers["b"].Auth.TokenFile = "oauth/b.json"
	if err := cfg.ValidateOAuthTokenPaths(configPath); err != nil {
		t.Fatalf("distinct token paths rejected: %v", err)
	}
}

func TestRedactedAuthAndURL(t *testing.T) {
	cfg := Default()
	cfg.Credentials["api"] = &Credential{Source: CredentialSourceEnv, Name: "OUTPOST_TEST_API"}
	cfg.Servers["remote"] = &Server{
		Enabled:   true,
		Transport: TransportHTTP,
		URL:       "https://user:password@example.com/mcp",
		Auth: Auth{
			Type:         AuthTypeOAuth,
			ClientID:     "client",
			ClientSecret: "${credential:api}",
		},
	}
	redacted := cfg.Redacted()
	srv := redacted.Servers["remote"]
	if strings.Contains(srv.URL, "password") || strings.Contains(srv.URL, "user") {
		t.Fatalf("redacted URL = %q", srv.URL)
	}
	if srv.Auth.ClientSecret == cfg.Servers["remote"].Auth.ClientSecret {
		t.Fatal("OAuth client secret was not redacted")
	}
	if srv.Auth.ClientID != "client" {
		t.Fatalf("client ID was unexpectedly redacted: %q", srv.Auth.ClientID)
	}
	if cfg.Servers["remote"].URL != "https://user:password@example.com/mcp" {
		t.Fatal("Redacted mutated the original config")
	}
}

func TestLegacyAuthorizationHeaderRemainsValid(t *testing.T) {
	cfg := Default()
	cfg.Servers["remote"] = &Server{
		Enabled:   true,
		Transport: TransportHTTP,
		URL:       "https://example.com/mcp",
		Headers:   map[string]string{"Authorization": "Bearer legacy"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("legacy Authorization header rejected: %v", err)
	}
}

func TestValidateLoopbackRedirectURL(t *testing.T) {
	valid := []string{
		"",
		"http://127.0.0.1:8080/callback",
		"http://localhost:0/callback",
		"http://[::1]:9000/callback",
		"http://${OUTPOST_CALLBACK}/callback",
	}
	for _, raw := range valid {
		if err := ValidateLoopbackRedirectURL(raw); err != nil {
			t.Errorf("ValidateLoopbackRedirectURL(%q) = %v", raw, err)
		}
	}
	invalid := []string{
		"https://127.0.0.1/callback",
		"http://example.com/callback",
		"http://0.0.0.0/callback",
		"http://127.0.0.1/callback?x=1",
		"http://user:pass@127.0.0.1/callback",
		"http://127.0.0.1/call back",
	}
	for _, raw := range invalid {
		if err := ValidateLoopbackRedirectURL(raw); err == nil {
			t.Errorf("ValidateLoopbackRedirectURL(%q) succeeded", raw)
		}
	}
}
