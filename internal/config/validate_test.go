package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRejectsInvalidUpstreamNamesAndDuplicateKeys(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "double underscore upstream",
			yaml: "upstreams:\n  a__b:\n    transport: stdio\n    command: /bin/true\n",
			want: "invalid upstream name",
		},
		{
			name: "empty upstream name",
			yaml: "upstreams:\n  \"\":\n    transport: stdio\n    command: /bin/true\n",
			want: "invalid upstream name",
		},
		{
			name: "whitespace upstream name",
			yaml: "upstreams:\n  \"   \":\n    transport: stdio\n    command: /bin/true\n",
			want: "invalid upstream name",
		},
		{
			name: "untrimmed upstream name",
			yaml: "upstreams:\n  \" github\":\n    transport: stdio\n    command: /bin/true\n",
			want: "invalid upstream name",
		},
		{
			name: "duplicate yaml key",
			yaml: "server:\n  listen: 127.0.0.1:30000\n  listen: 127.0.0.1:30001\n",
			want: "already defined",
		},
		{
			name: "unknown yaml field",
			yaml: "strict_audit_boot: true\n",
			want: "not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "outpost.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestExampleConfigValid(t *testing.T) {
	cfg, err := Load("outpost.example.yaml")
	if err != nil {
		t.Fatalf("Load(outpost.example.yaml): %v", err)
	}
	if len(cfg.Upstreams) == 0 || len(cfg.Policies) == 0 {
		t.Fatalf("expected non-empty example upstreams and policies")
	}
}

func TestConfigValidate(t *testing.T) {
	var nilCfg *Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("expected nil Config.Validate() to fail")
	}

	validHash1 := "sha256:" + strings.Repeat("a", 64)
	validHash2 := "sha256:" + strings.Repeat("b", 64)

	// Valid config with glob policy upstream and empty optional enums
	// round-trips cleanly via Save/Load.
	validCfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
	validCfg.Auth.Clients = []ClientConfig{
		{ID: "c1", TokenHash: validHash1, PolicyProfile: "glob-profile"},
	}
	validCfg.Policies["glob-profile"] = PolicyProfile{
		Default: "deny",
		Rules: []PolicyRule{
			{Upstream: "mock*", Tools: []string{"read_*"}, Action: "allow"},
		},
	}
	validCfg.Upstreams["remote"] = UpstreamConfig{
		Transport: "streamable_http",
		URL:       "https://mcp.example.com/mcp",
		OAuth: &OAuthConfig{
			TokenURL: "https://auth.example.com/token",
			ClientID: "cid",
		},
	}
	cfgPath := filepath.Join(t.TempDir(), "outpost.yaml")
	if err := Save(cfgPath, validCfg); err != nil {
		t.Fatalf("Save validCfg: %v", err)
	}
	if _, err := Load(cfgPath); err != nil {
		t.Fatalf("Load validCfg: %v", err)
	}

	newValidateCfg := func() *Config {
		cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
		cfg.Upstreams["test-stdio"] = UpstreamConfig{
			Transport:   "stdio",
			Command:     "/bin/true",
			Trust:       "trusted",
			Sensitivity: "internal",
			Lifecycle: LifecycleConfig{
				Mode:          "on_demand",
				IdleTimeout:   "10m",
				MaxRestarts:   5,
				RestartWindow: "1m",
			},
		}
		return cfg
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name: "invalid server listen missing port",
			mutate: func(c *Config) {
				c.Server.Listen = "127.0.0.1"
			},
			want: "server.listen",
		},
		{
			name: "invalid server listen port out of range",
			mutate: func(c *Config) {
				c.Server.Listen = "127.0.0.1:70000"
			},
			want: "port must be an integer between 0 and 65535",
		},
		{
			name: "empty server allowed_hosts entry",
			mutate: func(c *Config) {
				c.Server.AllowedHosts = []string{"localhost", " "}
			},
			want: "server.allowed_hosts[1]",
		},
		{
			name: "empty server allowed_origins entry",
			mutate: func(c *Config) {
				c.Server.AllowedOrigins = []string{""}
			},
			want: "server.allowed_origins[0]",
		},
		{
			name: "empty client id",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{
					{ID: " ", TokenHash: validHash1, PolicyProfile: "dev-standard"},
				}
			},
			want: "non-empty without surrounding whitespace",
		},
		{
			name: "untrimmed client id",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{
					{ID: " c1", TokenHash: validHash1, PolicyProfile: "dev-standard"},
				}
			},
			want: "without surrounding whitespace",
		},
		{
			name: "duplicate client id",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{
					{ID: "c1", TokenHash: validHash1, PolicyProfile: "dev-standard"},
					{ID: "c1", TokenHash: validHash2, PolicyProfile: "dev-standard"},
				}
			},
			want: "duplicate client id",
		},
		{
			name: "missing sha256 prefix",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{
					{ID: "c1", TokenHash: "abcdef", PolicyProfile: "dev-standard"},
				}
			},
			want: "sha256:",
		},
		{
			name: "bare sha256 prefix",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{
					{ID: "c1", TokenHash: "sha256:", PolicyProfile: "dev-standard"},
				}
			},
			want: "sha256:",
		},
		{
			name: "uppercase token hash",
			mutate: func(c *Config) {
				upper := "sha256:" + strings.Repeat("A", 64)
				c.Auth.Clients = []ClientConfig{
					{ID: "c1", TokenHash: upper, PolicyProfile: "dev-standard"},
				}
			},
			want: "lowercase",
		},
		{
			name: "unknown client policy_profile",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{
					{ID: "c1", TokenHash: validHash1, PolicyProfile: "missing"},
				}
			},
			want: "unknown policy_profile",
		},
		{
			name: "invalid transport",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Transport = "grpc"
				c.Upstreams["test-stdio"] = u
			},
			want: "transport",
		},
		{
			name: "invalid streamable_http url scheme",
			mutate: func(c *Config) {
				c.Upstreams["bad-http"] = UpstreamConfig{
					Transport: "streamable_http",
					URL:       "ftp://mcp.example.com/mcp",
				}
			},
			want: "http or https URL",
		},
		{
			name: "partial mTLS client cert without key",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.TLS = TLSConfig{ClientCert: "/etc/ssl/client.crt"}
				c.Upstreams["test-stdio"] = u
			},
			want: "client_cert and upstreams.test-stdio.tls.client_key",
		},
		{
			name: "partial mTLS client key without cert",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.TLS = TLSConfig{ClientKey: "/etc/ssl/client.key"}
				c.Upstreams["test-stdio"] = u
			},
			want: "client_cert and upstreams.test-stdio.tls.client_key",
		},
		{
			name: "empty sandbox ro_binds entry",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Sandbox.ROBinds = []string{"/usr", " "}
				c.Upstreams["test-stdio"] = u
			},
			want: "sandbox.ro_binds[1]",
		},
		{
			name: "invalid trust",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Trust = "TRUSTED"
				c.Upstreams["test-stdio"] = u
			},
			want: "trust",
		},
		{
			name: "invalid sensitivity",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Sensitivity = "top_secret"
				c.Upstreams["test-stdio"] = u
			},
			want: "sensitivity",
		},
		{
			name: "invalid lifecycle mode",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Lifecycle.Mode = "on-demand"
				c.Upstreams["test-stdio"] = u
			},
			want: "lifecycle.mode",
		},
		{
			name: "malformed idle_timeout",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Lifecycle.IdleTimeout = "10mins"
				c.Upstreams["test-stdio"] = u
			},
			want: "idle_timeout",
		},
		{
			name: "non-positive restart_window",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.Lifecycle.RestartWindow = "0s"
				c.Upstreams["test-stdio"] = u
			},
			want: "must be positive",
		},
		{
			name: "invalid oauth grant_type",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.OAuth = &OAuthConfig{
					GrantType: "implicit",
					TokenURL:  "https://auth.example.com/token",
				}
				c.Upstreams["test-stdio"] = u
			},
			want: "oauth.grant_type",
		},
		{
			name: "invalid oauth token_url",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.OAuth = &OAuthConfig{TokenURL: "not-a-url"}
				c.Upstreams["test-stdio"] = u
			},
			want: "oauth.token_url",
		},
		{
			name: "empty oauth scopes entry",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.OAuth = &OAuthConfig{
					TokenURL: "https://auth.example.com/token",
					Scopes:   []string{"read", " "},
				}
				c.Upstreams["test-stdio"] = u
			},
			want: "oauth.scopes[1]",
		},
		{
			name: "token_exchange missing subject_token",
			mutate: func(c *Config) {
				u := c.Upstreams["test-stdio"]
				u.OAuth = &OAuthConfig{
					GrantType: "token_exchange",
					TokenURL:  "https://auth.example.com/token",
				}
				c.Upstreams["test-stdio"] = u
			},
			want: "oauth.subject_token",
		},
		{
			name: "empty policy profile name",
			mutate: func(c *Config) {
				c.Policies[" "] = PolicyProfile{Default: "deny"}
			},
			want: "policy profile name",
		},
		{
			name: "untrimmed policy profile name",
			mutate: func(c *Config) {
				c.Policies[" dev"] = PolicyProfile{Default: "deny"}
			},
			want: "policy profile name",
		},
		{
			name: "invalid policy default",
			mutate: func(c *Config) {
				p := c.Policies["dev-standard"]
				p.Default = "Allow"
				c.Policies["dev-standard"] = p
			},
			want: "policies.dev-standard.default",
		},
		{
			name: "empty policy rule upstream",
			mutate: func(c *Config) {
				p := c.Policies["dev-standard"]
				p.Rules = []PolicyRule{
					{Upstream: "", Tools: []string{"*"}, Action: "allow"},
				}
				c.Policies["dev-standard"] = p
			},
			want: "rules[0].upstream",
		},
		{
			name: "empty policy rule tools",
			mutate: func(c *Config) {
				p := c.Policies["dev-standard"]
				p.Rules = []PolicyRule{
					{Upstream: "test-stdio", Tools: nil, Action: "allow"},
				}
				c.Policies["dev-standard"] = p
			},
			want: "rules[0].tools must contain",
		},
		{
			name: "empty policy rule tool pattern",
			mutate: func(c *Config) {
				p := c.Policies["dev-standard"]
				p.Rules = []PolicyRule{
					{Upstream: "test-stdio", Tools: []string{" "}, Action: "allow"},
				}
				c.Policies["dev-standard"] = p
			},
			want: "rules[0].tools[0]",
		},
		{
			name: "invalid policy rule action",
			mutate: func(c *Config) {
				p := c.Policies["dev-standard"]
				p.Rules = []PolicyRule{
					{Upstream: "test-stdio", Tools: []string{"*"}, Action: "permit"},
				}
				c.Policies["dev-standard"] = p
			},
			want: "rules[0].action",
		},
		{
			name: "nan semantic suspend threshold",
			mutate: func(c *Config) {
				c.Security.Taint.SemanticSuspendThreshold = math.NaN()
			},
			want: "finite number",
		},
		{
			name: "inf requests per sec",
			mutate: func(c *Config) {
				c.Security.RateLimit.RequestsPerSec = math.Inf(1)
			},
			want: "finite number",
		},
		{
			name: "invalid detector fail_mode",
			mutate: func(c *Config) {
				c.Security.Detector.FailMode = "fail_open"
			},
			want: "fail_mode",
		},
		{
			name: "invalid hitl timeout",
			mutate: func(c *Config) {
				c.Security.HITL.Timeout = "soon"
			},
			want: "security.hitl.timeout",
		},
		{
			name: "non-positive rate_limit loop_window",
			mutate: func(c *Config) {
				c.Security.RateLimit.LoopWindow = "-1s"
			},
			want: "security.rate_limit.loop_window",
		},
		{
			name: "invalid rate_limit idempotency_ttl",
			mutate: func(c *Config) {
				c.Security.RateLimit.IdempotencyTTL = "bad"
			},
			want: "security.rate_limit.idempotency_ttl",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newValidateCfg()
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestConfigValidateUIListen(t *testing.T) {
	validAddrs := []string{
		"",
		"   ",
		"127.0.0.1:30001",
		"[::1]:30001",
		"localhost:30001",
		"LOCALHOST:30001",
		"127.0.0.1:0",
		"[::1]:0",
		"localhost:0",
	}
	for _, addr := range validAddrs {
		t.Run("accept/"+addr, func(t *testing.T) {
			cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
			cfg.Server.UIListen = addr
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() unexpected error for ui_listen=%q: %v", addr, err)
			}
		})
	}

	invalidCases := []struct {
		name string
		addr string
		want string
	}{
		{name: "empty host", addr: ":30001", want: "ui_listen host must be loopback"},
		{name: "wildcard ipv4", addr: "0.0.0.0:30001", want: "ui_listen host must be loopback"},
		{name: "wildcard ipv6", addr: "[::]:30001", want: "ui_listen host must be loopback"},
		{name: "lan ipv4", addr: "192.168.1.10:30001", want: "ui_listen host must be loopback"},
		{name: "external domain", addr: "evil.com:30001", want: "ui_listen host must be loopback"},
		{name: "missing port", addr: "127.0.0.1", want: "invalid server.ui_listen"},
		{name: "port too large", addr: "127.0.0.1:70000", want: "port must be an integer between 0 and 65535"},
		{name: "negative port", addr: "127.0.0.1:-1", want: "port must be an integer between 0 and 65535"},
		{name: "non-numeric port", addr: "127.0.0.1:http", want: "port must be an integer between 0 and 65535"},
	}
	for _, tc := range invalidCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
			cfg.Server.UIListen = tc.addr
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() for ui_listen=%q err = %v, want substring %q", tc.addr, err, tc.want)
			}
		})
	}
}
