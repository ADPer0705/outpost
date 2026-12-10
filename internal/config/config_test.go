package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	t.Setenv("OUTPOST_TEST_SUB", "nested/dir")

	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"~", home},
		{"~/outpost.yaml", filepath.Join(home, "outpost.yaml")},
		{"~/$OUTPOST_TEST_SUB/cfg.yaml", filepath.Join(home, "nested/dir/cfg.yaml")},
		{"/tmp/$OUTPOST_TEST_SUB", "/tmp/nested/dir"},
	}
	for _, tc := range tests {
		if got := ExpandPath(tc.in); got != tc.want {
			t.Errorf("ExpandPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBoolVal(t *testing.T) {
	if !BoolVal(nil, true) || BoolVal(nil, false) {
		t.Fatal("BoolVal(nil, def) did not return default")
	}
	if BoolVal(new(false), true) {
		t.Fatal("BoolVal(&false, true) = true, want false")
	}
	if !BoolVal(new(true), false) {
		t.Fatal("BoolVal(&true, false) = false, want true")
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "outpost.yaml")

	cfg := DefaultConfig("~/cfg", "~/data", filepath.Join(dir, "admin.sock"))
	cfg.Upstreams = nil
	cfg.Policies = nil

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", info.Mode().Perm())
	}

	entries, err := os.ReadDir(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %q", e.Name())
		}
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Upstreams == nil || loaded.Policies == nil {
		t.Fatalf("expected non-nil maps after Load, got Upstreams=%v Policies=%v", loaded.Upstreams, loaded.Policies)
	}
	if loaded.Secrets.MasterKeyPath != "~/cfg/master.key" {
		t.Fatalf("expected unexpanded path preserved, got %q", loaded.Secrets.MasterKeyPath)
	}
	if loaded.Server.Listen != DefaultListenAddr {
		t.Fatalf("unexpected Listen: %q", loaded.Server.Listen)
	}
}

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

func TestDefaultSocketPath(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1234")
	if got, want := DefaultSocketPath(), filepath.Join("/run/user/1234", "outpost", "admin.sock"); got != want {
		t.Fatalf("DefaultSocketPath with XDG_RUNTIME_DIR = %q, want %q", got, want)
	}

	t.Setenv("XDG_RUNTIME_DIR", "relative/runtime")
	gotRelFallback := DefaultSocketPath()
	if !strings.HasPrefix(gotRelFallback, os.TempDir()) || !strings.HasSuffix(gotRelFallback, ".sock") || !strings.Contains(gotRelFallback, "outpost-") {
		t.Fatalf("unexpected fallback DefaultSocketPath for relative XDG_RUNTIME_DIR: %q", gotRelFallback)
	}

	t.Setenv("XDG_RUNTIME_DIR", "")
	gotFallback := DefaultSocketPath()
	if !strings.HasPrefix(gotFallback, os.TempDir()) || !strings.HasSuffix(gotFallback, ".sock") || !strings.Contains(gotFallback, "outpost-") {
		t.Fatalf("unexpected fallback DefaultSocketPath: %q", gotFallback)
	}
}

func TestDefaultConfigExampleFSAllowedDomains(t *testing.T) {
	cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate(): %v", err)
	}
	domains := cfg.Upstreams["example-fs"].Sandbox.AllowedDomains
	if len(domains) != 1 || domains[0] != "registry.npmjs.org" {
		t.Fatalf("example-fs AllowedDomains = %v, want [registry.npmjs.org]", domains)
	}
}

func TestConfigValidate(t *testing.T) {
	var nilCfg *Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("expected nil Config.Validate() to fail")
	}

	validHash1 := "sha256:" + strings.Repeat("a", 64)
	validHash2 := "sha256:" + strings.Repeat("b", 64)

	// Valid config with glob policy upstream and empty optional enums round-trips via Save/Load.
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
		OAuth:     &OAuthConfig{TokenURL: "https://auth.example.com/token", ClientID: "cid"},
	}
	cfgPath := filepath.Join(t.TempDir(), "outpost.yaml")
	if err := Save(cfgPath, validCfg); err != nil {
		t.Fatalf("Save validCfg: %v", err)
	}
	if _, err := Load(cfgPath); err != nil {
		t.Fatalf("Load validCfg: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name: "empty client id",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{{ID: " ", TokenHash: validHash1, PolicyProfile: "dev-standard"}}
			},
			want: "must not be empty",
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
				c.Auth.Clients = []ClientConfig{{ID: "c1", TokenHash: "abcdef", PolicyProfile: "dev-standard"}}
			},
			want: "sha256:",
		},
		{
			name: "bare sha256 prefix",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{{ID: "c1", TokenHash: "sha256:", PolicyProfile: "dev-standard"}}
			},
			want: "sha256:",
		},
		{
			name: "unknown client policy_profile",
			mutate: func(c *Config) {
				c.Auth.Clients = []ClientConfig{{ID: "c1", TokenHash: validHash1, PolicyProfile: "missing"}}
			},
			want: "unknown policy_profile",
		},
		{
			name: "invalid transport",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.Transport = "grpc"
				c.Upstreams["example-fs"] = u
			},
			want: "transport",
		},
		{
			name: "invalid trust",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.Trust = "TRUSTED"
				c.Upstreams["example-fs"] = u
			},
			want: "trust",
		},
		{
			name: "invalid sensitivity",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.Sensitivity = "top_secret"
				c.Upstreams["example-fs"] = u
			},
			want: "sensitivity",
		},
		{
			name: "invalid lifecycle mode",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.Lifecycle.Mode = "on-demand"
				c.Upstreams["example-fs"] = u
			},
			want: "lifecycle.mode",
		},
		{
			name: "malformed idle_timeout",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.Lifecycle.IdleTimeout = "10mins"
				c.Upstreams["example-fs"] = u
			},
			want: "idle_timeout",
		},
		{
			name: "non-positive restart_window",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.Lifecycle.RestartWindow = "0s"
				c.Upstreams["example-fs"] = u
			},
			want: "must be positive",
		},
		{
			name: "invalid oauth grant_type",
			mutate: func(c *Config) {
				u := c.Upstreams["example-fs"]
				u.OAuth = &OAuthConfig{GrantType: "implicit"}
				c.Upstreams["example-fs"] = u
			},
			want: "oauth.grant_type",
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
			name: "invalid policy rule action",
			mutate: func(c *Config) {
				p := c.Policies["dev-standard"]
				p.Rules = []PolicyRule{{Upstream: "example-fs", Tools: []string{"*"}, Action: "permit"}}
				c.Policies["dev-standard"] = p
			},
			want: "rules[0].action",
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
			cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestClientConfigJSONTags(t *testing.T) {
	raw, err := json.Marshal(ClientConfig{
		ID:            "agent1",
		TokenHash:     "sha256:secret_digest",
		PolicyProfile: "dev-standard",
	})
	if err != nil {
		t.Fatalf("json.Marshal(ClientConfig): %v", err)
	}
	got := string(raw)
	if !strings.Contains(got, `"id":"agent1"`) || !strings.Contains(got, `"policy_profile":"dev-standard"`) {
		t.Fatalf("expected snake_case JSON tags, got %s", got)
	}
	if strings.Contains(got, "secret_digest") || strings.Contains(got, "TokenHash") || strings.Contains(got, "token_hash") {
		t.Fatalf("TokenHash leaked in ClientConfig JSON: %s", got)
	}
}
