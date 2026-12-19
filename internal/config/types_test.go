package config

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

func assertAllSnakeCaseKeys(t *testing.T, path string, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "" {
				t.Fatalf("empty JSON key at %s", path)
			}
			for _, r := range k {
				if unicode.IsUpper(r) {
					t.Fatalf("unexpected non-snake_case JSON key %q at %s", k, path)
				}
			}
			assertAllSnakeCaseKeys(t, path+"."+k, child)
		}
	case []any:
		for i, item := range x {
			assertAllSnakeCaseKeys(t, path+"[]", item)
			_ = i
		}
	}
}

func TestConfigSnakeCaseJSONTagsAndTokenHashOmitted(t *testing.T) {
	cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
	cfg.Server.UIListen = "127.0.0.1:30001"
	cfg.Server.AllowedHosts = []string{"127.0.0.1:30000"}
	cfg.Server.AllowedOrigins = []string{"http://localhost:30001"}
	cfg.Server.RequireSessionID = true
	cfg.Auth.Clients = []ClientConfig{
		{
			ID:            "agent-1",
			TokenHash:     "sha256:" + strings.Repeat("a", 64),
			PolicyProfile: "dev-standard",
		},
	}
	cfg.Upstreams["stdio_srv"] = UpstreamConfig{
		Transport:     "stdio",
		Command:       "/usr/bin/true",
		Args:          []string{"--ok"},
		Env:           map[string]string{"api_key": "secret://k"},
		Trust:         "trusted",
		Sensitivity:   "internal",
		AllowLoopback: true,
		Sandbox: SandboxConfig{
			Enabled:        true,
			ROBinds:        []string{"/usr"},
			RWBinds:        []string{"/tmp/rw"},
			Network:        true,
			AllowedDomains: []string{"api.example.com"},
			MemoryMaxMB:    256,
			MaxOpenFiles:   64,
			Seccomp:        new(true),
			Landlock:       new(true),
		},
		Lifecycle: LifecycleConfig{
			Mode:          "on_demand",
			IdleTimeout:   "5m",
			MaxRestarts:   3,
			RestartWindow: "1m",
		},
	}
	cfg.Upstreams["http_srv"] = UpstreamConfig{
		Transport:     "streamable_http",
		URL:           "https://mcp.example.com/mcp",
		Headers:       map[string]string{"x_token": "secret://h"},
		AllowLoopback: true,
		TLS: TLSConfig{
			CAFile:     "/etc/ssl/ca.pem",
			ClientCert: "/etc/ssl/c.pem",
			ClientKey:  "/etc/ssl/k.pem",
		},
		OAuth: &OAuthConfig{
			TokenURL:     "https://auth.example.com/token",
			ClientID:     "cid",
			ClientSecret: "secret://oauth",
			Resource:     "https://mcp.example.com",
			Scopes:       []string{"read"},
			GrantType:    "token_exchange",
			SubjectToken: "secret://sub",
		},
	}
	cfg.Policies["dev-standard"] = PolicyProfile{
		Default: "deny",
		Rules: []PolicyRule{
			{Upstream: "stdio_srv", Tools: []string{"read_*"}, Action: "allow", MaxTier: "TIER_0_READ"},
		},
	}
	cfg.Security.AcceptedRisks = []AcceptedRiskConfig{
		{Code: "UNSANDBOXED_STDIO", Target: "upstreams.stdio_srv", Reason: "test"},
	}
	cfg.Security.TOFU.PinNewAsQuarantined = true
	cfg.Security.Detector = DetectorConfig{Enabled: true, ModelDir: "/tmp/m", FailMode: "closed"}
	cfg.Security.HITL = HITLConfig{Timeout: "90s", NotifyDesktop: true, RequireTOTPForDestructive: true}

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal(Config): %v", err)
	}
	if strings.Contains(string(raw), "token_hash") || strings.Contains(string(raw), strings.Repeat("a", 64)) {
		t.Fatalf("ClientConfig.TokenHash must never be serialized to JSON: %s", raw)
	}

	var tree map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatalf("json.Unmarshal map: %v", err)
	}
	assertAllSnakeCaseKeys(t, "config", tree)

	var roundTrip Config
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("json.Unmarshal(Config): %v", err)
	}
	if roundTrip.Server.UIListen != "127.0.0.1:30001" ||
		!roundTrip.Security.HITL.RequireTOTPForDestructive ||
		roundTrip.Upstreams["stdio_srv"].Sandbox.MemoryMaxMB != 256 ||
		roundTrip.Upstreams["http_srv"].OAuth.ClientSecret != "secret://oauth" ||
		roundTrip.Policies["dev-standard"].Rules[0].MaxTier != "TIER_0_READ" {
		t.Fatalf("Config JSON round-trip mismatch: %+v", roundTrip)
	}
	if len(roundTrip.Auth.Clients) != 1 || roundTrip.Auth.Clients[0].TokenHash != "" {
		t.Fatalf("expected omitted TokenHash on round-trip, got %+v", roundTrip.Auth.Clients)
	}
}
