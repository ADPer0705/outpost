package transport

import (
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestBwrapArgsDoNotLeakSecretsInCmdline(t *testing.T) {
	secret := "ghp_super_secret_token_value"
	cfg := config.UpstreamConfig{
		Transport: "stdio",
		Command:   "/usr/bin/env",
		Sandbox: config.SandboxConfig{
			Enabled:        true,
			ROBinds:        []string{"/usr"},
			Network:        true,
			AllowedDomains: []string{"api.github.com"},
		},
	}
	tr := NewStdioTransport("github", cfg, map[string]string{
		"GITHUB_TOKEN": secret,
	})

	args := tr.buildBwrapArgs(nil, nil)
	joined := strings.Join(args, " ")
	if strings.Contains(joined, secret) || strings.Contains(joined, "--setenv") {
		t.Fatalf("bwrap CLI args leaked secret or used --setenv: %s", joined)
	}
	if !slices.Contains(args, "--unshare-net") {
		t.Fatalf("expected --unshare-net when allowed_domains is configured, got %v", args)
	}

	env := tr.buildSandboxEnv(nil)
	if !slices.Contains(env, "GITHUB_TOKEN="+secret) {
		t.Fatalf("expected secret passed cleanly via cmd.Env, got %v", env)
	}
}

func TestValidateEnvRejectsFlagLikeKeys(t *testing.T) {
	if err := validateEnvMap(map[string]string{"--bad": "1"}); err == nil {
		t.Fatal("expected flag-like env var name to fail validation")
	}
	if err := validateEnvMap(map[string]string{"A=B": "1"}); err == nil {
		t.Fatal("expected env var name with '=' to fail validation")
	}
}
