package transport

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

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

func TestStdioSubprocessNDJSONDrainAndClose(t *testing.T) {
	cfg := config.UpstreamConfig{
		Transport: "stdio",
		Command:   "/bin/sh",
		Args:      []string{"-c", `IFS= read -r line; printf '%s\n' "$line"; printf 'diag-err\n' >&2`},
	}
	tr := NewStdioTransport("echo", cfg, map[string]string{"TEST_VAR": "ok"})
	if err := tr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if tr.PID() <= 0 {
		t.Fatalf("expected positive PID, got %d", tr.PID())
	}
	if err := tr.Start(context.Background()); err == nil {
		t.Fatal("expected double Start error")
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tr.Send(canceledCtx, json.RawMessage(`{"id":0}`)); err == nil {
		t.Fatal("expected canceled ctx Send error")
	}

	// Pretty-printed multi-line JSON is compacted to single-line NDJSON before write.
	pretty := json.RawMessage("{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1\n}")
	if err := tr.Send(context.Background(), pretty); err != nil {
		t.Fatalf("Send: %v", err)
	}

	select {
	case got, ok := <-tr.Receive():
		if !ok {
			t.Fatal("Receive closed without emitting echoed frame")
		}
		if string(got) != `{"jsonrpc":"2.0","id":1}` {
			t.Fatalf("unexpected echoed frame: %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for echoed frame")
	}

	select {
	case err := <-tr.Done():
		if err != nil {
			t.Fatalf("expected clean subprocess exit, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Done")
	}

	if !strings.Contains(tr.LastStderr(), "diag-err") {
		t.Fatalf("expected stderr captured before exit, got %q", tr.LastStderr())
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close after clean exit should ignore ErrProcessDone, got %v", err)
	}
}
