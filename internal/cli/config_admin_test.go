package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/preflight"
)

func TestPreflightCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Clean config returns [] (not null) in JSON mode and friendly message in text mode.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "preflight")
	if err != nil {
		t.Fatalf("preflight clean failed: %v", err)
	}
	if strings.TrimSpace(out) != "No security issues found." {
		t.Fatalf("unexpected clean output: %q", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "preflight")
	if err != nil {
		t.Fatalf("preflight --json failed: %v", err)
	}
	if strings.Contains(out, `"findings": null`) {
		t.Fatalf("expected empty findings slice [], got null:\n%s", out)
	}
	var cleanPayload struct {
		Critical bool                `json:"critical"`
		Count    int                 `json:"count"`
		Findings []preflight.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &cleanPayload); err != nil {
		t.Fatalf("unmarshal preflight JSON: %v\n%s", err, out)
	}
	if cleanPayload.Critical || cleanPayload.Count != 0 || len(cleanPayload.Findings) != 0 {
		t.Fatalf("unexpected clean payload: %+v", cleanPayload)
	}

	// 2. Unsandboxed stdio upstream triggers CRITICAL finding and fails under --strict.
	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Upstreams["fs"] = config.UpstreamConfig{
		Transport: "stdio",
		Command:   "echo",
		Args:      []string{"hi"},
		Sandbox:   config.SandboxConfig{Enabled: false},
	}
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "preflight")
	if err != nil {
		t.Fatalf("non-strict preflight should not return error: %v", err)
	}
	if !strings.Contains(out, "UNSANDBOXED_STDIO") {
		t.Fatalf("expected UNSANDBOXED_STDIO in:\n%s", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "preflight", "--strict")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || !exitErr.Silent || exitErr.Code != 1 || !strings.Contains(err.Error(), "strict preflight failed") {
		t.Fatalf("expected silent ExitError(1) on strict preflight failure, got: %T %v", err, err)
	}
	var strictPayload struct {
		Critical bool `json:"critical"`
		Count    int  `json:"count"`
	}
	if uErr := json.Unmarshal([]byte(out), &strictPayload); uErr != nil {
		t.Fatalf("expected JSON report before strict error: %v\n%s", uErr, out)
	}
	if !strictPayload.Critical || strictPayload.Count == 0 {
		t.Fatalf("expected critical=true, count>0, got %+v", strictPayload)
	}

	// 3. --mcp-json scans external mcp.json and errors when missing.
	mcpPath := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{"raw":{"command":"npx","args":["-y","server"]}}}`), 0o600); err != nil {
		t.Fatalf("WriteFile(mcp.json): %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "preflight", "--mcp-json", mcpPath)
	if err != nil {
		t.Fatalf("preflight --mcp-json failed: %v", err)
	}
	if !strings.Contains(out, "UNPROXIED_MCP_STDIO") || !strings.Contains(out, "mcpServers.raw") {
		t.Fatalf("expected mcp.json UNPROXIED_MCP_STDIO finding in:\n%s", out)
	}

	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "preflight", "--mcp-json", filepath.Join(t.TempDir(), "missing.json"))
	if err == nil {
		t.Fatalf("expected error for missing --mcp-json")
	}

	// 4. Stray positional args are rejected.
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "preflight", "extra")
	if err == nil {
		t.Fatalf("expected error for unexpected positional argument")
	}
}

func TestClientCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Empty client ls in text and JSON ([] not null).
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "client", "ls")
	if err != nil {
		t.Fatalf("client ls failed: %v", err)
	}
	if strings.TrimSpace(out) != "No clients registered." {
		t.Fatalf("unexpected client ls output: %q", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "client", "ls")
	if err != nil {
		t.Fatalf("client ls --json failed: %v", err)
	}
	if strings.Contains(out, `"clients": null`) || !strings.Contains(out, `"clients": []`) {
		t.Fatalf("expected empty JSON clients array [], got:\n%s", out)
	}

	// 2. Reject empty ID, empty profile, and unknown profile.
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "add", "   ")
	if err == nil || !strings.Contains(err.Error(), "client id must not be empty") {
		t.Fatalf("expected empty client id error, got: %v", err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "add", "agent1", "--profile", "  ")
	if err == nil || !strings.Contains(err.Error(), "policy profile must not be empty") {
		t.Fatalf("expected empty profile error, got: %v", err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "add", "agent1", "--profile", "nonexistent")
	if err == nil || !strings.Contains(err.Error(), "unknown policy profile") || !strings.Contains(err.Error(), "dev-standard") {
		t.Fatalf("expected unknown policy profile listing available profiles, got: %v", err)
	}

	// 3. Valid add mints op_live_ token and stores sha256 digest.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "client", "add", "agent1", "--profile", "dev-standard")
	if err != nil {
		t.Fatalf("client add --json failed: %v", err)
	}
	var addResp map[string]string
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("unmarshal addResp: %v\n%s", err, out)
	}
	if addResp["id"] != "agent1" || addResp["profile"] != "dev-standard" || !strings.HasPrefix(addResp["token"], "op_live_") {
		t.Fatalf("unexpected client add response: %+v", addResp)
	}

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	sum := sha256.Sum256([]byte(addResp["token"]))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if len(cfg.Auth.Clients) != 1 || cfg.Auth.Clients[0].TokenHash != wantHash {
		t.Fatalf("stored client = %+v, want hash %s", cfg.Auth.Clients, wantHash)
	}

	// 4. Duplicate client ID rejected.
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "add", "agent1")
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate client error, got: %v", err)
	}

	// 5. Populated client ls (text + JSON) and rm (including trim & NoArgs checks).
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "ls")
	if err != nil {
		t.Fatalf("client ls failed: %v", err)
	}
	if !strings.Contains(out, "agent1") || !strings.Contains(out, "profile=dev-standard") {
		t.Fatalf("unexpected client ls text:\n%s", out)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "client", "ls", "extra"); err == nil {
		t.Fatalf("expected error for unexpected positional argument on client ls")
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "client", "ls")
	if err != nil {
		t.Fatalf("client ls --json failed: %v", err)
	}
	if !strings.Contains(out, `"id": "agent1"`) || !strings.Contains(out, `"policy_profile": "dev-standard"`) {
		t.Fatalf("expected snake_case fields in client ls --json:\n%s", out)
	}
	if strings.Contains(out, "sha256:") || strings.Contains(out, "TokenHash") || strings.Contains(out, "token_hash") {
		t.Fatalf("unexpected token hash in client ls --json:\n%s", out)
	}

	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "client", "rm", "   "); err == nil || !strings.Contains(err.Error(), "client id must not be empty") {
		t.Fatalf("expected empty client id error on rm, got: %v", err)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "client", "rm", " agent1 ")
	if err != nil {
		t.Fatalf("client rm --json failed: %v", err)
	}
	if !strings.Contains(out, `"status": "deleted"`) {
		t.Fatalf("unexpected client rm JSON:\n%s", out)
	}

	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "rm", "agent1")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error on second rm, got: %v", err)
	}
}

func TestPolicyCheckCommand(t *testing.T) {
	ws := initTestWorkspace(t)
	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Auth.Clients = []config.ClientConfig{
		{ID: "dev-box", TokenHash: "sha256:" + strings.Repeat("0", 64), PolicyProfile: "custom"},
	}
	cfg.Policies["custom"] = config.PolicyProfile{
		Default: "deny",
		Rules: []config.PolicyRule{
			{Action: "allow", Upstream: "fs", Tools: []string{"read_*"}},
			{Action: "ask", Upstream: "fs", Tools: []string{"write_*"}},
			{Action: "deny", Upstream: "fs", Tools: []string{"rm_*"}},
		},
	}
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	cases := []struct {
		tool string
		want string
	}{
		{"read_file", "ALLOW"},
		{"write_file", "ASK"},
		{"rm_rf", "DENY"},
	}
	for _, tc := range cases {
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "policy", "check", "dev-box", "fs", tc.tool)
		if err != nil {
			t.Fatalf("policy check %s failed: %v", tc.tool, err)
		}
		if !strings.HasPrefix(out, tc.want+" ") {
			t.Fatalf("policy check %s output = %q, want prefix %q", tc.tool, out, tc.want)
		}
	}

	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "policy", "check", "dev-box", "fs", "read_file")
	if err != nil {
		t.Fatalf("policy check --json failed: %v", err)
	}
	var resp control.PolicyCheckResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal PolicyCheckResponse: %v\n%s", err, out)
	}
	if !resp.Allowed || resp.Action != "allow" || resp.Profile != "custom" {
		t.Fatalf("unexpected PolicyCheckResponse: %+v", resp)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "policy", "check", " dev-box ", " fs ", " read_file ")
	if err != nil || !strings.HasPrefix(out, "ALLOW ") {
		t.Fatalf("expected trimmed args to succeed with ALLOW, got out=%q err=%v", out, err)
	}
	for _, badArgs := range [][]string{
		{"policy", "check", "  ", "fs", "read_file"},
		{"policy", "check", "dev-box", "", "read_file"},
		{"policy", "check", "dev-box", "fs", "   "},
	} {
		args := append([]string{"--config", ws.cfgPath}, badArgs...)
		if _, _, err := runCLI(t, "", args...); err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("expected empty arg error for %v, got: %v", badArgs, err)
		}
	}
}

func TestSecretCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Empty secret ls -> [] in JSON and text message.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "ls")
	if err != nil {
		t.Fatalf("secret ls failed: %v", err)
	}
	if strings.TrimSpace(out) != "No secrets stored." {
		t.Fatalf("unexpected secret ls output: %q", out)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "secret", "ls")
	if err != nil {
		t.Fatalf("secret ls --json failed: %v", err)
	}
	if strings.Contains(out, `"secrets": null`) || !strings.Contains(out, `"secrets": []`) {
		t.Fatalf("expected empty JSON secrets array [], got:\n%s", out)
	}

	// 2. Positional secret set + stdin secret set + empty stdin error.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "secret", "set", "API_KEY", "s3cr3t")
	if err != nil {
		t.Fatalf("secret set arg failed: %v", err)
	}
	if !strings.Contains(out, `"ref": "secret://API_KEY"`) {
		t.Fatalf("unexpected secret set JSON:\n%s", out)
	}

	out, _, err = runCLI(t, "stdin-secret-val\r\n", "--config", ws.cfgPath, "secret", "set", "STDIN_KEY")
	if err != nil {
		t.Fatalf("secret set stdin failed: %v", err)
	}
	if !strings.Contains(out, "secret://STDIN_KEY") {
		t.Fatalf("unexpected secret set stdin output:\n%s", out)
	}

	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "secret", "set", "EMPTY_STDIN")
	if err == nil || !strings.Contains(err.Error(), "secret value must not be empty") {
		t.Fatalf("expected empty secret error, got: %v", err)
	}

	// 3. List & delete secrets.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "secret", "ls")
	if err != nil {
		t.Fatalf("secret ls failed: %v", err)
	}
	if !strings.Contains(out, "API_KEY") || !strings.Contains(out, "STDIN_KEY") {
		t.Fatalf("expected stored keys in:\n%s", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "secret", "rm", "API_KEY")
	if err != nil {
		t.Fatalf("secret rm failed: %v", err)
	}
	if !strings.Contains(out, `"status": "deleted"`) {
		t.Fatalf("unexpected secret rm JSON:\n%s", out)
	}

	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "secret", "rm", "MISSING_KEY")
	if err == nil {
		t.Fatalf("expected error deleting nonexistent secret")
	}

	// 4. Hardened edge cases: ls NoArgs, no-newline stdin, empty value, early name check, reserved keys.
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "ls", "extra"); err == nil {
		t.Fatalf("expected error for unexpected positional argument on secret ls")
	}
	if _, _, err := runCLI(t, "no-newline-secret", "--config", ws.cfgPath, "secret", "set", "EOF_KEY"); err != nil {
		t.Fatalf("secret set stdin without trailing newline failed: %v", err)
	}
	if _, _, err := runCLI(t, "\n", "--config", ws.cfgPath, "secret", "set", "BLANK_STDIN"); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty secret value error for newline-only stdin, got: %v", err)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "set", "EMPTY_POS", ""); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty secret value error for empty positional arg, got: %v", err)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "set", "bad/name"); err == nil || !strings.Contains(err.Error(), "invalid secret name") {
		t.Fatalf("expected early invalid secret name error before reading stdin, got: %v", err)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "set", "__outpost_totp_secret", "OVERRIDE"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved key error on secret set, got: %v", err)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "rm", "__outpost_totp_secret"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved key error on secret rm, got: %v", err)
	}
}
