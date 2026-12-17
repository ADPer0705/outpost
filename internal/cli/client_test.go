package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// === Client Command Tests ====================================================

func TestClientCRUDAndRotateCommands(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{}
	sock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = sock
	cfg.Policies["restricted"] = config.PolicyProfile{Default: "deny"}
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Empty client ls renders text notice and [] in JSON mode.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "client", "ls")
	if err != nil || strings.TrimSpace(out) != "No clients registered." {
		t.Fatalf("empty client ls text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "client", "ls")
	if err != nil || !strings.Contains(jsonOut, `"clients": []`) {
		t.Fatalf("empty client ls --json: out=%q err=%v", jsonOut, err)
	}

	// 2. client add: text output, --json output, live reload vs --no-reload.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "client", "add", "z-agent",
	)
	if err != nil ||
		!strings.Contains(out, `Client "z-agent" registered (policy: dev-standard)`) ||
		!strings.Contains(out, "Bearer Token (save now, shown once): op_live_") ||
		!strings.Contains(out, "Reloaded running daemon.") {
		t.Fatalf("client add text: out=%q err=%v", out, err)
	}

	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json",
		"client", "add", "a-agent", "--policy", "restricted", "--no-reload",
	)
	if err != nil {
		t.Fatalf("client add --json failed: %v", err)
	}
	var addResp struct {
		ID       string `json:"id"`
		Policy   string `json:"policy"`
		Token    string `json:"token"`
		Reloaded bool   `json:"reloaded"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &addResp); err != nil {
		t.Fatalf("unmarshal addResp: %v", err)
	}
	if addResp.ID != "a-agent" ||
		addResp.Policy != "restricted" ||
		!strings.HasPrefix(addResp.Token, "op_live_") ||
		addResp.Reloaded {
		t.Fatalf("unexpected client add JSON payload: %+v", addResp)
	}

	// Verify persisted sha256 digest matches minted plaintext token.
	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	idx := findClientIndex(cfg.Auth.Clients, "a-agent")
	if idx < 0 {
		t.Fatalf("a-agent missing from persisted clients")
	}
	sum := sha256.Sum256([]byte(addResp.Token))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if cfg.Auth.Clients[idx].TokenHash != wantHash {
		t.Fatalf("stored hash = %q, want %q", cfg.Auth.Clients[idx].TokenHash, wantHash)
	}

	// Reject empty ID, empty policy, duplicate ID, and unknown policy.
	addErrs := [][]string{
		{"client", "add", "  "},
		{"client", "add", "dup-check", "--policy", "  "},
		{"client", "add", "a-agent"},
		{"client", "add", "new-agent", "--policy", "missing-pol"},
	}
	for _, args := range addErrs {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}
	// ensurePolicyExists formats cleanly when no policies exist in config.
	if err := ensurePolicyExists(&config.Config{}, "dev-standard"); err == nil ||
		!strings.Contains(err.Error(), "no policies defined") {
		t.Fatalf("expected empty policies error, got: %v", err)
	}

	// 3. client ls sorts deterministically and omits TokenHash in JSON.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "client", "ls")
	if err != nil {
		t.Fatalf("populated client ls text failed: %v", err)
	}
	aPos := strings.Index(out, "a-agent")
	zPos := strings.Index(out, "z-agent")
	if aPos < 0 || zPos < 0 || aPos > zPos {
		t.Fatalf("expected sorted client ls output (a-agent before z-agent):\n%s", out)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "client", "ls",
	)
	if err != nil {
		t.Fatalf("populated client ls --json failed: %v", err)
	}
	if strings.Contains(jsonOut, "sha256:") || strings.Contains(jsonOut, "token_hash") {
		t.Fatalf("client ls --json leaked token hash:\n%s", jsonOut)
	}
	var lsResp struct {
		Clients []config.ClientConfig `json:"clients"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &lsResp); err != nil {
		t.Fatalf("unmarshal lsResp: %v", err)
	}
	if len(lsResp.Clients) != 2 || lsResp.Clients[0].ID != "a-agent" ||
		lsResp.Clients[1].ID != "z-agent" {
		t.Fatalf("expected sorted JSON clients, got: %+v", lsResp.Clients)
	}

	// 4. client rotate updates hash, preserves policy, prints new token.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "client", "rotate", "a-agent",
	)
	if err != nil ||
		!strings.Contains(out, `Rotated token for client "a-agent" (policy: restricted)`) ||
		!strings.Contains(out, "op_live_") {
		t.Fatalf("client rotate text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "client", "rotate", "a-agent",
	)
	if err != nil {
		t.Fatalf("client rotate --json failed: %v", err)
	}
	var rotResp struct {
		ID       string `json:"id"`
		Policy   string `json:"policy"`
		Token    string `json:"token"`
		Reloaded bool   `json:"reloaded"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &rotResp); err != nil {
		t.Fatalf("unmarshal rotResp: %v", err)
	}
	if rotResp.Token == addResp.Token ||
		rotResp.Policy != "restricted" ||
		!rotResp.Reloaded {
		t.Fatalf("unexpected client rotate JSON: %+v", rotResp)
	}
	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load after rotate: %v", err)
	}
	rotSum := sha256.Sum256([]byte(rotResp.Token))
	wantRotHash := "sha256:" + hex.EncodeToString(rotSum[:])
	rotIdx := findClientIndex(cfg.Auth.Clients, "a-agent")
	if got := cfg.Auth.Clients[rotIdx].TokenHash; got != wantRotHash {
		t.Fatalf("rotated hash = %q, want %q", got, wantRotHash)
	}
	for _, args := range [][]string{
		{"client", "rotate", "  "},
		{"client", "rotate", "nonexistent"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected rotate error for %v", args)
		}
	}

	// 5. client set rebinds policy in text and --json modes.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "client", "set", "a-agent",
		"--policy", "dev-standard",
	)
	if err != nil || !strings.Contains(out, `Updated client "a-agent" policy to "dev-standard"`) {
		t.Fatalf("client set text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json",
		"client", "set", "a-agent", "--policy", "restricted", "--no-reload",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "updated"`) ||
		!strings.Contains(jsonOut, `"reloaded": false`) {
		t.Fatalf("client set --json: out=%q err=%v", jsonOut, err)
	}
	for _, args := range [][]string{
		{"client", "set", "  ", "--policy", "restricted"},
		{"client", "set", "a-agent", "--policy", "  "},
		{"client", "set", "a-agent", "--policy", "missing-pol"},
		{"client", "set", "missing-client", "--policy", "restricted"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected set error for %v", args)
		}
	}

	// 6. client rm removes clients (including trimmed IDs) in text & JSON.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "client", "rm", "z-agent",
	)
	if err != nil || !strings.Contains(out, `Revoked client "z-agent"`) {
		t.Fatalf("client rm text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "client", "rm", " a-agent ",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "deleted"`) {
		t.Fatalf("client rm --json: out=%q err=%v", jsonOut, err)
	}
	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load after rm: %v", err)
	}
	if len(cfg.Auth.Clients) != 0 {
		t.Fatalf("expected all clients removed, got %+v", cfg.Auth.Clients)
	}
	for _, args := range [][]string{
		{"client", "rm", "  "},
		{"client", "rm", "a-agent"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected rm error for %v", args)
		}
	}

	// 7. Invalid argument counts across all subcommands.
	for _, args := range [][]string{
		{"client", "ls", "extra"},
		{"client", "add"},
		{"client", "add", "a", "b"},
		{"client", "rm"},
		{"client", "rm", "a", "b"},
		{"client", "rotate"},
		{"client", "rotate", "a", "b"},
		{"client", "set"},
		{"client", "set", "a", "b"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected arg count error for %v", args)
		}
	}

	// 8. --policy flag completion on add and set returns configured policies.
	t.Run("policy flag completion", func(t *testing.T) {
		t.Cleanup(func() { GlobalOpts = Options{} })
		GlobalOpts.ConfigPath = ws.cfgPath
		for _, cmd := range []*cobra.Command{newClientAddCmd(), newClientSetCmd()} {
			compFn, ok := cmd.GetFlagCompletionFunc("policy")
			if !ok {
				t.Fatalf("missing --policy completion on %s", cmd.Use)
			}
			got, dir := compFn(cmd, nil, "")
			if dir != cobra.ShellCompDirectiveNoFileComp ||
				!slices.Contains(got, "dev-standard") ||
				!slices.Contains(got, "restricted") {
				t.Fatalf("%s --policy completion got (%v, %v)", cmd.Use, got, dir)
			}
		}
	})

	// 9. Stdout write error propagation across text and --json modes.
	emptyWS := initTestWorkspace(t)
	writeErrCases := []struct {
		name string
		args []string
	}{
		{name: "ls empty text", args: []string{"--config", emptyWS.cfgPath, "client", "ls"}},
		{
			name: "add text",
			args: []string{"--config", ws.cfgPath, "client", "add", "fw-t", "--no-reload"},
		},
		{
			name: "add json",
			args: []string{
				"--config", ws.cfgPath, "--json", "client", "add", "fw-j", "--no-reload",
			},
		},
		{
			name: "ls populated text",
			args: []string{"--config", ws.cfgPath, "client", "ls"},
		},
		{
			name: "ls populated json",
			args: []string{"--config", ws.cfgPath, "--json", "client", "ls"},
		},
		{
			name: "rotate text",
			args: []string{"--config", ws.cfgPath, "client", "rotate", "fw-t", "--no-reload"},
		},
		{
			name: "rotate json",
			args: []string{
				"--config", ws.cfgPath, "--json", "client", "rotate", "fw-t", "--no-reload",
			},
		},
		{
			name: "set text",
			args: []string{
				"--config", ws.cfgPath, "client", "set", "fw-t",
				"--policy", "restricted", "--no-reload",
			},
		},
		{
			name: "set json",
			args: []string{
				"--config", ws.cfgPath, "--json", "client", "set", "fw-t",
				"--policy", "dev-standard", "--no-reload",
			},
		},
		{
			name: "rm text",
			args: []string{"--config", ws.cfgPath, "client", "rm", "fw-t", "--no-reload"},
		},
		{
			name: "rm json",
			args: []string{
				"--config", ws.cfgPath, "--json", "client", "rm", "fw-j", "--no-reload",
			},
		},
	}
	for _, tc := range writeErrCases {
		t.Run("write_error/"+tc.name, func(t *testing.T) {
			t.Cleanup(func() { GlobalOpts = Options{} })
			cmd := NewRootCmd("test")
			cmd.SetOut(failingWriter{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err == nil {
				t.Fatalf("expected stdout write error for %s", tc.name)
			}
		})
	}
}
