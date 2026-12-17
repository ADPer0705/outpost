package cli

import (
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// === Policy Command Tests ====================================================

func TestPolicyCRUDAndDisplayCommands(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{}
	sock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = sock
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Empty policies map renders text notice and [] in JSON mode.
	emptyWS := initTestWorkspace(t)
	emptyCfg, err := config.Load(emptyWS.cfgPath)
	if err != nil {
		t.Fatalf("config.Load emptyWS: %v", err)
	}
	emptyCfg.Policies = map[string]config.PolicyProfile{}
	if err := config.Save(emptyWS.cfgPath, emptyCfg); err != nil {
		t.Fatalf("config.Save emptyWS: %v", err)
	}
	out, _, err := runCLI(t, "", "--config", emptyWS.cfgPath, "policy", "ls")
	if err != nil || strings.TrimSpace(out) != "No policies defined." {
		t.Fatalf("empty policy ls text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(
		t, "", "--config", emptyWS.cfgPath, "--json", "policy", "ls",
	)
	if err != nil || !strings.Contains(jsonOut, `"policies": []`) {
		t.Fatalf("empty policy ls --json: out=%q err=%v", jsonOut, err)
	}

	// 2. policy add: default deny, case folding, reload vs --no-reload.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "policy", "add", "alpha-pol",
		"--default", "ALLOW",
	)
	if err != nil || !strings.Contains(out, `Added policy "alpha-pol" (default: allow)`) {
		t.Fatalf("policy add text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "policy", "add", "zeta-pol",
		"--no-reload",
	)
	if err != nil || !strings.Contains(jsonOut, `"reloaded": false`) ||
		!strings.Contains(jsonOut, `"default": "deny"`) {
		t.Fatalf("policy add --no-reload --json: out=%q err=%v", jsonOut, err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "add", "alpha-pol",
	); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate policy error, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "add", "bad-def",
		"--default", "bogus",
	); err == nil {
		t.Fatalf("expected invalid --default error")
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "add", "   ",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty policy name error on add, got: %v", err)
	}

	// 3. policy show (empty rules/clients) and policy set (text & JSON).
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "policy", "show", "zeta-pol")
	if err != nil || !strings.Contains(out, "Clients: (none)") ||
		!strings.Contains(out, "Rules:   (none)") {
		t.Fatalf("policy show empty: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "policy", "set", "zeta-pol",
		"--default", "ASK",
	)
	if err != nil || !strings.Contains(out, `Updated policy "zeta-pol" default to ask`) {
		t.Fatalf("policy set text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "policy", "set", "zeta-pol",
		"--default", "DENY",
	)
	if err != nil || !strings.Contains(jsonOut, `"default": "deny"`) {
		t.Fatalf("policy set --json: out=%q err=%v", jsonOut, err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "set", "missing",
		"--default", "deny",
	); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing policy error on set, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "set", "zeta-pol",
		"--default", "invalid",
	); err == nil {
		t.Fatalf("expected invalid --default error on set")
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "set", " ",
		"--default", "deny",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty name error on set, got: %v", err)
	}

	// 4. Bound clients appear in policy ls/show and block policy rm.
	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
		ID:            "trimmed-client",
		TokenHash:     "sha256:" + strings.Repeat("1", 64),
		PolicyProfile: "alpha-pol",
	})
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save client: %v", err)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "policy", "ls")
	if err != nil || !strings.Contains(out, "alpha-pol") ||
		!strings.Contains(out, "clients=trimmed-client") {
		t.Fatalf("policy ls text missing bound client: out=%q err=%v", out, err)
	}
	if strings.Index(out, "alpha-pol") > strings.Index(out, "zeta-pol") {
		t.Fatalf("expected sorted policy ls output:\n%s", out)
	}

	jsonOut, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "policy", "ls")
	if err != nil {
		t.Fatalf("policy ls --json failed: %v", err)
	}
	var lsResp struct {
		Policies []policySummaryView `json:"policies"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &lsResp); err != nil {
		t.Fatalf("unmarshal policy ls JSON: %v", err)
	}
	if len(lsResp.Policies) < 2 || !slices.IsSortedFunc(
		lsResp.Policies,
		func(a, b policySummaryView) int { return strings.Compare(a.Name, b.Name) },
	) {
		t.Fatalf("expected sorted policies in JSON: %+v", lsResp.Policies)
	}

	// 5. policy rm refuses bound policies and deletes unbound policies.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "rm", "alpha-pol",
	); err == nil || !strings.Contains(err.Error(), "trimmed-client") {
		t.Fatalf("expected bound client error on rm, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "rm", "zeta-pol",
	); err != nil {
		t.Fatalf("policy rm text failed: %v", err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "policy", "rm", "dev-standard",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "deleted"`) ||
		!strings.Contains(jsonOut, `"reloaded": true`) {
		t.Fatalf("policy rm --json: out=%q err=%v", jsonOut, err)
	}
	for _, args := range [][]string{
		{"policy", "rm", "missing"},
		{"policy", "rm", "  "},
		{"policy", "show", "missing"},
		{"policy", "show", "  "},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}

	// policyClientsMap trims PolicyProfile whitespace and sorts client IDs.
	gotClients := policyClientsMap(&config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{
				{ID: "z-client", PolicyProfile: " p1 "},
				{ID: "a-client", PolicyProfile: "p1"},
			},
		},
	})
	if !slices.Equal(gotClients["p1"], []string{"a-client", "z-client"}) {
		t.Fatalf("policyClientsMap mismatch: %+v", gotClients)
	}
}

func TestPolicyRuleAndCheckCommands(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{}
	sock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = sock
	cfg.Upstreams["fs"] = config.UpstreamConfig{
		Transport: "stdio",
		Command:   "/bin/true",
	}
	cfg.Auth.Clients = []config.ClientConfig{
		{
			ID:            "c1",
			TokenHash:     "sha256:" + strings.Repeat("2", 64),
			PolicyProfile: "work",
		},
	}
	cfg.Policies["work"] = config.PolicyProfile{
		Default: "deny",
		Rules:   []config.PolicyRule{},
	}
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. policy rule add: normalization, trimming, --at ordering, JSON/text.
	out, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "rule", "add", "work",
		"--upstream", " fs ", "--tool", " write_* ", "--action", "ASK",
	)
	if err != nil || !strings.Contains(out, `Added rule[0] to policy "work"`) {
		t.Fatalf("policy rule add text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--json", "policy", "rule", "add", "work",
		"--upstream", "fs", "--tool", "read_*", "--action", "ALLOW",
		"--max-tier", "tier_1_write", "--at", "0",
	)
	if err != nil || !strings.Contains(jsonOut, `"index": 0`) ||
		!strings.Contains(jsonOut, `"TIER_1_WRITE"`) {
		t.Fatalf("policy rule add --at 0 --json: out=%q err=%v", jsonOut, err)
	}

	// Populated policy show includes max_tier and rules in both text & JSON.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "policy", "show", "work")
	if err != nil || !strings.Contains(out, "max_tier=TIER_1_WRITE") ||
		!strings.Contains(out, "Clients: c1") {
		t.Fatalf("populated policy show text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "policy", "show", "work",
	)
	if err != nil || !strings.Contains(jsonOut, `"TIER_1_WRITE"`) {
		t.Fatalf("populated policy show --json: out=%q err=%v", jsonOut, err)
	}

	// policy rule add validation errors.
	ruleAddErrs := [][]string{
		{"policy", "rule", "add", "  ", "--upstream", "fs", "--tool", "*", "--action", "allow"},
		{"policy", "rule", "add", "work", "--upstream", "fs", "--tool", "  ", "--action", "allow"},
		{"policy", "rule", "add", "nope", "--upstream", "fs", "--tool", "*", "--action", "allow"},
		{
			"policy", "rule", "add", "work",
			"--upstream", "fs", "--tool", "*", "--action", "allow", "--at", "-2",
		},
		{
			"policy", "rule", "add", "work",
			"--upstream", "fs", "--tool", "*", "--action", "allow", "--at", "99",
		},
	}
	for _, args := range ruleAddErrs {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}

	// 2. policy check: ALLOW (max_tier warn), ASK, DENY, unknown upstream.
	out, errOut, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "check", "c1", "fs", "read_doc",
	)
	if err != nil || !strings.HasPrefix(out, "ALLOW ") ||
		!strings.Contains(errOut, "max_tier=TIER_1_WRITE") {
		t.Fatalf("policy check allow+max_tier: out=%q errOut=%q err=%v",
			out, errOut, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "policy", "check", "c1", "fs", "write_doc",
	)
	if err != nil || !strings.HasPrefix(out, "ASK ") {
		t.Fatalf("policy check ask: out=%q err=%v", out, err)
	}
	out, errOut, err = runCLI(
		t, "", "--config", ws.cfgPath, "policy", "check", "c1", "ghost", "run",
	)
	if err != nil || !strings.HasPrefix(out, "DENY ") ||
		!strings.Contains(errOut, `upstream "ghost" is not defined`) ||
		strings.Contains(errOut, "max_tier=") {
		t.Fatalf("policy check unknown upstream: out=%q errOut=%q err=%v",
			out, errOut, err)
	}

	// Denied rule with max_tier must not emit runtime max_tier warning.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "policy", "rule", "add", "work",
		"--upstream", "fs", "--tool", "nuke_*", "--action", "deny",
		"--max-tier", "TIER_0_READ", "--at", "0", "--no-reload",
	); err != nil {
		t.Fatalf("add deny rule with max_tier: %v", err)
	}
	out, errOut, err = runCLI(
		t, "", "--config", ws.cfgPath, "policy", "check", "c1", "fs", "nuke_all",
	)
	if err != nil || !strings.HasPrefix(out, "DENY ") ||
		strings.Contains(errOut, "max_tier=") {
		t.Fatalf("denied rule should not warn on max_tier: out=%q errOut=%q err=%v",
			out, errOut, err)
	}

	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json",
		"policy", "check", "c1", "fs", "read_doc",
	)
	if err != nil {
		t.Fatalf("policy check --json failed: %v", err)
	}
	var checkResp control.PolicyCheckResponse
	if err := json.Unmarshal([]byte(jsonOut), &checkResp); err != nil {
		t.Fatalf("unmarshal policy check JSON: %v", err)
	}
	if !checkResp.Allowed || checkResp.Action != "allow" {
		t.Fatalf("unexpected policy check JSON: %+v", checkResp)
	}

	// 3. policy rule rm: text, --json, and error cases.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "policy", "rule", "rm", "work", "0",
	)
	if err != nil || !strings.Contains(out, `Removed rule[0] from policy "work"`) {
		t.Fatalf("policy rule rm text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "policy", "rule", "rm", "work", "0",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "deleted"`) ||
		!strings.Contains(jsonOut, `"index": 0`) {
		t.Fatalf("policy rule rm --json: out=%q err=%v", jsonOut, err)
	}
	for _, args := range [][]string{
		{"policy", "rule", "rm", " ", "0"},
		{"policy", "rule", "rm", "work", "abc"},
		{"policy", "rule", "rm", "missing", "0"},
		{"policy", "rule", "rm", "work", "-1"},
		{"policy", "rule", "rm", "work", "99"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}

	// 4. Direct tests for findRuleMaxTier and policy check ValidArgsFunction.
	if got := findRuleMaxTier(nil, "work", "rule[0]"); got != "" {
		t.Fatalf("expected empty for nil cfg, got %q", got)
	}
	loadedCfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	for _, desc := range []string{
		"default",
		"rule[]",
		"rule[abc]",
		"rule[-1]",
		"rule[99]",
		"rule[99999999999999999999999999]",
	} {
		if got := findRuleMaxTier(loadedCfg, "work", desc); got != "" {
			t.Fatalf("findRuleMaxTier(%q) = %q, want empty", desc, got)
		}
	}

	t.Run("check completion", func(t *testing.T) {
		t.Cleanup(func() { GlobalOpts = Options{} })
		GlobalOpts.ConfigPath = ws.cfgPath
		checkCmd := newPolicyCheckCmd()
		c0, d0 := checkCmd.ValidArgsFunction(checkCmd, nil, "")
		if d0 != cobra.ShellCompDirectiveNoFileComp || !slices.Contains(c0, "c1") {
			t.Fatalf("arg0 completion got (%v, %v)", c0, d0)
		}
		c1, d1 := checkCmd.ValidArgsFunction(checkCmd, []string{"c1"}, "")
		if d1 != cobra.ShellCompDirectiveNoFileComp || !slices.Contains(c1, "fs") {
			t.Fatalf("arg1 completion got (%v, %v)", c1, d1)
		}
		c2, _ := checkCmd.ValidArgsFunction(checkCmd, []string{"c1", "fs"}, "")
		if len(c2) != 0 {
			t.Fatalf("arg2 completion got %v, want empty", c2)
		}
	})

	// 5. Stdout write error propagation across text and --json commands.
	writeErrCases := []struct {
		name string
		args []string
	}{
		{name: "ls text", args: []string{"--config", ws.cfgPath, "policy", "ls"}},
		{name: "ls json", args: []string{"--config", ws.cfgPath, "--json", "policy", "ls"}},
		{name: "show text", args: []string{"--config", ws.cfgPath, "policy", "show", "work"}},
		{
			name: "show json",
			args: []string{"--config", ws.cfgPath, "--json", "policy", "show", "work"},
		},
		{
			name: "add text",
			args: []string{"--config", ws.cfgPath, "policy", "add", "fw1", "--no-reload"},
		},
		{
			name: "add json",
			args: []string{
				"--config", ws.cfgPath, "--json", "policy", "add", "fw2", "--no-reload",
			},
		},
		{
			name: "set text",
			args: []string{
				"--config", ws.cfgPath, "policy", "set", "fw1",
				"--default", "ask", "--no-reload",
			},
		},
		{
			name: "set json",
			args: []string{
				"--config", ws.cfgPath, "--json", "policy", "set", "fw1",
				"--default", "deny", "--no-reload",
			},
		},
		{
			name: "rule add text",
			args: []string{
				"--config", ws.cfgPath, "policy", "rule", "add", "fw1",
				"--upstream", "fs", "--tool", "*", "--action", "allow", "--no-reload",
			},
		},
		{
			name: "rule add json",
			args: []string{
				"--config", ws.cfgPath, "--json", "policy", "rule", "add", "fw1",
				"--upstream", "fs", "--tool", "*", "--action", "deny", "--no-reload",
			},
		},
		{
			name: "rule rm text",
			args: []string{
				"--config", ws.cfgPath, "policy", "rule", "rm", "fw1", "0", "--no-reload",
			},
		},
		{
			name: "rule rm json",
			args: []string{
				"--config", ws.cfgPath, "--json",
				"policy", "rule", "rm", "fw1", "0", "--no-reload",
			},
		},
		{
			name: "rm text",
			args: []string{"--config", ws.cfgPath, "policy", "rm", "fw1", "--no-reload"},
		},
		{
			name: "rm json",
			args: []string{
				"--config", ws.cfgPath, "--json", "policy", "rm", "fw2", "--no-reload",
			},
		},
		{
			name: "check text",
			args: []string{"--config", ws.cfgPath, "policy", "check", "c1", "fs", "r"},
		},
		{
			name: "check json",
			args: []string{
				"--config", ws.cfgPath, "--json", "policy", "check", "c1", "fs", "r",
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
