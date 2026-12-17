package cli

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

// === Upstream Command Tests ==================================================

func TestUpstreamManageAndLifecycleCommands(t *testing.T) {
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

	// 1. Empty upstream ls renders text notice and [] in JSON mode.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "upstream", "ls")
	if err != nil || strings.TrimSpace(out) != "No upstreams configured." {
		t.Fatalf("empty upstream ls text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--json", "upstream", "ls",
	)
	if err != nil || !strings.Contains(jsonOut, `"upstreams": []`) {
		t.Fatalf("empty upstream ls --json: out=%q err=%v", jsonOut, err)
	}

	// 2. upstream add: stdio and streamable_http with flag normalization.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath,
		"upstream", "add", "stdio-up",
		"--no-default-ro-binds",
		"--ro-bind", "/opt/tools",
		"--rw-bind", "/tmp/scratch",
		"--env", "  API_MODE =raw=val",
		"--trust", "TRUSTED",
		"--sensitivity", "CONFIDENTIAL",
		"--mode", "EAGER",
		"--idle-timeout", " 5m ",
		"--max-restarts", "3",
		"--restart-window", " 30s ",
		"--memory-max-mb", "256",
		"--max-open-files", "128",
		"--no-seccomp",
		"--no-landlock",
		"--no-reload",
		"--", "/bin/echo", "hello",
	)
	if err != nil || !strings.Contains(out, `Added upstream "stdio-up" (stdio)`) ||
		!strings.Contains(out, "skipped live reload") {
		t.Fatalf("upstream add stdio text: out=%q err=%v", out, err)
	}

	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json",
		"upstream", "add", "http-up",
		"--url", " https://mcp.example.com/rpc ",
		"--allow-loopback",
		"--header", " X-Api-Key =secret://k",
		"--ca-file", " /etc/ssl/ca.pem ",
		"--client-cert", " /etc/ssl/c.pem ",
		"--client-key", " /etc/ssl/k.pem ",
		"--oauth-token-url", " https://auth.example.com/tok ",
		"--oauth-client-id", " cid ",
		"--oauth-client-secret", " secret://oauth ",
		"--oauth-resource", " https://mcp.example.com ",
		"--oauth-scope", "tools:read",
		"--oauth-grant-type", " CLIENT_CREDENTIALS ",
		"--oauth-subject-token", " secret://sub ",
	)
	if err != nil || !strings.Contains(jsonOut, `"transport": "streamable_http"`) ||
		!strings.Contains(jsonOut, `"reloaded": true`) {
		t.Fatalf("upstream add http --json: out=%q err=%v", jsonOut, err)
	}

	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	su := cfg.Upstreams["stdio-up"]
	if su.Trust != "trusted" || su.Sensitivity != "confidential" ||
		su.Lifecycle.Mode != "eager" || su.Lifecycle.IdleTimeout != "5m" ||
		su.Lifecycle.MaxRestarts != 3 || su.Lifecycle.RestartWindow != "30s" ||
		su.Env["API_MODE"] != "raw=val" ||
		!slices.Equal(su.Sandbox.ROBinds, []string{"/opt/tools"}) ||
		su.Sandbox.MemoryMaxMB != 256 || su.Sandbox.MaxOpenFiles != 128 ||
		config.BoolVal(su.Sandbox.Seccomp, true) ||
		config.BoolVal(su.Sandbox.Landlock, true) {
		t.Fatalf("unexpected normalized stdio upstream: %+v", su)
	}
	hu := cfg.Upstreams["http-up"]
	if hu.URL != "https://mcp.example.com/rpc" ||
		!hu.AllowLoopback ||
		hu.Headers["X-Api-Key"] != "secret://k" ||
		hu.TLS.CAFile != "/etc/ssl/ca.pem" ||
		hu.OAuth == nil ||
		hu.OAuth.TokenURL != "https://auth.example.com/tok" ||
		hu.OAuth.GrantType != "client_credentials" {
		t.Fatalf("unexpected normalized HTTP upstream: %+v", hu)
	}

	// Unsandboxed stdio add allowed when strict_audit_boot=false.
	permissiveWS := initTestWorkspace(t)
	pCfg, err := config.Load(permissiveWS.cfgPath)
	if err != nil {
		t.Fatalf("config.Load permissiveWS: %v", err)
	}
	pCfg.Security.StrictAuditBoot = false
	if err := config.Save(permissiveWS.cfgPath, pCfg); err != nil {
		t.Fatalf("config.Save permissiveWS: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", permissiveWS.cfgPath,
		"upstream", "add", "nosbox", "--no-sandbox", "--", "/bin/true",
	); err != nil {
		t.Fatalf("expected --no-sandbox allowed when strict_audit_boot=false: %v", err)
	}

	// upstream add rejection cases.
	addErrs := [][]string{
		{"upstream", "add", "stdio-up", "--", "/bin/true"},
		{"upstream", "add", "bad__name", "--", "/bin/true"},
		{"upstream", "add", "  ", "--", "/bin/true"},
		{"upstream", "add", "u1"},
		{"upstream", "add", "u1", "--url", "https://a.com", "--", "/bin/true"},
		{"upstream", "add", "u1", "extra", "--url", "https://a.com"},
		{"upstream", "add", "u1", "--"},
		{"upstream", "add", "u1", "--env", "BAD_PAIR", "--", "/bin/true"},
		{"upstream", "add", "u1", "--header", " =missing-key", "--url", "https://a.com"},
	}
	for _, args := range addErrs {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected add error for %v", args)
		}
	}

	// 3. upstream set updates fields selectively and blocks invalid edits.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath,
		"upstream", "set", "stdio-up",
		"--trust", "UNTRUSTED",
		"--env", "NEW_ENV=v2",
		"--unset-env", " API_MODE ",
		"--ro-bind", "/usr",
		"--rw-bind", "/tmp/work-2",
		"--allow-domain", "api.github.com",
		"--memory-max-mb", "512",
		"--max-open-files", "256",
		"--mode", "ON_DEMAND",
		"--idle-timeout", "15m",
		"--max-restarts", "7",
		"--restart-window", "2m",
		"--", "/bin/cat", "-",
	)
	if err != nil || !strings.Contains(out, `Updated upstream "stdio-up"`) {
		t.Fatalf("upstream set stdio text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json",
		"upstream", "set", "http-up",
		"--url", " https://mcp2.example.com/rpc ",
		"--sensitivity", "SECRET",
		"--header", "X-Two=2",
		"--unset-header", " X-Api-Key ",
		"--ca-file", " /tmp/ca2.pem ",
		"--client-cert", " /tmp/c2.pem ",
		"--client-key", " /tmp/k2.pem ",
		"--oauth-token-url", " https://auth2.example.com/tok ",
		"--oauth-client-id", " cid2 ",
		"--oauth-client-secret", " secret://o2 ",
		"--oauth-resource", " https://mcp2.example.com ",
		"--oauth-scope", "tools:write",
		"--oauth-grant-type", "TOKEN_EXCHANGE",
		"--oauth-subject-token", " secret://s2 ",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "updated"`) {
		t.Fatalf("upstream set http --json: out=%q err=%v", jsonOut, err)
	}

	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load after set: %v", err)
	}
	su = cfg.Upstreams["stdio-up"]
	if su.Command != "/bin/cat" ||
		su.Env["NEW_ENV"] != "v2" ||
		!su.Sandbox.Network ||
		su.Lifecycle.Mode != "on_demand" {
		t.Fatalf("unexpected stdio-up after set: %+v", su)
	}
	if _, ok := su.Env["API_MODE"]; ok {
		t.Fatalf("expected API_MODE unset cleanly")
	}
	hu = cfg.Upstreams["http-up"]
	if hu.URL != "https://mcp2.example.com/rpc" ||
		hu.Headers["X-Two"] != "2" ||
		hu.OAuth.GrantType != "token_exchange" {
		t.Fatalf("unexpected http-up after set: %+v", hu)
	}
	if _, ok := hu.Headers["X-Api-Key"]; ok {
		t.Fatalf("expected X-Api-Key unset cleanly")
	}

	setErrs := [][]string{
		{"upstream", "set", "   "},
		{"upstream", "set", "missing"},
		{"upstream", "set", "stdio-up", "--url", "https://x.com", "--", "/bin/true"},
		{"upstream", "set", "stdio-up", "extra"},
		{"upstream", "set", "stdio-up", "--"},
		{"upstream", "set", "stdio-up", "--url", "https://x.com"},
		{"upstream", "set", "http-up", "--", "/bin/true"},
		{"upstream", "set", "stdio-up", "--env", "BAD"},
		{"upstream", "set", "http-up", "--header", "BAD"},
	}
	for _, args := range setErrs {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected set error for %v", args)
		}
	}

	// 4. upstream ls & show escape terminal sequences and propagate --socket
	// errors.
	ctrl.mu.Lock()
	ctrl.upstreams = []control.UpstreamStatus{
		{
			Name:         "http-up",
			Transport:    "streamable_http",
			State:        "DEGRADED",
			ToolCount:    2,
			RestartCount: 1,
			LastError:    "bad\x1b[31m\n\tmsg",
		},
		{
			Name:      "live-only",
			Transport: "stdio",
			State:     "HEALTHY",
			PID:       99,
		},
	}
	ctrl.mu.Unlock()

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", "ls")
	if err != nil {
		t.Fatalf("upstream ls merged failed: %v", err)
	}
	for _, want := range []string{
		"http-up", "stdio-up", "live-only", "state=offline",
		`error=bad\x1b[31m\n\tmsg`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in upstream ls:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("raw ESC byte leaked in upstream ls: %q", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", "show", "http-up")
	if err != nil {
		t.Fatalf("upstream show live failed: %v", err)
	}
	if !strings.Contains(out, "live: state=DEGRADED") ||
		!strings.Contains(out, `error=bad\x1b[31m\n\tmsg`) {
		t.Fatalf("unexpected upstream show live output:\n%s", out)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("raw ESC byte leaked in upstream show: %q", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", "show", "stdio-up")
	if err != nil || !strings.Contains(out, "live: offline") {
		t.Fatalf("upstream show offline: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "upstream", "show", "http-up",
	)
	if err != nil {
		t.Fatalf("upstream show --json failed: %v", err)
	}
	var showResp struct {
		Name   string                  `json:"name"`
		Config config.UpstreamConfig   `json:"config"`
		Status *control.UpstreamStatus `json:"status"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &showResp); err != nil {
		t.Fatalf("unmarshal upstream show JSON: %v", err)
	}
	if showResp.Name != "http-up" || showResp.Status == nil ||
		showResp.Status.State != "DEGRADED" {
		t.Fatalf("unexpected upstream show JSON: %+v", showResp)
	}

	// Explicit --socket errors must propagate on both ls and show.
	badSock := filepath.Join(t.TempDir(), "missing.sock")
	for _, args := range [][]string{
		{"--config", ws.cfgPath, "--socket", badSock, "upstream", "ls"},
		{"--config", ws.cfgPath, "--socket", badSock, "upstream", "show", "http-up"},
	} {
		if _, _, err := runCLI(t, "", args...); err == nil {
			t.Fatalf("expected explicit --socket error for %v", args)
		}
	}

	// 5. upstream start/stop/restart lifecycle actions & daemon errors.
	for _, act := range []string{"start", "stop", "restart"} {
		out, _, err = runCLI(
			t, "", "--config", ws.cfgPath, "upstream", act, "http-up",
		)
		if err != nil || !strings.Contains(out, act+" OK") {
			t.Fatalf("upstream %s text: out=%q err=%v", act, out, err)
		}
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "upstream", "restart", "http-up",
	)
	if err != nil || !strings.Contains(jsonOut, `"action": "restart"`) {
		t.Fatalf("upstream restart --json: out=%q err=%v", jsonOut, err)
	}
	ctrl.mu.Lock()
	ctrl.upstreamErr = errors.New("start failed")
	ctrl.mu.Unlock()
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "upstream", "start", "http-up",
	); err == nil || !strings.Contains(err.Error(), "start failed") {
		t.Fatalf("expected daemon upstreamErr propagation, got: %v", err)
	}
	ctrl.mu.Lock()
	ctrl.upstreamErr = nil
	ctrl.mu.Unlock()

	// 6. upstream rm warns on trimmed dangling rules and supports JSON.
	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Policies["dev-standard"] = config.PolicyProfile{
		Default: "deny",
		Rules: []config.PolicyRule{
			{Upstream: " stdio-up ", Tools: []string{"*"}, Action: "allow"},
		},
	}
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save policy rule: %v", err)
	}

	out, errOut, err := runCLI(
		t, "", "--config", ws.cfgPath, "upstream", "rm", "stdio-up",
	)
	if err != nil || !strings.Contains(out, `Removed upstream "stdio-up"`) ||
		!strings.Contains(errOut, `policy "dev-standard" rule[0]`) {
		t.Fatalf("upstream rm text: out=%q errOut=%q err=%v", out, errOut, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "upstream", "rm", "http-up",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "deleted"`) {
		t.Fatalf("upstream rm --json: out=%q err=%v", jsonOut, err)
	}

	// 7. Missing targets, empty names, and invalid argument counts.
	for _, args := range [][]string{
		{"upstream", "ls", "extra"},
		{"upstream", "show"},
		{"upstream", "show", "   "},
		{"upstream", "show", "missing"},
		{"upstream", "rm"},
		{"upstream", "rm", "   "},
		{"upstream", "rm", "missing"},
		{"upstream", "start"},
		{"upstream", "start", "   "},
		{"upstream", "stop"},
		{"upstream", "restart"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}

	// 8. Stdout write error propagation across text and --json modes.
	emptyWS := initTestWorkspace(t)
	writeErrCases := []struct {
		name string
		args []string
	}{
		{name: "ls empty text", args: []string{"--config", emptyWS.cfgPath, "upstream", "ls"}},
		{
			name: "add text",
			args: []string{
				"--config", ws.cfgPath, "upstream", "add", "fw-t",
				"--no-reload", "--", "/bin/true",
			},
		},
		{
			name: "add json",
			args: []string{
				"--config", ws.cfgPath, "--json", "upstream", "add", "fw-j",
				"--no-reload", "--", "/bin/true",
			},
		},
		{name: "ls text", args: []string{"--config", ws.cfgPath, "upstream", "ls"}},
		{name: "ls json", args: []string{"--config", ws.cfgPath, "--json", "upstream", "ls"}},
		{name: "show text", args: []string{"--config", ws.cfgPath, "upstream", "show", "fw-t"}},
		{
			name: "show json",
			args: []string{"--config", ws.cfgPath, "--json", "upstream", "show", "fw-t"},
		},
		{
			name: "set text",
			args: []string{
				"--config", ws.cfgPath, "upstream", "set", "fw-t",
				"--trust", "trusted", "--no-reload",
			},
		},
		{
			name: "set json",
			args: []string{
				"--config", ws.cfgPath, "--json", "upstream", "set", "fw-t",
				"--trust", "untrusted", "--no-reload",
			},
		},
		{name: "start text", args: []string{"--config", ws.cfgPath, "upstream", "start", "fw-t"}},
		{
			name: "start json",
			args: []string{"--config", ws.cfgPath, "--json", "upstream", "start", "fw-t"},
		},
		{
			name: "rm text",
			args: []string{"--config", ws.cfgPath, "upstream", "rm", "fw-t", "--no-reload"},
		},
		{
			name: "rm json",
			args: []string{
				"--config", ws.cfgPath, "--json", "upstream", "rm", "fw-j", "--no-reload",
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
