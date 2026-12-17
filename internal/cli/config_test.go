package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

// === Config Command Tests ====================================================

func TestConfigPathShowEditCommands(t *testing.T) {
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

	// 1. config path: text and --json, including whitespace-padded --config.
	out, _, err := runCLI(
		t, "", "--config", "  "+ws.cfgPath+"\t", "config", "path",
	)
	if err != nil || strings.TrimSpace(out) != ws.cfgPath {
		t.Fatalf("config path text: out=%q err=%v want=%q", out, err, ws.cfgPath)
	}
	jsonOut, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--json", "config", "path",
	)
	if err != nil || !strings.Contains(jsonOut, ws.cfgPath) {
		t.Fatalf("config path --json: out=%q err=%v", jsonOut, err)
	}

	// 2. config show: text YAML, --json, and missing config error.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "config", "show")
	if err != nil || !strings.Contains(out, "server:") {
		t.Fatalf("config show text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "config", "show",
	)
	if err != nil {
		t.Fatalf("config show --json failed: %v", err)
	}
	var shown config.Config
	if err := json.Unmarshal([]byte(jsonOut), &shown); err != nil {
		t.Fatalf("unmarshal config show JSON: %v", err)
	}
	if shown.Server.AdminSocket != sock {
		t.Fatalf("unexpected admin socket in JSON: %+v", shown.Server)
	}
	missingCfg := filepath.Join(t.TempDir(), "missing.yaml")
	if _, _, err := runCLI(
		t, "", "--config", missingCfg, "config", "show",
	); err == nil {
		t.Fatalf("expected missing config error on config show")
	}

	// 3. config edit: unchanged (text and --json).
	t.Setenv("VISUAL", "")
	noopEd := writeMockExecutable(t, t.TempDir(), "noop.sh", "#!/bin/sh\nexit 0\n")
	t.Setenv("EDITOR", noopEd)

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "config", "edit")
	if err != nil || strings.TrimSpace(out) != "No changes made." {
		t.Fatalf("config edit unchanged text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "config", "edit",
	)
	if err != nil || !strings.Contains(jsonOut, `"status": "unchanged"`) ||
		!strings.Contains(jsonOut, `"changed": false`) {
		t.Fatalf("config edit unchanged --json: out=%q err=%v", jsonOut, err)
	}

	// 4. Valid edit preserves comments, routes editor stdout away in --json.
	noisyGoodEd := writeMockExecutable(
		t, t.TempDir(), "good.sh",
		"#!/bin/sh\necho 'editor stdout banner'\n"+
			"printf '\\n# preserved comment\\n' >> \"$1\"\n",
	)
	t.Setenv("EDITOR", noisyGoodEd)

	jsonOut, errOut, err := runCLI(
		t, "", "--config", ws.cfgPath, "--json", "config", "edit", "--no-reload",
	)
	if err != nil {
		t.Fatalf("config edit --json --no-reload failed: %v", err)
	}
	if !strings.Contains(errOut, "editor stdout banner") {
		t.Fatalf("expected editor stdout on stderr in --json mode, got: %q", errOut)
	}
	var editResp struct {
		Status   string `json:"status"`
		Changed  bool   `json:"changed"`
		Reloaded bool   `json:"reloaded"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &editResp); err != nil {
		t.Fatalf("stdout JSON corrupted by editor output: %v\n%s", err, jsonOut)
	}
	if editResp.Status != "updated" || !editResp.Changed || editResp.Reloaded {
		t.Fatalf("unexpected edit JSON payload: %+v", editResp)
	}

	raw, err := os.ReadFile(ws.cfgPath)
	if err != nil || !strings.Contains(string(raw), "# preserved comment") {
		t.Fatalf("expected comment preserved after edit: err=%v", err)
	}
	info, err := os.Stat(ws.cfgPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on edited config, got %v err=%v",
			info.Mode().Perm(), err)
	}

	// Text mode with live reload enabled.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "config", "edit")
	if err != nil || !strings.Contains(out, "Updated "+ws.cfgPath) ||
		!strings.Contains(out, "Reloaded running daemon.") {
		t.Fatalf("config edit live reload text: out=%q err=%v", out, err)
	}

	// 5. Editor failure, invalid YAML, and strict_audit_boot rejection.
	failEd := writeMockExecutable(t, t.TempDir(), "fail.sh", "#!/bin/sh\nexit 2\n")
	t.Setenv("EDITOR", failEd)
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "config", "edit",
	); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("expected editor exit failure, got: %v", err)
	}

	badYAML := writeMockExecutable(
		t, t.TempDir(), "bad.sh",
		"#!/bin/sh\necho 'bogus_field: 1' >> \"$1\"\n",
	)
	t.Setenv("EDITOR", badYAML)
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "config", "edit",
	); err == nil || !strings.Contains(err.Error(), "edited config rejected") {
		t.Fatalf("expected invalid YAML rejection, got: %v", err)
	}

	// Add an unsandboxed upstream in edited copy to trigger new CRITICAL.
	critUpEd := writeMockExecutable(
		t, t.TempDir(), "critup.sh",
		"#!/bin/sh\nsed -i 's/^upstreams: {}/upstreams:\\n  raw:\\n"+
			"    transport: stdio\\n    command: \\/bin\\/echo\\n"+
			"    sandbox:\\n      enabled: false/' \"$1\"\n",
	)
	t.Setenv("EDITOR", critUpEd)
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "config", "edit",
	); err == nil || !strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf("expected strict_audit_boot rejection, got: %v", err)
	}

	// 6. Concurrent modification while editor is open refuses overwrite.
	raceEd := writeMockExecutable(
		t, t.TempDir(), "race.sh",
		"#!/bin/sh\nprintf '\\n# concurrent disk change\\n' >> "+ws.cfgPath+
			"\nprintf '\\n# local editor change\\n' >> \"$1\"\n",
	)
	t.Setenv("EDITOR", raceEd)
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "config", "edit", "--no-reload",
	); err == nil || !strings.Contains(err.Error(), "changed on disk") {
		t.Fatalf("expected concurrent modification conflict error, got: %v", err)
	}
	afterRace, err := os.ReadFile(ws.cfgPath)
	if err != nil ||
		!strings.Contains(string(afterRace), "# concurrent disk change") ||
		strings.Contains(string(afterRace), "# local editor change") {
		t.Fatalf("concurrent change overwritten or missing: err=%v", err)
	}

	// 7. Live reload error after saving still keeps edits on disk.
	ctrl.mu.Lock()
	ctrl.reloadErr = errors.New("reload boom")
	ctrl.mu.Unlock()
	t.Setenv("EDITOR", noisyGoodEd)
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "config", "edit",
	); err == nil || !strings.Contains(err.Error(), "config saved, but live reload failed") {
		t.Fatalf("expected live reload failure error, got: %v", err)
	}
	ctrl.mu.Lock()
	ctrl.reloadErr = nil
	ctrl.mu.Unlock()

	// 8. resolveEditorArgs precedence and argument splitting.
	t.Run("resolveEditorArgs", func(t *testing.T) {
		t.Setenv("VISUAL", "code --wait")
		t.Setenv("EDITOR", "nano")
		if got := resolveEditorArgs(); !slices.Equal(got, []string{"code", "--wait"}) {
			t.Fatalf("VISUAL precedence failed: got %v", got)
		}
		t.Setenv("VISUAL", "   ")
		t.Setenv("EDITOR", "vim -n")
		if got := resolveEditorArgs(); !slices.Equal(got, []string{"vim", "-n"}) {
			t.Fatalf("EDITOR fallback failed: got %v", got)
		}
		t.Setenv("EDITOR", "")
		if got := resolveEditorArgs(); !slices.Equal(got, []string{"vi"}) {
			t.Fatalf("default editor fallback failed: got %v", got)
		}
	})

	// 9. Invalid positional argument counts.
	for _, args := range [][]string{
		{"config", "path", "extra"},
		{"config", "show", "extra"},
		{"config", "edit", "extra"},
	} {
		if _, _, err := runCLI(
			t, "", append([]string{"--config", ws.cfgPath}, args...)...,
		); err == nil {
			t.Fatalf("expected NoArgs error for %v", args)
		}
	}

	// 10. Stdout write error propagation across path, show, and edit.
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", noopEd)
	writeErrCases := []struct {
		name   string
		editor string
		args   []string
	}{
		{name: "path text", args: []string{"--config", ws.cfgPath, "config", "path"}},
		{
			name: "path json",
			args: []string{"--config", ws.cfgPath, "--json", "config", "path"},
		},
		{name: "show text", args: []string{"--config", ws.cfgPath, "config", "show"}},
		{
			name: "show json",
			args: []string{"--config", ws.cfgPath, "--json", "config", "show"},
		},
		{
			name:   "edit unchanged text",
			editor: noopEd,
			args:   []string{"--config", ws.cfgPath, "config", "edit"},
		},
		{
			name:   "edit unchanged json",
			editor: noopEd,
			args:   []string{"--config", ws.cfgPath, "--json", "config", "edit"},
		},
		{
			name:   "edit updated text",
			editor: noisyGoodEd,
			args:   []string{"--config", ws.cfgPath, "config", "edit", "--no-reload"},
		},
		{
			name:   "edit updated json",
			editor: noisyGoodEd,
			args:   []string{"--config", ws.cfgPath, "--json", "config", "edit", "--no-reload"},
		},
	}
	for _, tc := range writeErrCases {
		t.Run("write_error/"+tc.name, func(t *testing.T) {
			if tc.editor != "" {
				t.Setenv("EDITOR", tc.editor)
			}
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
