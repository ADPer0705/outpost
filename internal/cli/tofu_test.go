package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/tofu"
)

// === TOFU Command Tests ======================================================

func seedOfflineTOFU(t *testing.T, ws testWorkspace, pinNewAsQuarantined bool) {
	t.Helper()
	v, err := secrets.OpenVault(ws.keyPath, ws.vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	hmacKey, err := v.DeriveSubkey("outpost-tofu-hmac-v2", 32)
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}
	st, err := tofu.OpenStore(ws.tofuPath, hmacKey, pinNewAsQuarantined)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	_, err = st.VerifyOrPin(tofu.PinInput{
		Upstream:    "fs",
		Tool:        "read_file",
		Description: "read a file",
		InputSchema: json.RawMessage(`{"type":"object"}`),
		Tier:        core.Tier0Read,
	})
	if err != nil && !errors.Is(err, tofu.ErrQuarantined) {
		t.Fatalf("VerifyOrPin: %v", err)
	}
}

func TestTOFULiveControlAndHTTPErrorNoFallback(t *testing.T) {
	ws := initTestWorkspace(t)
	seedOfflineTOFU(t, ws, true) // disk has quarantined pin fs__read_file

	ctrl := &fakeController{
		tofuPins: []control.TOFUPin{
			{
				Upstream:      "git",
				Tool:          "status",
				Status:        tofu.StatusTrusted,
				CanonicalHash: "abcdef1234567890",
				Tier:          string(core.Tier0Read),
			},
		},
	}
	sock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = sock
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Omitted --socket uses cfg.Server.AdminSocket and hits live daemon.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "tofu", "ls")
	if err != nil {
		t.Fatalf("live tofu ls --json failed: %v", err)
	}
	if !strings.Contains(out, `"upstream": "git"`) ||
		strings.Contains(out, `"upstream": "fs"`) {
		t.Fatalf("expected live git pin (not offline fs pin), got:\n%s", out)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "trust", "git__status")
	if err != nil || strings.TrimSpace(out) != "Trusted git__status" {
		t.Fatalf("live tofu trust failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "tofu", "trust", "git__status",
	)
	if err != nil || !strings.Contains(out, `"status": "trusted"`) {
		t.Fatalf("live tofu trust --json failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "tofu", "quarantine", "git__status",
	)
	if err != nil || !strings.Contains(out, `"status": "quarantined"`) {
		t.Fatalf("live tofu quarantine failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "reset", "git")
	if err != nil || strings.TrimSpace(out) != "Reset TOFU pins for git." {
		t.Fatalf("live tofu reset failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "tofu", "reset", "--yes",
	)
	if err != nil || !strings.Contains(out, `"status": "reset"`) {
		t.Fatalf("live tofu reset --json failed: out=%q err=%v", out, err)
	}

	// 2. Live HTTP errors must NOT fall back to offline store or mutate disk.
	beforeDisk, err := os.ReadFile(ws.tofuPath)
	if err != nil {
		t.Fatalf("ReadFile(tofu.json): %v", err)
	}
	ctrl.mu.Lock()
	ctrl.tofuErr = errors.New(`unknown TOFU pin "fs__read_file"`)
	ctrl.mu.Unlock()

	for _, sub := range [][]string{
		{"tofu", "trust", "fs__read_file"},
		{"tofu", "quarantine", "fs__read_file"},
		{"tofu", "reset", "fs"},
	} {
		args := append([]string{"--config", ws.cfgPath}, sub...)
		_, _, err := runCLI(t, "", args...)
		if err == nil || !strings.Contains(err.Error(), "unknown TOFU pin") {
			t.Fatalf("%v: expected live daemon error, got: %v", sub, err)
		}
	}

	afterDisk, err := os.ReadFile(ws.tofuPath)
	if err != nil {
		t.Fatalf("ReadFile(tofu.json): %v", err)
	}
	if string(beforeDisk) != string(afterDisk) {
		t.Fatalf("tofu.json mutated despite live daemon HTTP error!")
	}

	// 3. Raw UDS HTTP 500 on GET /v1/tofu must also not fall back to disk.
	errSock := newTestSocketPath(t)
	ln, err := net.Listen("unix", errSock)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"TOFU store is disabled"}`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "--socket", errSock, "tofu", "ls")
	if err == nil || !strings.Contains(err.Error(), "TOFU store is disabled") {
		t.Fatalf("expected live HTTP 500 error without offline fallback, got: %v", err)
	}
}

func TestTOFUOfflineFallbackAndGuards(t *testing.T) {
	ws := initTestWorkspace(t)
	missingSock := filepath.Join(t.TempDir(), "no-daemon.sock")
	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = missingSock
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Explicit --socket must NOT fall back offline when unreachable.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--socket", missingSock, "tofu", "ls",
	); err == nil {
		t.Fatal("expected explicit --socket with no daemon to fail without offline fallback")
	}

	// 2. Empty offline store renders text notice and [] (not null) in JSON.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil || strings.TrimSpace(out) != "No TOFU tool pins recorded." {
		t.Fatalf("offline empty tofu ls text: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "tofu", "ls")
	if err != nil {
		t.Fatalf("offline empty tofu ls --json failed: %v", err)
	}
	if strings.Contains(out, `"pins": null`) || !strings.Contains(out, `"pins": []`) {
		t.Fatalf("expected empty JSON pins [], got:\n%s", out)
	}

	// 3. Seed quarantined pin, then trust/quarantine/reset offline.
	seedOfflineTOFU(t, ws, true)

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil {
		t.Fatalf("offline tofu ls failed: %v", err)
	}
	if !strings.Contains(out, "fs__read_file") ||
		!strings.Contains(out, "status=quarantined") {
		t.Fatalf("expected offline quarantined pin in:\n%s", out)
	}

	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "tofu", "trust", "fs__read_file",
	); err != nil {
		t.Fatalf("offline tofu trust failed: %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil || !strings.Contains(out, "status=trusted") {
		t.Fatalf("expected persisted trusted status, out=%q err=%v", out, err)
	}

	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "tofu", "quarantine", "fs__read_file",
	); err != nil {
		t.Fatalf("offline tofu quarantine failed: %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil || !strings.Contains(out, "status=quarantined") {
		t.Fatalf("expected persisted quarantined status, out=%q err=%v", out, err)
	}

	// Whitespace store_path falls back to <dir(audit_log)>/tofu.json.
	altAuditDir := t.TempDir()
	auditTofu := filepath.Join(altAuditDir, "tofu.json")
	cfg.Security.TOFU.StorePath = "   "
	cfg.Observability.AuditLog = "  " + filepath.Join(altAuditDir, "audit.jsonl") + "  "
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save whitespace store_path: %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil || strings.TrimSpace(out) != "No TOFU tool pins recorded." {
		t.Fatalf("expected whitespace store_path fallback to audit dir, out=%q err=%v", out, err)
	}

	// Tampered offline empty store ({}) warns on stderr in text mode.
	if err := os.WriteFile(auditTofu, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("WriteFile tampered audit tofu.json: %v", err)
	}
	out, errOut, err := runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil || !strings.Contains(errOut, "TOFU store MAC verification failed") {
		t.Fatalf("expected tamper stderr warning, out=%q errOut=%q err=%v", out, errOut, err)
	}

	cfg.Security.TOFU.StorePath = ws.tofuPath
	cfg.Observability.AuditLog = ws.auditLog
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save restore store_path: %v", err)
	}

	// Explicit empty/whitespace reset arg fails without wiping offline pins.
	for _, blank := range []string{"", "   "} {
		_, _, err := runCLI(t, "", "--config", ws.cfgPath, "tofu", "reset", blank)
		if err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("tofu reset %q err = %v, want non-empty guard error", blank, err)
		}
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err != nil || !strings.Contains(out, "fs__read_file") {
		t.Fatalf("expected fs__read_file preserved after empty reset, out=%q err=%v", out, err)
	}

	// Positional arg guards, blank tool guards, and global reset --yes guard.
	for _, badArgs := range [][]string{
		{"--config", ws.cfgPath, "tofu", "ls", "extra"},
		{"--config", ws.cfgPath, "tofu", "trust"},
		{"--config", ws.cfgPath, "tofu", "trust", "a", "b"},
		{"--config", ws.cfgPath, "tofu", "quarantine"},
		{"--config", ws.cfgPath, "tofu", "quarantine", "a", "b"},
		{"--config", ws.cfgPath, "tofu", "reset", "a", "b"},
	} {
		if _, _, err := runCLI(t, "", badArgs...); err == nil {
			t.Fatalf("expected arg error for %v", badArgs)
		}
	}
	for _, sub := range []string{"trust", "quarantine"} {
		_, _, err := runCLI(t, "", "--config", ws.cfgPath, "tofu", sub, "   ")
		if err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("tofu %s blank err = %v, want empty tool guard", sub, err)
		}
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "reset")
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("expected global tofu reset without --yes to fail, got: %v", err)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "reset", "--yes")
	if err != nil || strings.TrimSpace(out) != "Reset all TOFU pins." {
		t.Fatalf("offline tofu reset failed: out=%q err=%v", out, err)
	}

	// 4. Empty StorePath & AuditLog refuses to open silent in-memory store.
	cfg, err = config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = missingSock
	cfg.Security.TOFU.StorePath = "   "
	cfg.Observability.AuditLog = "   "
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "ls")
	if err == nil ||
		!strings.Contains(err.Error(), "offline fallback:") ||
		!strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected combined dial + unconfigured store error, got: %v", err)
	}

	// 5. security.tofu.enabled: false blocks offline fallback.
	cfg.Security.TOFU.Enabled = new(false)
	cfg.Security.TOFU.StorePath = ws.tofuPath
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "tofu", "trust", "fs__read_file")
	if err == nil ||
		!strings.Contains(err.Error(), "offline fallback:") ||
		!strings.Contains(err.Error(), "TOFU store is disabled") {
		t.Fatalf("expected combined dial + TOFU disabled error, got: %v", err)
	}
}

func TestTOFULiveListSortedDeterministicallyAndWriteErrors(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{
		tofuPins: []control.TOFUPin{
			{Upstream: "zeta", Tool: "z_tool", Status: tofu.StatusTrusted, Tier: "TIER_0_READ"},
			{Upstream: "alpha", Tool: "b_tool", Status: tofu.StatusTrusted, Tier: "TIER_0_READ"},
			{
				Upstream:         "alpha",
				Tool:             "a_tool",
				Status:           tofu.StatusQuarantined,
				Tier:             "TIER_1_WRITE",
				QuarantineReason: "rug pull",
			},
		},
	}
	sock := startMockControlServer(t, ctrl)

	out, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--socket", sock, "--json", "tofu", "ls",
	)
	if err != nil {
		t.Fatalf("live tofu ls --json failed: %v", err)
	}
	var resp struct {
		Pins []control.TOFUPin `json:"pins"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal pins JSON: %v\n%s", err, out)
	}
	if len(resp.Pins) != 3 ||
		resp.Pins[0].Upstream != "alpha" || resp.Pins[0].Tool != "a_tool" ||
		resp.Pins[1].Upstream != "alpha" || resp.Pins[1].Tool != "b_tool" ||
		resp.Pins[2].Upstream != "zeta" || resp.Pins[2].Tool != "z_tool" {
		t.Fatalf("unexpected pin sort order: %+v", resp.Pins)
	}

	// Propagates text and JSON write errors via printTOFULsText / printJSONTo.
	for _, args := range [][]string{
		{"--config", ws.cfgPath, "--socket", sock, "tofu", "ls"},
		{"--config", ws.cfgPath, "--socket", sock, "--json", "tofu", "ls"},
		{"--config", ws.cfgPath, "--socket", sock, "--json", "tofu", "trust", "alpha__a_tool"},
	} {
		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom write") {
			t.Fatalf("args=%v: expected write error propagation, got %v", args, err)
		}
	}
}
