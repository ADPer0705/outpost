package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/version"
)

func runCLI(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	return runCLIContext(t, context.Background(), stdin, args...)
}

func runCLIContext(t *testing.T, ctx context.Context, stdin string, args ...string) (string, string, error) {
	t.Helper()
	t.Cleanup(func() { GlobalOpts = Options{} })

	cmd := NewRootCmd("2.0.0-test")
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	if stdin != "" {
		cmd.SetIn(strings.NewReader(stdin))
	}
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	return outBuf.String(), errBuf.String(), err
}

func newTestSocketPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod temp dir: %v", err)
	}
	p := filepath.Join(dir, "c.sock")
	if len(p) < 95 {
		return p
	}
	shortDir, err := os.MkdirTemp("", "cli-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(shortDir, 0o700); err != nil {
		t.Fatalf("Chmod short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	return filepath.Join(shortDir, "c.sock")
}

func startMockControlServer(t *testing.T, ctrl control.Controller) string {
	t.Helper()
	sock := newTestSocketPath(t)
	srv := control.NewServer(sock, ctrl)
	if err := srv.Start(); err != nil {
		t.Fatalf("control.Server.Start() failed: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return sock
}

type fakeController struct {
	mu sync.Mutex

	status          control.DaemonStatus
	upstreams       []control.UpstreamStatus
	upstreamErr     error
	reloadErr       error
	auditEvents     []audit.Event
	auditLiveEvents []audit.Event
	tofuPins        []control.TOFUPin
	tofuErr         error
	approvals       []control.PendingApprovalView
	decideErr       error
	sessions        []control.SessionView
	resetSessErr    error

	actions        []string
	reloads        int
	tofuCalls      []string
	decisions      []string
	sessionResets  []string
	streamRequests []string
}

func (f *fakeController) Status() control.DaemonStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeController) Upstreams() []control.UpstreamStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]control.UpstreamStatus, len(f.upstreams))
	copy(out, f.upstreams)
	return out
}

func (f *fakeController) StartUpstream(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "start:"+name)
	return f.upstreamErr
}

func (f *fakeController) StopUpstream(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "stop:"+name)
	return f.upstreamErr
}

func (f *fakeController) RestartUpstream(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "restart:"+name)
	return f.upstreamErr
}

func (f *fakeController) Reload() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	return f.reloadErr
}

func (f *fakeController) SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func()) {
	f.mu.Lock()
	f.streamRequests = append(f.streamRequests, fmt.Sprintf("lines=%d", lines))
	history := append([]audit.Event(nil), f.auditEvents...)
	if lines > 0 && len(history) > lines {
		history = history[len(history)-lines:]
	}
	live := append([]audit.Event(nil), f.auditLiveEvents...)
	f.mu.Unlock()

	ch := make(chan audit.Event, len(live))
	for _, ev := range live {
		ch <- ev
	}
	return history, ch, func() {}
}

func (f *fakeController) ListTOFU() []control.TOFUPin {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]control.TOFUPin, len(f.tofuPins))
	copy(out, f.tofuPins)
	return out
}

func (f *fakeController) ApproveTOFU(qualifiedTool string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tofuCalls = append(f.tofuCalls, "approve:"+qualifiedTool)
	return f.tofuErr
}

func (f *fakeController) RevokeTOFU(qualifiedTool string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tofuCalls = append(f.tofuCalls, "revoke:"+qualifiedTool)
	return f.tofuErr
}

func (f *fakeController) ResetTOFU(upstream string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tofuCalls = append(f.tofuCalls, "reset:"+upstream)
	return f.tofuErr
}

func (f *fakeController) ListApprovals() []control.PendingApprovalView {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]control.PendingApprovalView, len(f.approvals))
	copy(out, f.approvals)
	return out
}

func (f *fakeController) DecideApproval(id string, approve bool, otp, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decisions = append(f.decisions, fmt.Sprintf("%s:%v:%s:%s", id, approve, otp, reason))
	return f.decideErr
}

func (f *fakeController) ListSessions() []control.SessionView {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]control.SessionView, len(f.sessions))
	copy(out, f.sessions)
	return out
}

func (f *fakeController) ResetSession(sessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessionResets = append(f.sessionResets, sessionID)
	return f.resetSessErr
}

type testWorkspace struct {
	homeDir   string
	cfgDir    string
	dataDir   string
	cfgPath   string
	keyPath   string
	vaultPath string
	auditLog  string
	auditPriv string
	auditPub  string
	tofuPath  string
	sockPath  string
}

func initTestWorkspace(t *testing.T) testWorkspace {
	t.Helper()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(homeDir, ".config", "outpost")
	dataDir := filepath.Join(homeDir, ".local", "share", "outpost")
	cacheDir := filepath.Join(tmp, "cache")
	runDir := filepath.Join(tmp, "run")

	for _, d := range []string{cfgDir, dataDir, cacheDir, runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}

	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	sockPath := newTestSocketPath(t)
	cfgPath := filepath.Join(cfgDir, "outpost.yaml")
	cfg := config.DefaultConfig(cfgDir, dataDir, sockPath)
	cfg.Server.Listen = "127.0.0.1:0"

	keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
	vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)
	if err := secrets.GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	v, err := secrets.OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.InitEmpty(); err != nil {
		t.Fatalf("InitEmpty: %v", err)
	}

	auditPriv := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
	auditPub := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
	if _, err := audit.LoadOrCreateSigner(auditPriv, auditPub); err != nil {
		t.Fatalf("LoadOrCreateSigner: %v", err)
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	return testWorkspace{
		homeDir:   homeDir,
		cfgDir:    cfgDir,
		dataDir:   dataDir,
		cfgPath:   cfgPath,
		keyPath:   keyPath,
		vaultPath: vaultPath,
		auditLog:  config.ExpandPath(cfg.Observability.AuditLog),
		auditPriv: auditPriv,
		auditPub:  auditPub,
		tofuPath:  config.ExpandPath(cfg.Security.TOFU.StorePath),
		sockPath:  sockPath,
	}
}

func TestNewRootCmdRegistersAllSubcommands(t *testing.T) {
	t.Cleanup(func() { GlobalOpts = Options{} })
	root := NewRootCmd("1.2.3")

	want := []string{
		"__sandbox-exec",
		"approvals",
		"approve",
		"audit",
		"client",
		"deny",
		"doctor",
		"init",
		"models",
		"policy",
		"preflight",
		"reload",
		"secret",
		"serve",
		"session",
		"status",
		"tofu",
		"totp",
		"upstream",
		"version",
	}

	var got []string
	var shimHidden, shimNoFlags, shimSilenceUsage bool
	for _, c := range root.Commands() {
		got = append(got, c.Name())
		if c.Name() == "__sandbox-exec" {
			shimHidden = c.Hidden
			shimNoFlags = c.DisableFlagParsing
			shimSilenceUsage = c.SilenceUsage
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("registered subcommands mismatch:\ngot:  %v\nwant: %v", got, want)
	}
	if !shimHidden || !shimNoFlags || !shimSilenceUsage {
		t.Fatalf("__sandbox-exec flags: Hidden=%v DisableFlagParsing=%v SilenceUsage=%v, want true/true/true",
			shimHidden, shimNoFlags, shimSilenceUsage)
	}
}

func TestPrintJSONFormatsAndLeavesHTMLUnescaped(t *testing.T) {
	var buf bytes.Buffer
	err := printJSONTo(&buf, map[string]string{
		"expr": "a<b&c>d",
	})
	if err != nil {
		t.Fatalf("printJSONTo error: %v", err)
	}
	got := buf.String()
	if !strings.Contains(got, "  \"expr\": \"a<b&c>d\"") {
		t.Fatalf("unexpected formatted JSON:\n%s", got)
	}
}

func TestVersionCommandTextAndJSON(t *testing.T) {
	out, _, err := runCLI(t, "", "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if strings.TrimSpace(out) != version.String() {
		t.Fatalf("version output = %q, want %q", strings.TrimSpace(out), version.String())
	}

	out, _, err = runCLI(t, "", "version", "--json")
	if err != nil {
		t.Fatalf("version --json failed: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("unmarshal version JSON: %v\nraw: %s", err, out)
	}
	if payload["version"] != version.Version || payload["commit"] != version.Commit {
		t.Fatalf("version JSON payload = %+v, want version=%q commit=%q", payload, version.Version, version.Commit)
	}

	out, _, err = runCLI(t, "", "--version")
	if err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if !strings.Contains(out, "2.0.0-test") {
		t.Fatalf("--version output = %q, want 2.0.0-test", out)
	}
}

func TestResolveSocketPathPrecedence(t *testing.T) {
	ws := initTestWorkspace(t)

	ctrl := &fakeController{
		status: control.DaemonStatus{Version: "2.0.0-test", PID: 42, ListenAddr: "127.0.0.1:30001", SocketPath: "mock"},
	}
	cfgSock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = cfgSock
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Omitted --socket uses cfg.Server.AdminSocket.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "status")
	if err != nil {
		t.Fatalf("status via cfg.Server.AdminSocket failed: %v", err)
	}
	if !strings.Contains(out, `"version": "2.0.0-test"`) {
		t.Fatalf("unexpected status JSON: %s", out)
	}

	// 2. Explicit --socket before subcommand overrides cfg.Server.AdminSocket.
	overrideSock := filepath.Join(t.TempDir(), "missing-before.sock")
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "--socket", overrideSock, "status")
	if err == nil || !strings.Contains(err.Error(), overrideSock) {
		t.Fatalf("expected dial error targeting %s, got: %v", overrideSock, err)
	}

	// 3. Explicit --socket after subcommand overrides cfg.Server.AdminSocket.
	overrideAfter := filepath.Join(t.TempDir(), "missing-after.sock")
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "status", "-s", overrideAfter)
	if err == nil || !strings.Contains(err.Error(), overrideAfter) {
		t.Fatalf("expected dial error targeting %s, got: %v", overrideAfter, err)
	}

	// 4. Explicit missing --config returns a config load error rather than silently targeting the default socket.
	missingCfg := filepath.Join(t.TempDir(), "nonexistent.yaml")
	if _, _, err = runCLI(t, "", "--config", missingCfg, "status"); err == nil || !strings.Contains(err.Error(), "load config") {
		t.Fatalf("expected explicit missing --config error, got: %v", err)
	}

	// 5. Missing default config (no --config flag) falls back to config.DefaultSocketPath().
	runDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, _, err = runCLI(t, "", "status")
	wantDefault := filepath.Join(runDir, "outpost", "admin.sock")
	if err == nil || !strings.Contains(err.Error(), wantDefault) {
		t.Fatalf("expected fallback to defaultSocketPath %q, got: %v", wantDefault, err)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("expected *net.OpError on fallback dial, got %T: %v", err, err)
	}

	// 6. Empty XDG_RUNTIME_DIR falls back to os.TempDir()/outpost-<uid>/admin.sock.
	t.Setenv("XDG_RUNTIME_DIR", "")
	gotFallback := config.DefaultSocketPath()
	wantTemp := filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d", os.Getuid()), "admin.sock")
	if gotFallback != wantTemp {
		t.Fatalf("defaultSocketPath() with empty XDG_RUNTIME_DIR = %q, want %q", gotFallback, wantTemp)
	}
}
