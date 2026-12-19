package admin_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

type testAdminEnv struct {
	RootDir    string
	ConfigPath string
	DataDir    string
	SocketPath string
	Svc        *admin.Service
}

func newTestAdminEnv(t *testing.T) *testAdminEnv {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	rtDir := filepath.Join(root, "rt")
	for _, d := range []string{cfgDir, dataDir, rtDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	cfgPath := filepath.Join(cfgDir, "outpost", "outpost.yaml")
	sockPath := filepath.Join(rtDir, "outpost", "admin.sock")
	if len(sockPath) >= 95 {
		shortDir, err := os.MkdirTemp("", "adm-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		if err := os.Chmod(shortDir, 0o700); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockPath = filepath.Join(shortDir, "a.sock")
	}

	svc := admin.NewService(cfgPath, sockPath, false, "test-ver")
	if _, err := svc.Init(false); err != nil {
		t.Fatalf("svc.Init: %v", err)
	}
	return &testAdminEnv{
		RootDir:    root,
		ConfigPath: cfgPath,
		DataDir:    filepath.Join(dataDir, "outpost"),
		SocketPath: sockPath,
		Svc:        svc,
	}
}

type mockControl struct {
	mu          sync.Mutex
	status      control.DaemonStatus
	upstreams   []control.UpstreamStatus
	approvals   []control.PendingApprovalView
	sessions    []control.SessionView
	tofuPins    []control.TOFUPin
	tofuTamper  bool
	tools       []compiler.ToolManifest
	auditEvents []audit.Event

	reloadCount int
	reloadErr   error
	actionErr   error
	actions     []string
	decides     []string
	resets      []string
	tofuOps     []string
}

func (m *mockControl) Status() control.DaemonStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *mockControl) Upstreams() []control.UpstreamStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]control.UpstreamStatus(nil), m.upstreams...)
}

func (m *mockControl) StartUpstream(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "start:"+name)
	return m.actionErr
}

func (m *mockControl) StopUpstream(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "stop:"+name)
	return m.actionErr
}

func (m *mockControl) RestartUpstream(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "restart:"+name)
	return m.actionErr
}

func (m *mockControl) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadCount++
	return m.reloadErr
}

func (m *mockControl) SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var hist []audit.Event
	if lines > 0 && len(m.auditEvents) > 0 {
		start := max(0, len(m.auditEvents)-lines)
		hist = append([]audit.Event(nil), m.auditEvents[start:]...)
	}
	ch := make(chan audit.Event)
	return hist, ch, func() {}
}

func (m *mockControl) ListTOFU() []control.TOFUPin {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]control.TOFUPin(nil), m.tofuPins...)
}

func (m *mockControl) TOFUTampered() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tofuTamper
}

func (m *mockControl) ListTools() []compiler.ToolManifest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]compiler.ToolManifest(nil), m.tools...)
}

func (m *mockControl) ApproveTOFU(qualifiedTool string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tofuOps = append(m.tofuOps, "approve:"+qualifiedTool)
	return nil
}

func (m *mockControl) RevokeTOFU(qualifiedTool string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tofuOps = append(m.tofuOps, "revoke:"+qualifiedTool)
	return nil
}

func (m *mockControl) ResetTOFU(upstream string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tofuOps = append(m.tofuOps, "reset:"+upstream)
	return nil
}

func (m *mockControl) ListApprovals() []control.PendingApprovalView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]control.PendingApprovalView(nil), m.approvals...)
}

func (m *mockControl) DecideApproval(id string, approve bool, otp, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decides = append(m.decides, id)
	return nil
}

func (m *mockControl) ListSessions() []control.SessionView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]control.SessionView(nil), m.sessions...)
}

func (m *mockControl) ResetSession(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resets = append(m.resets, id)
	return nil
}

func startMockControl(t *testing.T, sockPath string, ctrl *mockControl) {
	t.Helper()
	srv := control.NewServer(sockPath, ctrl)
	if err := srv.Start(); err != nil {
		t.Fatalf("control.Server.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
}

func mustLoadConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load(%s): %v", path, err)
	}
	return cfg
}

func mustSaveConfig(t *testing.T, path string, cfg *config.Config) {
	t.Helper()
	if err := config.Save(path, cfg); err != nil {
		t.Fatalf("config.Save(%s): %v", path, err)
	}
}

var _ net.Conn
