package cli

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/preflight"
)

func TestIsDaemonUnreachableError(t *testing.T) {
	if isDaemonUnreachableError(nil) {
		t.Fatal("nil error must return false")
	}
	if !isDaemonUnreachableError(&net.OpError{Op: "dial", Err: errors.New("refused")}) {
		t.Fatal("dial OpError must return true")
	}
	if !isDaemonUnreachableError(os.ErrNotExist) {
		t.Fatal("os.ErrNotExist must return true")
	}
	if !isDaemonUnreachableError(syscall.ECONNREFUSED) {
		t.Fatal("syscall.ECONNREFUSED must return true")
	}
	if isDaemonUnreachableError(errors.New("http 500 internal error")) {
		t.Fatal("non-dial error must return false")
	}
}

func TestNewCriticalFindings(t *testing.T) {
	before := []preflight.Finding{
		{
			Severity: preflight.SeverityCritical,
			Code:     "C1",
			Target:   "upstreams.a",
			Message:  "pre-existing",
		},
		{
			Severity: preflight.SeverityCritical,
			Code:     "C_WAIVED",
			Target:   "upstreams.w",
			Message:  "waived",
			Accepted: true,
		},
	}
	after := []preflight.Finding{
		before[0],
		before[1],
		{
			Severity: preflight.SeverityHigh,
			Code:     "H1",
			Target:   "upstreams.b",
			Message:  "high finding",
		},
		{
			Severity: preflight.SeverityCritical,
			Code:     "C2",
			Target:   "upstreams.b",
			Message:  "newly added",
		},
	}

	added := newCriticalFindings(before, after)
	if len(added) != 1 || added[0].Code != "C2" {
		t.Fatalf("expected only C2 returned, got %+v", added)
	}
}

func TestApplyConfigChange(t *testing.T) {
	ws := initTestWorkspace(t)
	t.Cleanup(func() { GlobalOpts = Options{} })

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

	GlobalOpts = Options{ConfigPath: ws.cfgPath, SocketPath: ws.sockPath}

	// 1. noReload=true saves without reloading the live daemon.
	res, err := applyConfigChange(nil, true, func(c *config.Config) error {
		c.Upstreams["u1"] = config.UpstreamConfig{
			Transport: "streamable_http",
			URL:       "https://mcp.example.com/mcp",
		}
		return nil
	})
	if err != nil || res.Reloaded {
		t.Fatalf("noReload applyConfigChange = (%+v, %v), want Reloaded=false", res, err)
	}
	if ctrl.reloads != 0 {
		t.Fatalf("expected 0 daemon reloads with noReload=true, got %d", ctrl.reloads)
	}

	// 2. noReload=false triggers live daemon reload when socket is reachable.
	res, err = applyConfigChange(nil, false, func(c *config.Config) error {
		c.Upstreams["u2"] = config.UpstreamConfig{
			Transport: "streamable_http",
			URL:       "https://mcp2.example.com/mcp",
		}
		return nil
	})
	if err != nil || !res.Reloaded {
		t.Fatalf("live reload applyConfigChange = (%+v, %v), want Reloaded=true", res, err)
	}
	if ctrl.reloads != 1 {
		t.Fatalf("expected 1 daemon reload, got %d", ctrl.reloads)
	}

	// 3. New CRITICAL preflight finding under strict_audit_boot aborts save.
	_, err = applyConfigChange(nil, true, func(c *config.Config) error {
		c.Upstreams["unsafe-stdio"] = config.UpstreamConfig{
			Transport: "stdio",
			Command:   "/bin/true",
			Sandbox:   config.SandboxConfig{Enabled: false},
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf("expected strict_audit_boot rejection, got %v", err)
	}
	loaded, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load after rejected mutation: %v", err)
	}
	if _, exists := loaded.Upstreams["unsafe-stdio"]; exists {
		t.Fatal("rejected mutation persisted unsafe-stdio upstream")
	}
}
