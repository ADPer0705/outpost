package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

func TestStatusCommand(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{
		status: control.DaemonStatus{
			Version:    "2.0.0-test",
			PID:        1234,
			UptimeSec:  99,
			ListenAddr: "127.0.0.1:30000",
			SocketPath: "/tmp/admin.sock",
			Upstreams: []control.UpstreamStatus{
				{
					Name:         "fs",
					Transport:    "stdio",
					State:        "running",
					PID:          55,
					ToolCount:    3,
					RestartCount: 1,
				},
				{
					Name:         "broken",
					Transport:    "streamable_http",
					State:        "unhealthy",
					RestartCount: 4,
					LastError:    "dial refused",
				},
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

	// Text output formats uptime, default http:// ingress, and error column.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "status")
	if err != nil {
		t.Fatalf("status text failed: %v\nout=%s", err, out)
	}
	for _, want := range []string{
		"Outpost 2.0.0-test  (PID 1234, uptime 1m39s)",
		"Ingress: http://127.0.0.1:30000",
		"Socket:  /tmp/admin.sock",
		"state=running",
		"error=dial refused",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in status text:\n%s", want, out)
		}
	}

	// Preserves existing scheme and avoids "http://" on empty ListenAddr.
	ctrl.mu.Lock()
	ctrl.status.ListenAddr = "https://mcp.internal:8443"
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "status")
	if err != nil || !strings.Contains(out, "Ingress: https://mcp.internal:8443") {
		t.Fatalf("expected preserved https scheme, err=%v out=%s", err, out)
	}

	ctrl.mu.Lock()
	ctrl.status.ListenAddr = ""
	ctrl.status.Upstreams = nil
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "status")
	if err != nil || strings.Contains(out, "http://") ||
		!strings.Contains(out, "No upstreams configured.") {
		t.Fatalf("unexpected empty ListenAddr/Upstreams output: err=%v\n%s", err, out)
	}

	// JSON output normalizes nil Upstreams to [] rather than null.
	jsonOut, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "status")
	if err != nil {
		t.Fatalf("status --json nil upstreams failed: %v", err)
	}
	if !strings.Contains(jsonOut, `"upstreams": []`) {
		t.Fatalf("expected normalized empty array in JSON:\n%s", jsonOut)
	}
	var decoded control.DaemonStatus
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("unmarshal status JSON: %v", err)
	}
	if decoded.Version != "2.0.0-test" || decoded.Upstreams == nil {
		t.Fatalf("unexpected decoded status: %+v", decoded)
	}

	// Rejects positional arguments and unreachable sockets cleanly.
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "status", "extra"); err == nil {
		t.Fatal("expected positional argument error for status")
	}
	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, _, err := runCLI(t, "", "--socket", missingSock, "status"); err == nil {
		t.Fatal("expected error for unreachable daemon socket")
	}

	// Propagates JSON output write errors via printJSONTo.
	t.Cleanup(func() { GlobalOpts = Options{} })
	cmd := NewRootCmd("test")
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "status"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom write") {
		t.Fatalf("expected JSON write error propagation, got %v", err)
	}
}
