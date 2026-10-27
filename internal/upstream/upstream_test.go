package upstream

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

func testConfig() *config.Config {
	cfg := config.Default()
	cfg.Sandbox.Mode = config.SandboxModeOff
	return cfg
}

func TestRefreshUnknownServer(t *testing.T) {
	m := NewManager(testConfig(), nil, nil, nil)
	if err := m.RefreshNow(context.Background(), "missing"); err == nil {
		t.Fatal("expected an error for an unknown server")
	}
	m.RefreshAll()
}

func TestSnapshotEnabledAndRestarts(t *testing.T) {
	sc := newServerConn(nil, "echo", config.Server{Enabled: true, Transport: config.TransportStdio})
	sc.incrementRestarts()
	sc.incrementRestarts()
	snap := sc.snapshot()
	if !snap.Enabled {
		t.Fatal("snapshot did not preserve enabled")
	}
	if snap.Restarts != 2 {
		t.Fatalf("restarts = %d, want 2", snap.Restarts)
	}
}

func TestManagerStopCancelsConnectingUpstream(t *testing.T) {
	cfg := testConfig()
	cfg.Servers["slow"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportStdio,
		Command:   "/bin/sleep",
		Args:      []string{"30"},
		Restart:   config.RestartAlways,
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(cfg, log, nil, nil)
	m.Start(context.Background())
	time.Sleep(50 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		m.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Manager.Stop did not cancel an in-flight connection")
	}
}

func TestManagerWaitReadyWithoutEnabledServers(t *testing.T) {
	m := NewManager(testConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	if !m.WaitReady(context.Background(), 100*time.Millisecond) {
		t.Fatal("WaitReady returned false with no enabled servers")
	}
	m.Stop()
}

func TestInitialDiscoveryFailureNeverBecomesReady(t *testing.T) {
	cfg := testConfig()
	cfg.Servers["broken"] = testMCPServer(t, config.RestartNever, "always")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(cfg, log, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		m.Stop()
	})
	m.Start(ctx)

	if m.WaitReady(ctx, 2*time.Second) {
		t.Fatal("upstream became ready even though its initial tools/list failed")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap, ok := m.Server("broken"); ok && snap.Status == StatusStopped {
			if !strings.Contains(snap.Error, "initial discovery failed") || !strings.Contains(snap.Error, "list tools") {
				t.Fatalf("error = %q, want initial discovery and list tools", snap.Error)
			}
			if len(snap.Tools) != 0 {
				t.Fatalf("unexpected tools after failed discovery: %d", len(snap.Tools))
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap, _ := m.Server("broken")
	t.Fatalf("upstream did not stop after initial discovery failure: %+v", snap)
}

func TestInitialDiscoveryFailureRetries(t *testing.T) {
	cfg := testConfig()
	cfg.Servers["flaky"] = testMCPServer(t, config.RestartOnFailure, "once")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(cfg, log, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		m.Stop()
	})
	m.Start(ctx)

	if !m.WaitReady(ctx, 10*time.Second) {
		snap, _ := m.Server("flaky")
		t.Fatalf("upstream did not become ready after discovery retry: %+v", snap)
	}
	snap, ok := m.Server("flaky")
	if !ok {
		t.Fatal("missing snapshot")
	}
	if snap.Restarts < 1 {
		t.Fatalf("restarts = %d, want at least 1", snap.Restarts)
	}
	if len(snap.Tools) != 1 || snap.Tools[0].Name != "echo" {
		t.Fatalf("tools after retry = %+v, want echo", snap.Tools)
	}
	if snap.Error != "" {
		t.Fatalf("ready upstream has error %q", snap.Error)
	}
}

// testMCPServer returns a config for the helper MCP server in this test binary.
// failList is "always" or "once"; "once" uses a state file shared by the
// restarting helper processes.
func testMCPServer(t *testing.T, restart, failList string) *config.Server {
	t.Helper()
	return &config.Server{
		Enabled:   true,
		Transport: config.TransportStdio,
		Command:   os.Args[0],
		Args:      []string{"-test.run=^TestMCPHelperProcess$", "--"},
		Env: map[string]string{
			"OUTPOST_MCP_HELPER":    "1",
			"OUTPOST_MCP_FAIL_LIST": failList,
			"OUTPOST_MCP_STATE":     filepath.Join(t.TempDir(), "helper-state"),
		},
		Restart: restart,
	}
}

// TestMCPHelperProcess is the upstream server used by the supervisor tests. It
// is not a normal test: it runs only when re-executed by testMCPServer.
func TestMCPHelperProcess(t *testing.T) {
	if os.Getenv("OUTPOST_MCP_HELPER") != "1" {
		t.Skip("helper process for upstream supervisor tests")
	}
	serveMCPHelper()
	os.Exit(0)
}

func serveMCPHelper() {
	failList := os.Getenv("OUTPOST_MCP_FAIL_LIST") == "always"
	if os.Getenv("OUTPOST_MCP_FAIL_LIST") == "once" {
		f, err := os.OpenFile(os.Getenv("OUTPOST_MCP_STATE"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		failList = err == nil
		if f != nil {
			_ = f.Close()
		}
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var msg struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			continue
		}
		if msg.ID == nil {
			continue
		}
		switch msg.Method {
		case "server/discover":
			// Force the SDK to use the legacy initialize handshake.
			writeMCPError(enc, msg.ID, -32601, "method not found")
		case "initialize":
			writeMCPResult(enc, msg.ID, map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": true},
				},
				"serverInfo": map[string]any{"name": "test-upstream", "version": "0.0.1"},
			})
		case "tools/list":
			if failList {
				writeMCPError(enc, msg.ID, -32603, "tools/list intentionally failed")
				continue
			}
			writeMCPResult(enc, msg.ID, map[string]any{
				"tools": []any{
					map[string]any{
						"name":        "echo",
						"description": "echo text",
						"inputSchema": map[string]any{"type": "object"},
					},
				},
			})
		case "ping":
			writeMCPResult(enc, msg.ID, map[string]any{})
		default:
			writeMCPError(enc, msg.ID, -32601, "method not found")
		}
	}
}

func writeMCPResult(enc *json.Encoder, id any, result any) {
	_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeMCPError(enc *json.Encoder, id any, code int, message string) {
	_ = enc.Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func TestTriggerRefreshCoalesces(t *testing.T) {
	sc := newServerConn(nil, "echo", config.Server{Enabled: true, Transport: config.TransportStdio})
	sc.triggerRefresh()
	sc.triggerRefresh()
	select {
	case <-sc.refreshReq:
	default:
		t.Fatal("refresh request was not queued")
	}
	select {
	case <-sc.refreshReq:
		t.Fatal("refresh requests were not coalesced")
	default:
	}
}
