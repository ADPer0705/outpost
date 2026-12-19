package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

func TestServeCommand(t *testing.T) {
	t.Run("default_socket_healthz_plain_banners_and_cleanup", func(t *testing.T) {
		ws := initTestWorkspace(t)
		cfgSock := newTestSocketPath(t)

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Server.AdminSocket = cfgSock
		cfg.Server.Listen = "127.0.0.1:0"
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		type cliRes struct {
			out string
			err error
		}
		resCh := make(chan cliRes, 1)
		go func() {
			out, _, runErr := runCLIContext(
				t,
				ctx,
				"",
				"--config",
				ws.cfgPath,
				"serve",
			)
			resCh <- cliRes{out: out, err: runErr}
		}()

		client := control.NewClient(cfgSock)
		defer client.Close()

		var st *control.DaemonStatus
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			st, err = client.Status()
			if err == nil && st.ListenAddr != "" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			cancel()
			<-resCh
			t.Fatalf("serve control socket never became ready: %v", err)
		}

		resp, err := http.Get("http://" + st.ListenAddr + "/healthz")
		if err != nil {
			cancel()
			<-resCh
			t.Fatalf("GET /healthz: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			cancel()
			<-resCh
			t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
		}

		cancel()
		res := <-resCh
		if res.err != nil {
			t.Fatalf("serve failed: %v", res.err)
		}
		if !strings.Contains(res.out, "listening on http://"+st.ListenAddr) {
			t.Fatalf("expected plain listening banner on stdout, got %q", res.out)
		}
		if !strings.Contains(res.out, "Shutting down Outpost...") {
			t.Fatalf("expected plain shutdown banner on stdout, got %q", res.out)
		}
		if _, statErr := os.Stat(cfgSock); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected socket removed on exit, statErr=%v", statErr)
		}
	})

	t.Run("explicit_socket_override_and_json_lifecycle", func(t *testing.T) {
		ws := initTestWorkspace(t)
		cfgSock := newTestSocketPath(t)
		overrideSock := newTestSocketPath(t)

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Server.AdminSocket = cfgSock
		cfg.Server.Listen = "127.0.0.1:0"
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		type cliRes struct {
			out string
			err error
		}
		resCh := make(chan cliRes, 1)
		go func() {
			out, _, runErr := runCLIContext(
				t,
				ctx,
				"",
				"--config",
				ws.cfgPath,
				"--socket",
				overrideSock,
				"--json",
				"serve",
			)
			resCh <- cliRes{out: out, err: runErr}
		}()

		client := control.NewClient(overrideSock)
		defer client.Close()

		var st *control.DaemonStatus
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			st, err = client.Status()
			if err == nil && st.ListenAddr != "" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		res := <-resCh
		if err != nil {
			t.Fatalf("override socket never became ready: %v", err)
		}
		if res.err != nil {
			t.Fatalf("serve --json failed: %v", res.err)
		}

		host, port, splitErr := net.SplitHostPort(st.ListenAddr)
		if splitErr != nil || host != "127.0.0.1" || port == "0" || port == "" {
			t.Fatalf("expected non-zero bound port, got %q", st.ListenAddr)
		}

		lines := strings.Split(strings.TrimSpace(res.out), "\n")
		if len(lines) < 2 {
			t.Fatalf("expected >=2 JSON lifecycle lines, got %q", res.out)
		}
		var listenEvt, stopEvt map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &listenEvt); err != nil {
			t.Fatalf("invalid listening JSON %q: %v", lines[0], err)
		}
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &stopEvt); err != nil {
			t.Fatalf("invalid shutting_down JSON %q: %v", lines[len(lines)-1], err)
		}
		if listenEvt["event"] != "listening" ||
			listenEvt["listen_addr"] != st.ListenAddr ||
			listenEvt["socket_path"] != overrideSock {
			t.Fatalf("unexpected listening event: %+v", listenEvt)
		}
		if stopEvt["event"] != "shutting_down" {
			t.Fatalf("unexpected shutting_down event: %+v", stopEvt)
		}
	})

	t.Run("validation_and_error_cases", func(t *testing.T) {
		ws := initTestWorkspace(t)

		if _, _, err := runCLI(
			t,
			"",
			"--config",
			ws.cfgPath,
			"serve",
			"extra",
		); err == nil {
			t.Fatal("expected positional argument error for serve")
		}

		for _, blank := range []string{"", "   "} {
			_, _, err := runCLI(
				t,
				"",
				"--config",
				ws.cfgPath,
				"--socket",
				blank,
				"serve",
			)
			if err == nil || !strings.Contains(err.Error(), "must not be empty") {
				t.Fatalf(
					"expected empty socket error for %q, got %v",
					blank,
					err,
				)
			}
		}

		missingCfg := filepath.Join(t.TempDir(), "missing.yaml")
		if _, _, err := runCLI(
			t,
			"",
			"--config",
			missingCfg,
			"serve",
		); err == nil {
			t.Fatal("expected error for missing config path")
		}

		if _, _, err := runCLI(
			t,
			"",
			"--config",
			ws.cfgPath,
			"serve",
			"--ui-listen",
			"   ",
		); err == nil || !strings.Contains(err.Error(), "ui-listen address must not be empty") {
			t.Fatalf("expected empty --ui-listen error, got %v", err)
		}

		if _, _, err := runCLI(
			t,
			"",
			"--config",
			ws.cfgPath,
			"serve",
			"--ui-listen",
			"0.0.0.0:30001",
		); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("expected non-loopback --ui-listen error, got %v", err)
		}
	})

	t.Run("serve_with_ui_flags_and_json_ui_listening", func(t *testing.T) {
		ws := initTestWorkspace(t)
		cfgSock := newTestSocketPath(t)

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Server.AdminSocket = cfgSock
		cfg.Server.Listen = "127.0.0.1:0"
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		type cliRes struct {
			out string
			err error
		}
		resCh := make(chan cliRes, 1)
		go func() {
			out, _, runErr := runCLIContext(
				t,
				ctx,
				"",
				"--config",
				ws.cfgPath,
				"--json",
				"serve",
				"--ui",
				"--ui-listen",
				"127.0.0.1:0",
			)
			resCh <- cliRes{out: out, err: runErr}
		}()

		client := control.NewClient(cfgSock)
		defer client.Close()
		var st *control.DaemonStatus
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			st, err = client.Status()
			if err == nil && st.ListenAddr != "" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		res := <-resCh
		if err != nil {
			t.Fatalf("serve --ui control socket never became ready: %v", err)
		}
		if res.err != nil {
			t.Fatalf("serve --ui failed: %v", res.err)
		}

		var sawUI bool
		for _, line := range strings.Split(strings.TrimSpace(res.out), "\n") {
			var evt map[string]any
			if json.Unmarshal([]byte(line), &evt) == nil && evt["event"] == "ui_listening" {
				sawUI = true
				u, _ := evt["url"].(string)
				la, _ := evt["listen_addr"].(string)
				if la == "" || !strings.Contains(u, "/#bootstrap=") {
					t.Fatalf("unexpected ui_listening event: %+v", evt)
				}
			}
		}
		if !sawUI {
			t.Fatalf("expected ui_listening JSON event, got:\n%s", res.out)
		}
	})
}
