package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncOutBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncOutBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncOutBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUICommandValidationPlainAndJSON(t *testing.T) {
	origOpen := openUIBrowser
	t.Cleanup(func() { openUIBrowser = origOpen })

	// 1. Validation failures: non-loopback --listen, empty --socket, positional arg.
	for _, badListen := range []string{"0.0.0.0:30001", "[::]:30001", ":30001", "evil.com:30001"} {
		_, _, err := runCLI(t, "", "ui", "--no-open", "--listen", badListen)
		if err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("ui --listen %q expected loopback error, got %v", badListen, err)
		}
	}
	for _, blank := range []string{"", "   "} {
		_, _, err := runCLI(t, "", "--socket", blank, "ui", "--no-open")
		if err == nil || !strings.Contains(err.Error(), "socket path must not be empty") {
			t.Fatalf("ui --socket %q expected empty socket error, got %v", blank, err)
		}
	}
	if _, _, err := runCLI(t, "", "ui", "extra-arg"); err == nil {
		t.Fatal("expected positional argument error for outpost ui")
	}

	// 2. Plain mode with --no-open: does NOT invoke openUIBrowser, prints bootstrap URL,
	// serves HTTP until context cancel.
	t.Run("plain_no_open", func(t *testing.T) {
		ws := initTestWorkspace(t)
		opened := false
		openUIBrowser = func(string) { opened = true }

		var outBuf syncOutBuf
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			t.Cleanup(func() { GlobalOpts = Options{} })
			cmd := NewRootCmd("2.0.0-ui")
			cmd.SetOut(&outBuf)
			cmd.SetErr(&syncOutBuf{})
			cmd.SetArgs([]string{"--config", ws.cfgPath, "ui", "--listen", "127.0.0.1:0", "--no-open"})
			errCh <- cmd.ExecuteContext(ctx)
		}()

		var urlLine string
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			s := outBuf.String()
			if strings.Contains(s, "\n") {
				urlLine = strings.TrimSpace(s)
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if urlLine == "" {
			cancel()
			<-errCh
			t.Fatal("timed out waiting for Outpost UI listening line")
		}
		const prefix = "Outpost UI listening at "
		if !strings.HasPrefix(urlLine, prefix) || !strings.Contains(urlLine, "/#bootstrap=") {
			cancel()
			<-errCh
			t.Fatalf("unexpected plain output: %q", urlLine)
		}
		rawURL := strings.TrimPrefix(urlLine, prefix)
		baseURL, _, _ := strings.Cut(rawURL, "/#bootstrap=")

		resp, err := http.Get(baseURL + "/api/auth/session")
		if err != nil {
			cancel()
			<-errCh
			t.Fatalf("GET /api/auth/session: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			cancel()
			<-errCh
			t.Fatalf("GET /api/auth/session status=%d, want 200", resp.StatusCode)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("outpost ui returned error: %v", err)
		}
		if opened {
			t.Fatal("expected openUIBrowser NOT called when --no-open is set")
		}
	})

	// 3. JSON mode without --no-open: invokes openUIBrowser with bootstrap URL and emits JSON event.
	t.Run("json_and_browser_open", func(t *testing.T) {
		ws := initTestWorkspace(t)
		openedCh := make(chan string, 1)
		openUIBrowser = func(u string) { openedCh <- u }

		var outBuf syncOutBuf
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			t.Cleanup(func() { GlobalOpts = Options{} })
			cmd := NewRootCmd("2.0.0-ui")
			cmd.SetOut(&outBuf)
			cmd.SetErr(&syncOutBuf{})
			cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "ui", "--listen", "localhost:0"})
			errCh <- cmd.ExecuteContext(ctx)
		}()

		var line string
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			s := outBuf.String()
			if strings.Contains(s, "\n") {
				line = strings.TrimSpace(s)
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if line == "" {
			cancel()
			<-errCh
			t.Fatal("timed out waiting for JSON listening event")
		}
		var ev map[string]string
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			cancel()
			<-errCh
			t.Fatalf("invalid JSON %q: %v", line, err)
		}
		if ev["event"] != "listening" || ev["listen_addr"] == "" ||
			!strings.HasPrefix(ev["url"], "http://localhost:") ||
			!strings.Contains(ev["url"], "/#bootstrap=") {
			cancel()
			<-errCh
			t.Fatalf("unexpected JSON listening event: %+v", ev)
		}

		select {
		case gotOpen := <-openedCh:
			if gotOpen != ev["url"] {
				t.Fatalf("openUIBrowser(%q), want %q", gotOpen, ev["url"])
			}
		case <-time.After(time.Second):
			cancel()
			<-errCh
			t.Fatal("expected openUIBrowser to be called when --no-open is false")
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("outpost ui --json returned error: %v", err)
		}
	})
}
