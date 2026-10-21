// ============================================================================
// File: status_test.go
// Purpose: Test endpoint resolution and the status command.
// ============================================================================

package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/health"
)

// ============================================================================
// Section: Endpoint resolution
// ============================================================================

// TestResolveEndpoint verifies base URLs, host:port values, and explicit paths.
func TestResolveEndpoint(t *testing.T) {
	cfg := config.Default()
	cfg.Listen.HTTP = "127.0.0.1:8090"
	cfg.Listen.Path = "/mcp"

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "default", raw: "", want: "http://127.0.0.1:8090/mcp"},
		{name: "host and port", raw: "127.0.0.1:9000", want: "http://127.0.0.1:9000/mcp"},
		{name: "base URL", raw: "https://example.com", want: "https://example.com/mcp"},
		{name: "trailing slash", raw: "http://example.com/", want: "http://example.com/mcp"},
		{name: "explicit path", raw: "http://example.com/custom", want: "http://example.com/custom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := resolveEndpoint(tt.raw, cfg)
			if err != nil {
				t.Fatalf("resolveEndpoint(%q): %v", tt.raw, err)
			}
			if got := u.String(); got != tt.want {
				t.Fatalf("resolveEndpoint(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

// TestResolveEndpointRejectsInvalid verifies that a host is required.
func TestResolveEndpointRejectsInvalid(t *testing.T) {
	cfg := config.Default()
	if _, err := resolveEndpoint("http://", cfg); err == nil {
		t.Fatal("expected an error for an endpoint without a host")
	}
}

// ============================================================================
// Section: Status command
// ============================================================================

// TestStatusCommand verifies the status command against the health endpoint.
func TestStatusCommand(t *testing.T) {
	healthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != health.Path {
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(health.Response{
			Service:  "outpost",
			Version:  "test",
			Status:   health.StatusOK,
			Enabled:  1,
			Disabled: 1,
			Ready:    1,
			Total:    2,
			Security: &health.Security{
				Status:          health.StatusOK,
				PromptInjection: health.Detector{Status: health.StatusOK},
				OCR:             health.OCR{Status: "disabled"},
			},
			Upstreams: []health.Upstream{
				{Name: "echo", Enabled: true, Status: "ready", Tools: 1, Resources: 2},
				{Name: "off", Enabled: false, Status: "stopped"},
			},
		}); err != nil {
			t.Errorf("encoding health response: %v", err)
		}
	}))
	defer healthServer.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := config.Default()
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("saving config: %v", err)
	}

	var out, errOut bytes.Buffer
	app := New(&out, &errOut)
	if code := app.Run([]string{"status", "--config", cfgPath, "--endpoint", healthServer.URL}); code != 0 {
		t.Fatalf("status exit code = %d, stderr = %s", code, errOut.String())
	}
	got := out.String()
	if !strings.Contains(got, "ok (1/1 enabled upstreams ready, 1 disabled)") ||
		!strings.Contains(got, "security: ok (prompt_injection: ok)") ||
		!strings.Contains(got, "echo") || !strings.Contains(got, "disabled") {
		t.Fatalf("status output = %q", got)
	}
}
