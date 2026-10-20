package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/health"
	"github.com/ADPer0705/outpost/internal/upstream"
)

func TestBuildHealthResponse(t *testing.T) {
	tests := []struct {
		name         string
		snaps        []upstream.Snapshot
		wantStatus   string
		wantEnabled  int
		wantDisabled int
		wantReady    int
	}{
		{
			name: "all ready",
			snaps: []upstream.Snapshot{
				{Name: "a", Enabled: true, Status: upstream.StatusReady},
			},
			wantStatus:  health.StatusOK,
			wantEnabled: 1,
			wantReady:   1,
		},
		{
			name: "disabled servers do not degrade health",
			snaps: []upstream.Snapshot{
				{Name: "a", Enabled: true, Status: upstream.StatusReady},
				{Name: "b", Enabled: false, Status: upstream.StatusStopped},
			},
			wantStatus:   health.StatusOK,
			wantEnabled:  1,
			wantDisabled: 1,
			wantReady:    1,
		},
		{
			name: "connecting is starting",
			snaps: []upstream.Snapshot{
				{Name: "a", Enabled: true, Status: upstream.StatusReady},
				{Name: "b", Enabled: true, Status: upstream.StatusConnecting},
			},
			wantStatus:  health.StatusStarting,
			wantEnabled: 2,
			wantReady:   1,
		},
		{
			name: "stopped enabled server is degraded",
			snaps: []upstream.Snapshot{
				{Name: "a", Enabled: true, Status: upstream.StatusReady},
				{Name: "b", Enabled: true, Status: upstream.StatusStopped},
			},
			wantStatus:  health.StatusDegraded,
			wantEnabled: 2,
			wantReady:   1,
		},
		{
			name:        "no configured servers is ok",
			wantStatus:  health.StatusOK,
			wantEnabled: 0,
			wantReady:   0,
		},
		{
			name: "only disabled servers is ok",
			snaps: []upstream.Snapshot{
				{Name: "a", Enabled: false, Status: upstream.StatusStopped},
			},
			wantStatus:   health.StatusOK,
			wantEnabled:  0,
			wantDisabled: 1,
			wantReady:    0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildHealthResponse(tt.snaps)
			if got.Status != tt.wantStatus {
				t.Fatalf("status = %q, want %q", got.Status, tt.wantStatus)
			}
			if got.Enabled != tt.wantEnabled || got.Disabled != tt.wantDisabled || got.Ready != tt.wantReady {
				t.Fatalf("counts = enabled:%d disabled:%d ready:%d, want %d/%d/%d", got.Enabled, got.Disabled, got.Ready, tt.wantEnabled, tt.wantDisabled, tt.wantReady)
			}
			if got.Total != len(tt.snaps) {
				t.Fatalf("total = %d, want %d", got.Total, len(tt.snaps))
			}
			if len(got.Upstreams) != len(tt.snaps) {
				t.Fatalf("upstreams = %d, want %d", len(got.Upstreams), len(tt.snaps))
			}
		})
	}
}

func TestBuildHealthResponseDetails(t *testing.T) {
	got := buildHealthResponse([]upstream.Snapshot{{
		Name:      "echo",
		Enabled:   true,
		Transport: "stdio",
		Status:    upstream.StatusReady,
		Restarts:  2,
	}})
	if len(got.Upstreams) != 1 {
		t.Fatalf("upstreams = %d", len(got.Upstreams))
	}
	up := got.Upstreams[0]
	if !up.Enabled || up.Transport != "stdio" || up.Restarts != 2 {
		t.Fatalf("upstream = %+v", up)
	}
}

func TestValidateHTTPPaths(t *testing.T) {
	cfg := config.Default()
	if err := validateHTTPPaths(cfg); err != nil {
		t.Fatalf("default config rejected: %v", err)
	}

	cfg.Listen.Path = health.Path
	if err := validateHTTPPaths(cfg); err == nil {
		t.Fatal("expected a conflict with the health path")
	}

	cfg = config.Default()
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = "/events"
	if err := validateHTTPPaths(cfg); err == nil {
		t.Fatal("expected a conflict with the events path")
	}

	cfg = config.Default()
	cfg.Listen.Path = "mcp"
	if err := validateHTTPPaths(cfg); err == nil {
		t.Fatal("expected an error for a relative path")
	}

	cfg = config.Default()
	cfg.Listen.Path = "/mcp path"
	if err := validateHTTPPaths(cfg); err == nil {
		t.Fatal("expected an error for a path containing whitespace")
	}
}

func TestObservabilityMethodGuards(t *testing.T) {
	s := &Server{}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		method  string
	}{
		{name: "health", handler: s.handleHealth, method: http.MethodPost},
		{name: "metrics", handler: s.handleMetrics, method: http.MethodPost},
		{name: "events", handler: s.handleEvents, method: http.MethodPost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tt.handler(rec, httptest.NewRequest(tt.method, "/", nil))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
			}
		})
	}
}
