package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/capability"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/health"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/security"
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
		Name:           "echo",
		Enabled:        true,
		Transport:      "stdio",
		Status:         upstream.StatusReady,
		Restarts:       2,
		SandboxMode:    config.SandboxModeEnforce,
		SandboxNetwork: config.SandboxNetworkNone,
	}})
	if len(got.Upstreams) != 1 {
		t.Fatalf("upstreams = %d", len(got.Upstreams))
	}
	up := got.Upstreams[0]
	if !up.Enabled || up.Transport != "stdio" || up.Restarts != 2 || up.SandboxMode != config.SandboxModeEnforce || up.SandboxNetwork != config.SandboxNetworkNone {
		t.Fatalf("upstream = %+v", up)
	}
}

func TestApplyCapabilityHealth(t *testing.T) {
	base := func() health.Response {
		return buildHealthResponse([]upstream.Snapshot{{
			Name: "echo", Enabled: true, Status: upstream.StatusReady,
		}})
	}
	tests := []struct {
		name       string
		state      capability.State
		wantStatus string
	}{
		{
			name:       "pending degrades",
			state:      capability.State{Status: capability.StatusPending, Mode: capability.ModeEnforce, Pending: 2},
			wantStatus: health.StatusDegraded,
		},
		{
			name:       "error degrades",
			state:      capability.State{Status: capability.StatusError, Mode: capability.ModeEnforce, Error: "baseline unreadable"},
			wantStatus: health.StatusDegraded,
		},
		{
			name:       "observe stays ok",
			state:      capability.State{Status: capability.StatusObserve, Mode: capability.ModeObserve, Pending: 2},
			wantStatus: health.StatusOK,
		},
		{
			name:       "trusted stays ok",
			state:      capability.State{Status: capability.StatusOK, Mode: capability.ModeEnforce},
			wantStatus: health.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := base()
			applyCapabilityHealth(&resp, map[string]capability.State{"echo": tt.state})
			if resp.Status != tt.wantStatus {
				t.Fatalf("status = %q, want %q", resp.Status, tt.wantStatus)
			}
			up := resp.Upstreams[0]
			if up.CapabilityStatus != tt.state.Status || up.CapabilityPending != tt.state.Pending {
				t.Fatalf("upstream capability fields = %+v", up)
			}
		})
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

func TestBuildHealthResponseSecurity(t *testing.T) {
	securityStatus := &health.Security{
		Status: health.StatusDegraded,
		PromptInjection: health.Detector{
			Status: health.StatusDegraded,
			Error:  "detector unavailable",
		},
		OCR: health.OCR{Status: "disabled"},
	}
	got := buildHealthResponse([]upstream.Snapshot{{
		Name:    "echo",
		Enabled: true,
		Status:  upstream.StatusReady,
	}}, securityStatus)
	if got.Status != health.StatusDegraded {
		t.Fatalf("status = %q, want degraded", got.Status)
	}
	if got.Security != securityStatus {
		t.Fatalf("security = %+v", got.Security)
	}

	got = buildHealthResponse(nil, &health.Security{Status: health.StatusStarting})
	if got.Status != health.StatusStarting {
		t.Fatalf("starting status = %q", got.Status)
	}
	got = buildHealthResponse(nil, &health.Security{Status: health.StatusOK})
	if got.Status != health.StatusOK {
		t.Fatalf("ok status = %q", got.Status)
	}
}

type healthDetector struct {
	probeErr  error
	detectErr error
}

func (d *healthDetector) Name() string { return "fake" }

func (d *healthDetector) Probe(context.Context) (security.DetectorInfo, error) {
	if d.probeErr != nil {
		return security.DetectorInfo{}, d.probeErr
	}
	return security.DetectorInfo{
		Model:    "fake-model",
		Revision: "rev",
		Labels:   []string{security.LabelSafe, security.LabelInjection},
	}, nil
}

func (d *healthDetector) Detect(_ context.Context, texts []string) ([]security.Assessment, error) {
	if d.detectErr != nil {
		return nil, d.detectErr
	}
	out := make([]security.Assessment, len(texts))
	for i := range out {
		out[i] = security.Assessment{Label: security.LabelSafe, Score: 0.99}
	}
	return out, nil
}

type healthOCR struct {
	err error
}

func (o *healthOCR) Name() string { return "fake-ocr" }

func (o *healthOCR) Extract(context.Context, string, []byte) (string, error) {
	return "recognized text", o.err
}

func TestSandboxHealth(t *testing.T) {
	cfg := config.Default()
	cfg.Sandbox.Mode = config.SandboxModeOff
	cfg.Servers["local"] = &config.Server{Enabled: true, Transport: config.TransportStdio, Command: "/bin/echo"}
	s := &Server{cfg: cfg}
	got := s.sandboxHealth()
	if got.Status != health.StatusDisabled || got.Disabled != 1 || got.Enforced != 0 {
		t.Fatalf("disabled sandbox health = %+v", got)
	}

	cfg = config.Default()
	cfg.Servers["local"] = &config.Server{Enabled: true, Transport: config.TransportStdio, Command: "/bin/echo"}
	cfg.Servers["remote"] = &config.Server{Enabled: true, Transport: config.TransportHTTP, URL: "https://example.com/mcp"}
	s = &Server{cfg: cfg}
	got = s.sandboxHealth()
	if got.Status != health.StatusDegraded || got.Enforced != 1 || got.Disabled != 0 {
		t.Fatalf("missing preflight sandbox health = %+v", got)
	}

	s.sandbox = &sandbox.HostStatus{BwrapVersion: "0.12.0", LandlockABI: 10}
	got = s.sandboxHealth()
	if got.Status != health.StatusOK || got.Backend != "bubblewrap" || got.Version != "0.12.0" || got.LandlockABI != 10 {
		t.Fatalf("enforced sandbox health = %+v", got)
	}

	cfg.Servers["local"].Sandbox = &config.Sandbox{Mode: config.SandboxModeOff}
	cfg.Servers["local2"] = &config.Server{Enabled: true, Transport: config.TransportStdio, Command: "/bin/echo"}
	got = s.sandboxHealth()
	if got.Status != health.StatusOK || got.Enforced != 1 || got.Disabled != 1 {
		t.Fatalf("mixed sandbox health = %+v", got)
	}
}

func TestSecurityHealth(t *testing.T) {
	s := &Server{}
	if got := s.securityHealth(); got.Status != health.StatusDegraded ||
		got.PromptInjection.Status != health.StatusDegraded || got.OCR.Status != "disabled" {
		t.Fatalf("unconfigured security health = %+v", got)
	}

	detector := &healthDetector{}
	inspector, err := security.NewInspector(security.InspectorOptions{Detector: detector})
	if err != nil {
		t.Fatal(err)
	}
	s.inspector = inspector
	if got := s.securityHealth(); got.Status != health.StatusStarting ||
		got.PromptInjection.Status != health.StatusStarting {
		t.Fatalf("unprobed security health = %+v", got)
	}
	if err := inspector.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := s.securityHealth()
	if got.Status != health.StatusOK || got.PromptInjection.Model != "fake-model" ||
		got.PromptInjection.Revision != "rev" || got.PromptInjection.Detector != "fake" {
		t.Fatalf("healthy security health = %+v", got)
	}

	ocrInspector, err := security.NewInspector(security.InspectorOptions{
		Detector: detector,
		OCR:      &healthOCR{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ocrInspector.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.inspector = ocrInspector
	got = s.securityHealth()
	if got.Status != health.StatusOK || !got.OCR.Enabled || got.OCR.Status != health.StatusOK {
		t.Fatalf("OCR-ready security health = %+v", got)
	}
	_, err = ocrInspector.Scan(context.Background(), []security.Artifact{{
		Path: "image", Kind: security.KindImage, MIME: "image/png", Data: []byte("not-an-image"),
	}})
	if err != nil {
		t.Fatal(err)
	}

	failingOCR, err := security.NewInspector(security.InspectorOptions{
		Detector: detector,
		OCR:      &healthOCR{err: errors.New("ocr failed")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := failingOCR.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.inspector = failingOCR
	_, err = failingOCR.Scan(context.Background(), []security.Artifact{{
		Path: "image", Kind: security.KindImage, MIME: "image/png", Data: []byte("not-an-image"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	got = s.securityHealth()
	if got.Status != health.StatusDegraded || got.OCR.Status != health.StatusDegraded ||
		!strings.Contains(got.OCR.Error, "ocr failed") {
		t.Fatalf("OCR-degraded security health = %+v", got)
	}

	detector.detectErr = errors.New("classifier down")
	_, err = inspector.Scan(context.Background(), []security.Artifact{{Path: "text", Kind: security.KindText, Text: "hello"}})
	if err == nil {
		t.Fatal("expected scan failure")
	}
	s.inspector = inspector
	got = s.securityHealth()
	if got.Status != health.StatusDegraded || got.PromptInjection.Status != health.StatusDegraded ||
		!strings.Contains(got.PromptInjection.Error, "classifier down") {
		t.Fatalf("detector-degraded security health = %+v", got)
	}
}

func TestSecurityHealthSanitizesDetectorDiagnostics(t *testing.T) {
	detector := &healthDetector{probeErr: errors.New("probe\nfailed\twithout warning")}
	inspector, err := security.NewInspector(security.InspectorOptions{Detector: detector})
	if err != nil {
		t.Fatal(err)
	}
	if err := inspector.Probe(context.Background()); err == nil {
		t.Fatal("probe succeeded")
	}
	s := &Server{inspector: inspector}
	got := s.securityHealth()
	if strings.ContainsAny(got.PromptInjection.Error, "\r\n\t") {
		t.Fatalf("probe diagnostic was not sanitized: %q", got.PromptInjection.Error)
	}

	detector.probeErr = nil
	if err := inspector.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	detector.detectErr = errors.New("detect\rfailed\nwithout warning")
	if _, err := inspector.Scan(context.Background(), []security.Artifact{{
		Path: "text", Kind: security.KindText, Text: "hello",
	}}); err == nil {
		t.Fatal("scan succeeded")
	}
	got = s.securityHealth()
	if strings.ContainsAny(got.PromptInjection.Error, "\r\n\t") {
		t.Fatalf("scan diagnostic was not sanitized: %q", got.PromptInjection.Error)
	}
}
