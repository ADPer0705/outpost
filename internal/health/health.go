// Package health defines the wire format of Outpost's health endpoint.
package health

import "time"

// Path is the HTTP path of the health endpoint.
const Path = "/health"

// Aggregate health states reported by the health endpoint.
const (
	StatusOK            = "ok"
	StatusStarting      = "starting"
	StatusDegraded      = "degraded"
	StatusDisabled      = "disabled"
	StatusNotConfigured = "not_configured"
)

// Response is the body returned by the health endpoint.
type Response struct {
	Service  string `json:"service"`
	Version  string `json:"version"`
	Status   string `json:"status"`   // aggregate: StatusOK, StatusStarting or StatusDegraded
	Total    int    `json:"total"`    // configured upstreams, including disabled
	Enabled  int    `json:"enabled"`  // enabled upstreams
	Disabled int    `json:"disabled"` // configured but disabled upstreams
	Ready    int    `json:"ready"`    // enabled upstreams with StatusReady

	Upstreams []Upstream `json:"upstreams"`
	Security  *Security  `json:"security,omitempty"`
}

// Security reports the state of mandatory and optional security components.
type Security struct {
	Status          string   `json:"status"`
	PromptInjection Detector `json:"prompt_injection"`
	OCR             OCR      `json:"ocr"`
	Sandbox         Sandbox  `json:"sandbox"`
}

// Sandbox reports the host sandbox backend and how many stdio upstreams use
// enforced isolation versus an explicit opt-out.
type Sandbox struct {
	Status      string `json:"status"`
	Backend     string `json:"backend,omitempty"`
	Version     string `json:"version,omitempty"`
	LandlockABI int    `json:"landlockABI,omitempty"`
	Cgroup      bool   `json:"cgroup"`
	Enforced    int    `json:"enforced"`
	Disabled    int    `json:"disabled"`
	Error       string `json:"error,omitempty"`
}

// Detector reports the prompt-injection classifier's health.
type Detector struct {
	Status    string    `json:"status"`
	Detector  string    `json:"detector,omitempty"`
	Model     string    `json:"model,omitempty"`
	Revision  string    `json:"revision,omitempty"`
	Labels    []string  `json:"labels,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// OCR reports whether image text extraction is enabled and available.
type OCR struct {
	Status  string `json:"status"`
	Enabled bool   `json:"enabled"`
	Error   string `json:"error,omitempty"`
}

// Upstream describes one upstream server in a health response.
type Upstream struct {
	Name              string `json:"name"`
	Enabled           bool   `json:"enabled"`
	Transport         string `json:"transport,omitempty"`
	Status            string `json:"status"`
	Tools             int    `json:"tools"`
	Prompts           int    `json:"prompts"`
	Resources         int    `json:"resources"`
	ResourceTemplates int    `json:"resourceTemplates"`
	Restarts          int    `json:"restarts,omitempty"`
	Error             string `json:"error,omitempty"`

	// SandboxMode is "enforce" or "off" for stdio servers. HTTP upstreams leave
	// these fields empty.
	SandboxMode    string `json:"sandboxMode,omitempty"`
	SandboxNetwork string `json:"sandboxNetwork,omitempty"`

	// Capability integrity state. These fields are absent when the server is
	// not ready or integrity management is not configured.
	CapabilityStatus  string `json:"capabilityStatus,omitempty"`
	CapabilityMode    string `json:"capabilityMode,omitempty"`
	CapabilityPending int    `json:"capabilityPending,omitempty"`
	CapabilityRemoved int    `json:"capabilityRemoved,omitempty"`
	CapabilityError   string `json:"capabilityError,omitempty"`
}
