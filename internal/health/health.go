// Package health defines the wire format of Outpost's health endpoint.
package health

// Path is the HTTP path of the health endpoint.
const Path = "/health"

// Aggregate health states reported by the health endpoint.
const (
	StatusOK       = "ok"
	StatusStarting = "starting"
	StatusDegraded = "degraded"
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
}
