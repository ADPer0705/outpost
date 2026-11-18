package transport

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/config"
)

// Build creates the concrete UpstreamTransport for an UpstreamConfig.
func Build(name string, cfg config.UpstreamConfig, resolvedEnv, resolvedHeaders map[string]string) (UpstreamTransport, error) {
	switch cfg.Transport {
	case "stdio":
		return NewStdioTransport(name, cfg, resolvedEnv), nil
	case "streamable_http":
		return NewStreamableHTTPTransport(name, cfg, resolvedHeaders), nil
	default:
		return nil, fmt.Errorf("unsupported transport %q for upstream %q", cfg.Transport, name)
	}
}
