package transport

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/config"
)

// Build creates the concrete [UpstreamTransport] for a [config.UpstreamConfig]
// (`"stdio"` or `"streamable_http"`).
//
// In the proxy, `internal/daemon` calls Build inside its [TransportFactory]
// before attaching [SandboxHook] or [HeaderProvider] callbacks.
//
// Unsupported `cfg.Transport` values fail fast with a descriptive error.
func Build(
	name string,
	cfg config.UpstreamConfig,
	resolvedEnv, resolvedHeaders map[string]string,
) (UpstreamTransport, error) {
	switch cfg.Transport {
	case "stdio":
		return NewStdioTransport(name, cfg, resolvedEnv), nil
	case "streamable_http":
		return NewStreamableHTTPTransport(name, cfg, resolvedHeaders), nil
	default:
		return nil, fmt.Errorf("unsupported transport %q for upstream %q", cfg.Transport, name)
	}
}
