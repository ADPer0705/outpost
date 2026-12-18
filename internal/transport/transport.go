package transport

import (
	"context"
	"encoding/json"
)

// UpstreamTransport abstracts stdio+bwrap child processes and remote
// Streamable HTTP servers behind a uniform JSON-RPC message channel contract.
//
// In the proxy, `internal/supervisor` manages Start, Done, PID, and Close,
// while `internal/multiplexer` calls Send and reads inbound frames from
// Receive.
//
// Implementations ([StdioTransport], [StreamableHTTPTransport]) must close
// Receive and Done cleanly upon exit or Close and support concurrent Send and
// Close calls without panicking.
type UpstreamTransport interface {
	Start(ctx context.Context) error
	Send(ctx context.Context, msg json.RawMessage) error
	Receive() <-chan json.RawMessage
	Done() <-chan error
	PID() int
	Close() error
}

// TransportFactory constructs an [UpstreamTransport] for the named upstream
// using pre-resolved vault environment variables and HTTP headers.
//
// In the proxy, `internal/daemon` creates a TransportFactory (calling [Build]
// and wiring sandbox/OAuth hooks) and passes it to `internal/supervisor`.
//
// Implementations must not retain mutable references to resolvedEnv or
// resolvedHeaders after construction.
type TransportFactory func(
	name string,
	resolvedEnv, resolvedHeaders map[string]string,
) (UpstreamTransport, error)
