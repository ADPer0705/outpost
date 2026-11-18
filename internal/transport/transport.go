package transport

import (
	"context"
	"encoding/json"
)

// UpstreamTransport abstracts stdio+bwrap child processes and remote Streamable HTTP servers.
type UpstreamTransport interface {
	Start(ctx context.Context) error
	Send(ctx context.Context, msg json.RawMessage) error
	Receive() <-chan json.RawMessage
	Done() <-chan error
	PID() int
	Close() error
}

// TransportFactory constructs a transport for the named upstream using resolved secrets.
type TransportFactory func(name string, resolvedEnv, resolvedHeaders map[string]string) (UpstreamTransport, error)
