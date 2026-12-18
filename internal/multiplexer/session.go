package multiplexer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/transport"
)

// =============================================================================
// Constants & types
// =============================================================================

// maxConcurrentServerReqs caps concurrent goroutines handling unsolicited
// server-initiated RPC rejections per upstream transport.
const maxConcurrentServerReqs = 16

// upstreamSession correlates JSON-RPC integer request IDs, manages lazy MCP
// initialize handshakes/epochs, and isolates server-initiated RPC frames for a
// single live [transport.UpstreamTransport].
type upstreamSession struct {
	name         string
	tr           transport.UpstreamTransport
	nextID       atomic.Int64
	pendingMu    sync.Mutex
	pending      map[int64]chan core.JSONRPCMessage
	closed       bool
	serverReqSem chan struct{}

	onToolsChanged func(upstream string)
	onServerReq    func(upstream string, tr transport.UpstreamTransport, msg core.JSONRPCMessage)

	initMu      sync.Mutex
	initialized bool
	initEpoch   uint64
}

// newUpstreamSession initializes an [upstreamSession] bound to tr with
// bounded server-request rejection concurrency.
func newUpstreamSession(
	name string,
	tr transport.UpstreamTransport,
	onToolsChanged func(string),
	onServerReq func(string, transport.UpstreamTransport, core.JSONRPCMessage),
) *upstreamSession {
	return &upstreamSession{
		name:           name,
		tr:             tr,
		pending:        make(map[int64]chan core.JSONRPCMessage),
		serverReqSem:   make(chan struct{}, maxConcurrentServerReqs),
		onToolsChanged: onToolsChanged,
		onServerReq:    onServerReq,
	}
}

// =============================================================================
// Initialization & round-trip
// =============================================================================

// ensureInitialized performs the MCP `initialize` + `notifications/initialized`
// handshake once per initialization epoch.
func (s *upstreamSession) ensureInitialized(ctx context.Context, version string) error {
	s.initMu.Lock()
	defer s.initMu.Unlock()

	if s.initialized {
		return nil
	}

	initParams := map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "outpost-gateway",
			"version": version,
		},
	}
	resp, err := s.roundTrip(ctx, "initialize", initParams)
	if err != nil {
		if sp, ok := s.tr.(interface{ LastStderr() string }); ok {
			if tail := sp.LastStderr(); tail != "" {
				return fmt.Errorf("mcp initialize handshake: %w (stderr: %s)", err, tail)
			}
		}
		return fmt.Errorf("mcp initialize handshake: %w", err)
	}
	if resp.Error != nil {
		return fmt.Errorf("mcp initialize error (%d): %s", resp.Error.Code, resp.Error.Message)
	}

	notif, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if err := s.tr.Send(ctx, notif); err != nil {
		return fmt.Errorf("mcp initialized notification: %w", err)
	}
	s.initialized = true
	s.initEpoch++
	return nil
}

// roundTripWithRetry executes an upstream JSON-RPC request and re-initializes
// once if the upstream reports [transport.ErrSessionExpired].
func (s *upstreamSession) roundTripWithRetry(
	ctx context.Context,
	version, method string,
	params any,
) (core.JSONRPCMessage, error) {
	epoch := s.currentInitEpoch()
	resp, err := s.roundTrip(ctx, method, params)
	if errors.Is(err, transport.ErrSessionExpired) {
		s.resetInit(epoch)
		if initErr := s.ensureInitialized(ctx, version); initErr != nil {
			return core.JSONRPCMessage{}, initErr
		}
		return s.roundTrip(ctx, method, params)
	}
	return resp, err
}

// roundTrip sends one serialized JSON-RPC request frame with a monotonically
// allocated integer ID and awaits its correlated response or context timeout.
func (s *upstreamSession) roundTrip(
	ctx context.Context,
	method string,
	params any,
) (core.JSONRPCMessage, error) {
	upID := s.nextID.Add(1)
	idRaw, _ := json.Marshal(upID)
	paramsRaw, err := json.Marshal(params)
	if err != nil {
		return core.JSONRPCMessage{}, err
	}

	reqBytes, err := json.Marshal(core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      idRaw,
		Method:  method,
		Params:  paramsRaw,
	})
	if err != nil {
		return core.JSONRPCMessage{}, err
	}

	respCh := make(chan core.JSONRPCMessage, 1)
	s.pendingMu.Lock()
	if s.closed {
		s.pendingMu.Unlock()
		return core.JSONRPCMessage{}, fmt.Errorf("upstream %q closed connection", s.name)
	}
	s.pending[upID] = respCh
	s.pendingMu.Unlock()

	if err := s.tr.Send(ctx, reqBytes); err != nil {
		s.pendingMu.Lock()
		delete(s.pending, upID)
		s.pendingMu.Unlock()
		return core.JSONRPCMessage{}, err
	}

	select {
	case <-ctx.Done():
		s.pendingMu.Lock()
		delete(s.pending, upID)
		s.pendingMu.Unlock()
		return core.JSONRPCMessage{}, ctx.Err()
	case resp, ok := <-respCh:
		if !ok {
			return core.JSONRPCMessage{}, fmt.Errorf(
				"upstream %q closed connection mid-request", s.name,
			)
		}
		return resp, nil
	}
}

// currentInitEpoch returns the session's current initialization generation.
func (s *upstreamSession) currentInitEpoch() uint64 {
	s.initMu.Lock()
	epoch := s.initEpoch
	s.initMu.Unlock()
	return epoch
}

// resetInit marks the session uninitialized when its epoch matches
// expectedEpoch, avoiding clobbering concurrent re-initialization.
func (s *upstreamSession) resetInit(expectedEpoch uint64) {
	s.initMu.Lock()
	if s.initEpoch == expectedEpoch {
		s.initialized = false
	}
	s.initMu.Unlock()
}

// =============================================================================
// Receive loop & state
// =============================================================================

// readLoop consumes frames from s.tr.Receive, dispatching notifications and
// server-initiated RPC rejections out-of-band and resolving pending requests.
func (s *upstreamSession) readLoop() {
	for raw := range s.tr.Receive() {
		var msg core.JSONRPCMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		if msg.IsNotification() {
			if msg.Method == "notifications/tools/list_changed" && s.onToolsChanged != nil {
				s.onToolsChanged(s.name)
			}
			continue
		}
		// Strictly isolate server-initiated RPC requests from responses so a
		// rogue upstream cannot hijack an in-flight call ID.
		if msg.IsRequest() {
			if s.onServerReq != nil {
				if s.serverReqSem != nil {
					select {
					case s.serverReqSem <- struct{}{}:
						go func(m core.JSONRPCMessage) {
							defer func() { <-s.serverReqSem }()
							s.onServerReq(s.name, s.tr, m)
						}(msg)
					default:
						// Drop excess flooded requests to bound goroutines.
					}
				} else {
					go s.onServerReq(s.name, s.tr, msg)
				}
			}
			continue
		}
		if !msg.IsResponse() {
			continue
		}

		var upID int64
		if err := json.Unmarshal(msg.ID, &upID); err != nil {
			continue
		}

		s.pendingMu.Lock()
		ch, ok := s.pending[upID]
		if ok {
			delete(s.pending, upID)
		}
		s.pendingMu.Unlock()

		if ok {
			ch <- msg
		}
	}

	// Transport closed: mark closed and unblock any in-flight callers cleanly.
	s.pendingMu.Lock()
	s.closed = true
	for id, ch := range s.pending {
		delete(s.pending, id)
		close(ch)
	}
	s.pendingMu.Unlock()
}

// isClosed reports whether readLoop has terminated after transport closure.
func (s *upstreamSession) isClosed() bool {
	s.pendingMu.Lock()
	closed := s.closed
	s.pendingMu.Unlock()
	return closed
}
