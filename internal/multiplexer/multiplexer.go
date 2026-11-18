package multiplexer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/supervisor"
	"github.com/ADPer0705/outpost/internal/transport"
)

const (
	mcpProtocolVersion = "2024-11-05"
	toolNamespaceSep   = "__"
	defaultCallTimeout = 45 * time.Second
)

type Multiplexer struct {
	version    string
	supervisor *supervisor.Supervisor
	pipeline   *interceptor.Pipeline
	getConfig  interceptor.ConfigProvider
	audit      *audit.Logger

	sessionsMu sync.Mutex
	sessions   map[transport.UpstreamTransport]*upstreamSession
}

type upstreamSession struct {
	name      string
	tr        transport.UpstreamTransport
	nextID    atomic.Int64
	pendingMu sync.Mutex
	pending   map[int64]chan core.JSONRPCMessage

	initMu      sync.Mutex
	initialized bool
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

type toolsListResult struct {
	Tools []mcpTool `json:"tools"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func New(version string, sup *supervisor.Supervisor, pipeline *interceptor.Pipeline, getConfig interceptor.ConfigProvider, auditLog *audit.Logger) *Multiplexer {
	return &Multiplexer{
		version:    version,
		supervisor: sup,
		pipeline:   pipeline,
		getConfig:  getConfig,
		audit:      auditLog,
		sessions:   make(map[transport.UpstreamTransport]*upstreamSession),
	}
}

func (m *Multiplexer) HandleMessage(ctx context.Context, clientID string, raw json.RawMessage) (*core.JSONRPCMessage, error) {
	var msg core.JSONRPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return errResponse(nil, -32700, "parse error: invalid JSON-RPC payload"), nil
	}
	if msg.JSONRPC == "" {
		msg.JSONRPC = "2.0"
	}

	// JSON-RPC notifications have no ID and expect no response body
	if msg.IsNotification() {
		if msg.Method != "" && msg.Method != "notifications/initialized" {
			m.supervisor.BroadcastNotification(ctx, raw)
		}
		return nil, nil
	}

	switch msg.Method {
	case "initialize":
		return m.handleInitialize(msg.ID), nil
	case "ping":
		return okResponse(msg.ID, map[string]any{}), nil
	case "tools/list":
		return m.handleToolsList(ctx, clientID, msg.ID), nil
	case "tools/call":
		return m.handleToolsCall(ctx, clientID, msg, raw)
	default:
		return errResponse(msg.ID, -32601, fmt.Sprintf("method not supported by gateway: %s", msg.Method)), nil
	}
}

func (m *Multiplexer) handleInitialize(id json.RawMessage) *core.JSONRPCMessage {
	result := map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    "outpost",
			"version": m.version,
		},
	}
	return okResponse(id, result)
}

func (m *Multiplexer) handleToolsList(ctx context.Context, clientID string, id json.RawMessage) *core.JSONRPCMessage {
	names := m.supervisor.UpstreamNames()
	cfg := m.getConfig()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		allTools = make([]mcpTool, 0)
	)

	for _, upstreamName := range names {
		wg.Add(1)
		go func(uName string) {
			defer wg.Done()

			callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()

			sess, err := m.acquireSession(callCtx, uName)
			if err != nil {
				return
			}

			resp, err := sess.roundTripWithRetry(callCtx, m.version, "tools/list", map[string]any{})
			if err != nil || resp.Error != nil {
				return
			}

			var parsed toolsListResult
			if err := json.Unmarshal(resp.Result, &parsed); err != nil {
				return
			}

			m.supervisor.SetToolCount(uName, len(parsed.Tools))

			mu.Lock()
			for _, t := range parsed.Tools {
				// Filter out tools denied by this client's policy profile
				if dec := interceptor.EvaluatePolicy(cfg, clientID, uName, t.Name); !dec.Allowed {
					continue
				}
				t.Name = uName + toolNamespaceSep + t.Name
				allTools = append(allTools, t)
			}
			mu.Unlock()
		}(upstreamName)
	}

	wg.Wait()
	return okResponse(id, toolsListResult{Tools: allTools})
}

func (m *Multiplexer) handleToolsCall(ctx context.Context, clientID string, msg core.JSONRPCMessage, raw json.RawMessage) (*core.JSONRPCMessage, error) {
	var params toolCallParams
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.Name == "" {
		return errResponse(msg.ID, -32602, "invalid params: expected tool name"), nil
	}

	parts := strings.SplitN(params.Name, toolNamespaceSep, 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errResponse(msg.ID, -32602, fmt.Sprintf("invalid tool name %q: expected <upstream>__<tool>", params.Name)), nil
	}
	upstreamName, toolName := parts[0], parts[1]

	callCtx := &core.CallContext{
		TraceID:      newTraceID(),
		ClientID:     clientID,
		Method:       "tools/call",
		UpstreamName: upstreamName,
		ToolName:     toolName,
		RawRequest:   raw,
		Labels:       make(map[string]string),
		StartTime:    time.Now().UTC(),
	}

	// Pre-execution interceptors (AuthZ / Policy / future v2 HITL)
	if dec := m.pipeline.RunRequest(ctx, callCtx); dec.Action != core.ActionAllow {
		code := dec.Code
		if code == 0 {
			code = -32001
		}
		m.recordAudit(callCtx, "DENY", dec.Reason)
		return errResponse(msg.ID, code, fmt.Sprintf("policy denied (%s): %s", params.Name, dec.Reason)), nil
	}

	execCtx, cancel := context.WithTimeout(ctx, defaultCallTimeout)
	defer cancel()

	sess, err := m.acquireSession(execCtx, upstreamName)
	if err != nil {
		m.recordAudit(callCtx, "ERROR", err.Error())
		return errResponse(msg.ID, -32002, fmt.Sprintf("upstream %q unavailable: %v", upstreamName, err)), nil
	}

	// Forward with unprefixed tool name
	upstreamParams := toolCallParams{
		Name:      toolName,
		Arguments: params.Arguments,
	}
	upstreamResp, err := sess.roundTripWithRetry(execCtx, m.version, "tools/call", upstreamParams)
	if err != nil {
		m.recordAudit(callCtx, "ERROR", err.Error())
		return errResponse(msg.ID, -32003, fmt.Sprintf("upstream execution error: %v", err)), nil
	}

	// Restore original client JSON-RPC ID
	upstreamResp.JSONRPC = "2.0"
	upstreamResp.ID = msg.ID

	// Post-execution interceptors (future v2 Egress Sanitization / DLP / Audit)
	if dec := m.pipeline.RunResponse(ctx, callCtx, &upstreamResp); dec.Action == core.ActionDeny {
		m.recordAudit(callCtx, "DENY", dec.Reason)
		return errResponse(msg.ID, -32004, fmt.Sprintf("response blocked: %s", dec.Reason)), nil
	}

	if upstreamResp.Error != nil {
		m.recordAudit(callCtx, "ERROR", upstreamResp.Error.Message)
	} else {
		m.recordAudit(callCtx, "ALLOW", "")
	}
	return &upstreamResp, nil
}

func (m *Multiplexer) recordAudit(call *core.CallContext, verdict, reason string) {
	if m.audit == nil {
		return
	}
	m.audit.Record(audit.Event{
		Timestamp:  call.StartTime,
		TraceID:    call.TraceID,
		ClientID:   call.ClientID,
		Method:     call.Method,
		Upstream:   call.UpstreamName,
		Tool:       call.ToolName,
		Verdict:    verdict,
		Reason:     reason,
		DurationMs: time.Since(call.StartTime).Milliseconds(),
	})
}

func (m *Multiplexer) acquireSession(ctx context.Context, upstreamName string) (*upstreamSession, error) {
	tr, err := m.supervisor.GetTransport(ctx, upstreamName)
	if err != nil {
		return nil, err
	}

	m.sessionsMu.Lock()
	// Prune closed sessions lazily
	for k := range m.sessions {
		select {
		case <-k.Done():
			delete(m.sessions, k)
		default:
		}
	}
	sess, exists := m.sessions[tr]
	if !exists {
		sess = &upstreamSession{
			name:    upstreamName,
			tr:      tr,
			pending: make(map[int64]chan core.JSONRPCMessage),
		}
		m.sessions[tr] = sess
		go sess.readLoop()
	}
	m.sessionsMu.Unlock()

	if err := sess.ensureInitialized(ctx, m.version); err != nil {
		return nil, err
	}
	return sess, nil
}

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
	_ = s.tr.Send(ctx, notif)
	s.initialized = true
	return nil
}

func (s *upstreamSession) readLoop() {
	for raw := range s.tr.Receive() {
		var msg core.JSONRPCMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		if msg.IsNotification() {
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

	// Transport closed: unblock any in-flight callers immediately
	s.pendingMu.Lock()
	for id, ch := range s.pending {
		delete(s.pending, id)
		close(ch)
	}
	s.pendingMu.Unlock()
}

func (s *upstreamSession) resetInit() {
	s.initMu.Lock()
	s.initialized = false
	s.initMu.Unlock()
}

func (s *upstreamSession) roundTripWithRetry(ctx context.Context, version, method string, params any) (core.JSONRPCMessage, error) {
	resp, err := s.roundTrip(ctx, method, params)
	if errors.Is(err, transport.ErrSessionExpired) {
		s.resetInit()
		if initErr := s.ensureInitialized(ctx, version); initErr != nil {
			return core.JSONRPCMessage{}, initErr
		}
		return s.roundTrip(ctx, method, params)
	}
	return resp, err
}

func (s *upstreamSession) roundTrip(ctx context.Context, method string, params any) (core.JSONRPCMessage, error) {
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
			return core.JSONRPCMessage{}, fmt.Errorf("upstream %q closed connection mid-request", s.name)
		}
		return resp, nil
	}
}

func okResponse(id json.RawMessage, result any) *core.JSONRPCMessage {
	raw, _ := json.Marshal(result)
	return &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Result:  raw,
	}
}

func errResponse(id json.RawMessage, code int, message string) *core.JSONRPCMessage {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error: &core.JSONRPCError{
			Code:    code,
			Message: message,
		},
	}
}

func newTraceID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
