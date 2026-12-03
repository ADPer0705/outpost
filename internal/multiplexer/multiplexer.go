package multiplexer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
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

// MCPTool represents an MCP tool definition exposed in `tools/list` results.
//
// Produced during upstream discovery, sanitized/pinned by [ToolGuard],
// namespaced as `<upstream>__<tool>` by [Multiplexer], and returned to MCP
// clients.
type MCPTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// ToolMeta holds compiled security metadata and TOFU status for one discovered
// upstream tool.
//
// Returned by [ToolGuard.InspectDiscoveredTools] and [ToolGuard.LookupTool]
// (`internal/discovery.Guard`) so [Multiplexer] can block quarantined tools
// and populate `CompiledTier`, `ExfilSink`, and `lying_hint` on
// [core.CallContext].
type ToolMeta struct {
	Tier             core.BlastRadius
	ExfilSink        bool
	Quarantined      bool
	QuarantineReason string
	LyingHint        bool
}

// ToolGuard sanitizes, pins (TOFU), and compiles discovered MCP tools for
// [Multiplexer].
//
// Implemented by `internal/discovery.Guard` and attached via
// [Multiplexer.SetSecurityHooks].
type ToolGuard interface {
	// InspectDiscoveredTools sanitizes, compiles, and TOFU-verifies tools for upstream.
	InspectDiscoveredTools(upstream string, uCfg config.UpstreamConfig, tools []MCPTool) (sanitized []MCPTool, metas map[string]ToolMeta)
	// LookupTool returns cached compiled metadata and current TOFU quarantine status.
	LookupTool(upstream, tool string) (ToolMeta, bool)
	// InvalidateUpstream clears cached tool manifests when tools/list_changed arrives.
	InvalidateUpstream(upstream string)
}

// ApprovalWaiter resolves [core.ActionSuspend] decisions via HITL before
// upstream tool execution proceeds.
//
// Implemented by `internal/hitl.Gate` (`Gate.WaitApproval`) and attached via
// [Multiplexer.SetSecurityHooks].
type ApprovalWaiter interface {
	// WaitApproval blocks until an operator approves/denies, the timeout expires, or ctx cancels.
	WaitApproval(ctx context.Context, call *core.CallContext, reason string, requiresOTP bool) core.Decision
}

// Multiplexer routes MCP JSON-RPC 2.0 requests and notifications across
// [supervisor.Supervisor]-managed upstreams while enforcing discovery pinning,
// [interceptor.Pipeline] checks, HITL approvals, and audit logging.
//
// Constructed by `internal/daemon` (`daemon.New`) via [New] and invoked by
// `internal/ingress` via [Multiplexer.HandleMessage]. Safe for concurrent use.
type Multiplexer struct {
	version    string
	supervisor *supervisor.Supervisor
	pipeline   *interceptor.Pipeline
	getConfig  interceptor.ConfigProvider
	audit      *audit.Logger

	hooksMu        sync.RWMutex
	toolGuard      ToolGuard
	approvals      ApprovalWaiter
	reasonScrubber func(string) string

	sessionsMu sync.Mutex
	sessions   map[transport.UpstreamTransport]*upstreamSession

	syncMu    sync.Mutex
	syncLocks map[string]*sync.Mutex
}

type upstreamSession struct {
	name      string
	tr        transport.UpstreamTransport
	nextID    atomic.Int64
	pendingMu sync.Mutex
	pending   map[int64]chan core.JSONRPCMessage
	closed    bool

	onToolsChanged func(upstream string)
	onServerReq    func(upstream string, tr transport.UpstreamTransport, msg core.JSONRPCMessage)

	initMu      sync.Mutex
	initialized bool
	initEpoch   uint64
}

type toolsListResult struct {
	Tools []MCPTool `json:"tools"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// New constructs a [Multiplexer] wired to sup for upstream transport lifecycle,
// pipeline for pre/post security interception, getConfig for live config
// lookups, and auditLog for signed audit persistence (may be nil in tests).
//
// Called by `internal/daemon.New` at startup.
func New(version string, sup *supervisor.Supervisor, pipeline *interceptor.Pipeline, getConfig interceptor.ConfigProvider, auditLog *audit.Logger) *Multiplexer {
	return &Multiplexer{
		version:    version,
		supervisor: sup,
		pipeline:   pipeline,
		getConfig:  getConfig,
		audit:      auditLog,
		sessions:   make(map[transport.UpstreamTransport]*upstreamSession),
		syncLocks:  make(map[string]*sync.Mutex),
	}
}

func (m *Multiplexer) upstreamSyncLock(upstream string) *sync.Mutex {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	if m.syncLocks == nil {
		m.syncLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := m.syncLocks[upstream]
	if !ok {
		mu = &sync.Mutex{}
		m.syncLocks[upstream] = mu
	}
	return mu
}

// SetSecurityHooks attaches optional discovery/TOFU ([ToolGuard]) and HITL
// approval ([ApprovalWaiter]) guards. Safe for concurrent use and nil-receiver
// safe.
//
// Called by `internal/daemon.New` after constructing `discovery.Guard` and
// `hitl.Gate`.
func (m *Multiplexer) SetSecurityHooks(tg ToolGuard, aw ApprovalWaiter) {
	if m == nil {
		return
	}
	m.hooksMu.Lock()
	m.toolGuard = tg
	m.approvals = aw
	m.hooksMu.Unlock()
}

// SetReasonScrubber registers a DLP text scrubber applied to denial/audit
// reasons so secrets are redacted before surfacing in audit logs or client
// JSON-RPC error responses. Safe for concurrent use and nil-receiver safe.
//
// Called by `internal/daemon.New` with `dlp.Redactor.RedactText`.
func (m *Multiplexer) SetReasonScrubber(fn func(string) string) {
	if m == nil {
		return
	}
	m.hooksMu.Lock()
	m.reasonScrubber = fn
	m.hooksMu.Unlock()
}

func (m *Multiplexer) securityHooks() (ToolGuard, ApprovalWaiter) {
	m.hooksMu.RLock()
	tg, aw := m.toolGuard, m.approvals
	m.hooksMu.RUnlock()
	return tg, aw
}

func (m *Multiplexer) scrubReason(reason string) string {
	if reason == "" {
		return ""
	}
	m.hooksMu.RLock()
	fn := m.reasonScrubber
	m.hooksMu.RUnlock()
	if fn != nil {
		return fn(reason)
	}
	return reason
}

func (m *Multiplexer) configOrDefault() *config.Config {
	if m != nil && m.getConfig != nil {
		if cfg := m.getConfig(); cfg != nil {
			return cfg
		}
	}
	return &config.Config{}
}

// HandleMessage parses and dispatches one MCP JSON-RPC 2.0 frame for clientID.
//
// Called by `internal/ingress` (`HTTPHandler`) on `POST /mcp`. Handles
// notifications (broadcasting only `notifications/roots/list_changed` and
// `notifications/progress`), `initialize`, `ping`, `tools/list`, and
// `tools/call`, returning a [core.JSONRPCMessage] response (or `(nil, nil)` for
// notifications).
func (m *Multiplexer) HandleMessage(ctx context.Context, clientID string, raw json.RawMessage) (*core.JSONRPCMessage, error) {
	if m == nil {
		return nil, errors.New("multiplexer is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var msg core.JSONRPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return errResponse(nil, core.ErrCodeParse, "parse error: invalid JSON-RPC payload"), nil
	}
	if msg.JSONRPC != "2.0" {
		return errResponse(msg.ID, core.ErrCodeInvalidRequest, "invalid request: jsonrpc must be \"2.0\""), nil
	}

	// JSON-RPC notifications have no ID and expect no response body. Only forward
	// gateway-safe broadcast notifications (not client-scoped cancellations).
	if msg.IsNotification() {
		if (msg.Method == "notifications/roots/list_changed" || msg.Method == "notifications/progress") && m.supervisor != nil {
			m.supervisor.BroadcastNotification(ctx, raw)
		}
		return nil, nil
	}

	if msg.Method == "" {
		return errResponse(msg.ID, core.ErrCodeInvalidRequest, "invalid request: missing method"), nil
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
		return errResponse(msg.ID, core.ErrCodeMethodNotFound, fmt.Sprintf("method not supported by gateway: %s", msg.Method)), nil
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

func (m *Multiplexer) syncUpstreamTools(ctx context.Context, cfg *config.Config, uName string) ([]MCPTool, map[string]ToolMeta, error) {
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	sess, err := m.acquireSession(callCtx, uName)
	if err != nil {
		return nil, nil, err
	}

	resp, err := sess.roundTripWithRetry(callCtx, m.version, "tools/list", map[string]any{})
	if err != nil {
		return nil, nil, err
	}
	if resp.Error != nil {
		return nil, nil, fmt.Errorf("upstream tools/list error (%d): %s", resp.Error.Code, resp.Error.Message)
	}

	var parsed toolsListResult
	if err := json.Unmarshal(resp.Result, &parsed); err != nil {
		return nil, nil, err
	}

	if m.supervisor != nil {
		m.supervisor.SetToolCount(uName, len(parsed.Tools))
	}

	tg, _ := m.securityHooks()
	if tg != nil {
		uCfg := cfg.Upstreams[uName]
		sanitized, metas := tg.InspectDiscoveredTools(uName, uCfg, parsed.Tools)
		for _, t := range sanitized {
			if meta, ok := metas[t.Name]; ok && meta.Quarantined {
				m.recordAudit(&core.CallContext{
					TraceID:      newTraceID(),
					ClientID:     "gateway",
					Method:       "tools/list",
					UpstreamName: uName,
					ToolName:     t.Name,
					CompiledTier: meta.Tier,
					StartTime:    time.Now().UTC(),
				}, "DENY", "tofu quarantine: "+meta.QuarantineReason)
			}
		}
		return sanitized, metas, nil
	}

	return parsed.Tools, nil, nil
}

func (m *Multiplexer) handleToolsList(ctx context.Context, clientID string, id json.RawMessage) *core.JSONRPCMessage {
	if m.supervisor == nil {
		return okResponse(id, toolsListResult{Tools: []MCPTool{}})
	}
	names := m.supervisor.UpstreamNames()
	cfg := m.configOrDefault()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		allTools = make([]MCPTool, 0)
	)

	for _, upstreamName := range names {
		wg.Add(1)
		go func(uName string) {
			defer wg.Done()

			tools, metas, err := m.syncUpstreamTools(ctx, cfg, uName)
			if err != nil {
				return
			}

			mu.Lock()
			for _, t := range tools {
				var tier core.BlastRadius
				if meta, ok := metas[t.Name]; ok {
					if meta.Quarantined {
						continue
					}
					tier = meta.Tier
				}
				if dec := interceptor.EvaluatePolicyWithTier(cfg, clientID, uName, t.Name, tier); !dec.Allowed {
					continue
				}
				t.Name = uName + toolNamespaceSep + t.Name
				allTools = append(allTools, t)
			}
			mu.Unlock()
		}(upstreamName)
	}

	wg.Wait()
	sort.Slice(allTools, func(i, j int) bool {
		return allTools[i].Name < allTools[j].Name
	})
	return okResponse(id, toolsListResult{Tools: allTools})
}

func (m *Multiplexer) handleToolsCall(ctx context.Context, clientID string, msg core.JSONRPCMessage, raw json.RawMessage) (*core.JSONRPCMessage, error) {
	var params toolCallParams
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.Name == "" {
		return errResponse(msg.ID, core.ErrCodeInvalidParams, "invalid params: expected tool name"), nil
	}

	parts := strings.SplitN(params.Name, toolNamespaceSep, 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errResponse(msg.ID, core.ErrCodeInvalidParams, fmt.Sprintf("invalid tool name %q: expected <upstream>__<tool>", params.Name)), nil
	}
	upstreamName, toolName := parts[0], parts[1]

	cfg := m.configOrDefault()
	uCfg, hasUpstream := cfg.Upstreams[upstreamName]
	trust, sens := resolveUpstreamLattice(uCfg)

	meta, _ := core.RequestMetaFromContext(ctx)
	traceID := meta.TraceID
	if traceID == "" {
		traceID = newTraceID()
	}
	labels := make(map[string]string)
	if meta.IdempotencyKey != "" {
		labels["idempotency_key"] = meta.IdempotencyKey
	}

	callCtx := &core.CallContext{
		TraceID:             traceID,
		SpanID:              meta.SpanID,
		TraceParent:         meta.TraceParent,
		ClientID:            clientID,
		SessionID:           meta.SessionID,
		Method:              "tools/call",
		UpstreamName:        upstreamName,
		ToolName:            toolName,
		Arguments:           params.Arguments,
		RawRequest:          raw,
		CompiledTier:        core.Tier0Read,
		UpstreamTrust:       trust,
		UpstreamSensitivity: sens,
		DynamicSensitivity:  sens,
		Labels:              labels,
		StartTime:           time.Now().UTC(),
	}

	if !hasUpstream {
		reason := m.scrubReason(fmt.Sprintf("unknown upstream %q", upstreamName))
		m.recordAudit(callCtx, "DENY", reason)
		return errResponse(msg.ID, core.ErrCodeInvalidParams, reason), nil
	}

	tg, aw := m.securityHooks()

	// Ensure compiled tool tier and TOFU pinning exist even if tools/list wasn't called yet.
	if tg != nil && hasUpstream {
		tMeta, ok := tg.LookupTool(upstreamName, toolName)
		if !ok {
			uLock := m.upstreamSyncLock(upstreamName)
			uLock.Lock()
			tMeta, ok = tg.LookupTool(upstreamName, toolName)
			if !ok {
				_, metas, syncErr := m.syncUpstreamTools(ctx, cfg, upstreamName)
				if syncErr != nil {
					uLock.Unlock()
					reason := m.scrubReason(syncErr.Error())
					m.recordAudit(callCtx, "ERROR", reason)
					return errResponse(msg.ID, core.ErrCodeUpstreamUnavailable, fmt.Sprintf("upstream %q tool discovery failed: %s", upstreamName, reason)), nil
				}
				if synced, found := metas[toolName]; found {
					tMeta = synced
					ok = true
				}
			}
			uLock.Unlock()
		}
		if !ok {
			reason := m.scrubReason(fmt.Sprintf("unknown or unverified tool %q on upstream %q", toolName, upstreamName))
			m.recordAudit(callCtx, "DENY", reason)
			return errResponse(msg.ID, core.ErrCodeInvalidParams, reason), nil
		}
		callCtx.CompiledTier = tMeta.Tier
		callCtx.ExfilSink = tMeta.ExfilSink
		if tMeta.LyingHint {
			callCtx.Labels["lying_hint"] = "true"
		}
		if tMeta.Quarantined {
			reason := m.scrubReason("TOFU rug-pull quarantined: " + tMeta.QuarantineReason)
			m.recordAudit(callCtx, "DENY", reason)
			return errResponse(msg.ID, core.ErrCodeTOFURugPull, reason), nil
		}
	}

	// Pre-execution interceptors (RateLimit -> Policy -> Inspector -> Taint -> Session FSM)
	dec := m.pipeline.RunRequest(ctx, callCtx)
	if dec.Action == core.ActionSuspend {
		if aw == nil {
			dec = core.Decision{Action: core.ActionDeny, Code: core.ErrCodeHITLRejected, Reason: "HITL approval required but no gate configured: " + dec.Reason}
		} else {
			dec = aw.WaitApproval(ctx, callCtx, dec.Reason, dec.RequiresOTP)
		}
	}
	if dec.Action != "" && dec.Action != core.ActionAllow && dec.Action != core.ActionMutate {
		code := dec.Code
		if code == 0 {
			code = core.ErrCodeAuthOrPolicy
		}
		reason := m.scrubReason(dec.Reason)
		m.recordAudit(callCtx, "DENY", reason)
		return errResponse(msg.ID, code, fmt.Sprintf("blocked (%s): %s", params.Name, reason)), nil
	}

	// Idempotency cache short-circuit (populated via Labels by ratelimit interceptor)
	if cached, ok := callCtx.Labels["idempotency_cached_result"]; ok && cached != "" {
		var cachedMsg core.JSONRPCMessage
		if json.Unmarshal([]byte(cached), &cachedMsg) == nil {
			cachedMsg.JSONRPC = "2.0"
			cachedMsg.ID = msg.ID
			if rDec := m.pipeline.RunResponse(ctx, callCtx, &cachedMsg); rDec.Action == core.ActionDeny {
				code := rDec.Code
				if code == 0 {
					code = core.ErrCodeResponseBlocked
				}
				reason := m.scrubReason(rDec.Reason)
				m.recordAudit(callCtx, "DENY", reason)
				return errResponse(msg.ID, code, fmt.Sprintf("response blocked: %s", reason)), nil
			}
			m.recordAudit(callCtx, "ALLOW", "idempotency-cache-hit")
			return &cachedMsg, nil
		}
	}

	m.pipeline.CommitRequest(callCtx)

	execCtx, cancel := context.WithTimeout(ctx, defaultCallTimeout)
	defer cancel()

	sess, err := m.acquireSession(execCtx, upstreamName)
	if err != nil {
		reason := m.scrubReason(err.Error())
		m.recordAudit(callCtx, "ERROR", reason)
		return errResponse(msg.ID, core.ErrCodeUpstreamUnavailable, fmt.Sprintf("upstream %q unavailable: %s", upstreamName, reason)), nil
	}

	// Forward with unprefixed tool name and any pipeline-mutated arguments
	upstreamParams := toolCallParams{
		Name:      toolName,
		Arguments: callCtx.Arguments,
	}
	upstreamResp, err := sess.roundTripWithRetry(execCtx, m.version, "tools/call", upstreamParams)
	if err != nil {
		reason := m.scrubReason(err.Error())
		m.recordAudit(callCtx, "ERROR", reason)
		return errResponse(msg.ID, core.ErrCodeUpstreamExec, fmt.Sprintf("upstream execution error: %s", reason)), nil
	}

	// Restore original client JSON-RPC ID
	upstreamResp.JSONRPC = "2.0"
	upstreamResp.ID = msg.ID

	// Post-execution interceptors (Sanitizer -> DLP -> Session Risk FSM -> Taint Extraction -> RateLimit)
	if rDec := m.pipeline.RunResponse(ctx, callCtx, &upstreamResp); rDec.Action == core.ActionDeny {
		code := rDec.Code
		if code == 0 {
			code = core.ErrCodeResponseBlocked
		}
		reason := m.scrubReason(rDec.Reason)
		m.recordAudit(callCtx, "DENY", reason)
		return errResponse(msg.ID, code, fmt.Sprintf("response blocked: %s", reason)), nil
	}

	if upstreamResp.Error != nil {
		m.recordAudit(callCtx, "ERROR", upstreamResp.Error.Message)
	} else {
		m.recordAudit(callCtx, "ALLOW", "")
	}
	return &upstreamResp, nil
}

func resolveUpstreamLattice(uCfg config.UpstreamConfig) (core.TrustLevel, core.Sensitivity) {
	trust, ok := core.ParseTrustLevel(uCfg.Trust)
	if !ok {
		if uCfg.Transport == "streamable_http" || !uCfg.Sandbox.Enabled || uCfg.Sandbox.Network {
			trust = core.TrustUntrusted
		} else {
			trust = core.TrustTrusted
		}
	}
	sens := core.ParseSensitivity(uCfg.Sensitivity)
	return trust, sens
}

func (m *Multiplexer) recordAudit(call *core.CallContext, verdict, reason string) {
	if m.audit == nil {
		return
	}
	reason = m.scrubReason(reason)
	riskScore, _ := strconv.Atoi(call.Labels["risk_score"])
	m.audit.Record(audit.Event{
		Timestamp:  call.StartTime,
		TraceID:    call.TraceID,
		SpanID:     call.SpanID,
		ClientID:   call.ClientID,
		SessionID:  call.SessionID,
		Method:     call.Method,
		Upstream:   call.UpstreamName,
		Tool:       call.ToolName,
		Tier:       string(call.CompiledTier),
		RiskScore:  riskScore,
		Mutations:  append([]string(nil), call.Mutations...),
		Verdict:    verdict,
		Reason:     reason,
		DurationMs: time.Since(call.StartTime).Milliseconds(),
	})
}

func (m *Multiplexer) acquireSession(ctx context.Context, upstreamName string) (*upstreamSession, error) {
	if m.supervisor == nil {
		return nil, errors.New("no supervisor configured")
	}
	tr, err := m.supervisor.GetTransport(ctx, upstreamName)
	if err != nil {
		return nil, err
	}

	m.sessionsMu.Lock()
	// Prune closed sessions for stale transports lazily; keep a closed session
	// matching the current tr so we reject calls until supervisor clears it.
	for k, s := range m.sessions {
		if k != tr && s.isClosed() {
			delete(m.sessions, k)
		}
	}
	sess, exists := m.sessions[tr]
	if exists && sess.isClosed() {
		m.sessionsMu.Unlock()
		return nil, fmt.Errorf("upstream %q transport closed", upstreamName)
	}
	if !exists {
		sess = &upstreamSession{
			name:    upstreamName,
			tr:      tr,
			pending: make(map[int64]chan core.JSONRPCMessage),
			onToolsChanged: func(up string) {
				if tg, _ := m.securityHooks(); tg != nil {
					tg.InvalidateUpstream(up)
				}
			},
			onServerReq: m.dispatchUpstreamRequest,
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

func (m *Multiplexer) dispatchUpstreamRequest(upstreamName string, targetTr transport.UpstreamTransport, msg core.JSONRPCMessage) {
	resp := errResponse(msg.ID, core.ErrCodeBidirectional, fmt.Sprintf("server-initiated method %q rejected by gateway", msg.Method))

	m.recordAudit(&core.CallContext{
		TraceID:      newTraceID(),
		ClientID:     "upstream:" + upstreamName,
		Method:       msg.Method,
		UpstreamName: upstreamName,
		ToolName:     msg.Method,
		StartTime:    time.Now().UTC(),
	}, "DENY", resp.Error.Message)

	if targetTr != nil {
		if raw, err := json.Marshal(resp); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = targetTr.Send(ctx, raw)
			cancel()
		}
	}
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
	if err := s.tr.Send(ctx, notif); err != nil {
		return fmt.Errorf("mcp initialized notification: %w", err)
	}
	s.initialized = true
	s.initEpoch++
	return nil
}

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
		// Strictly reject/route server-initiated RPC requests separately from
		// responses so a rogue upstream cannot hijack an in-flight call ID.
		if msg.IsRequest() {
			if s.onServerReq != nil {
				go s.onServerReq(s.name, s.tr, msg)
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

	// Transport closed: mark closed and unblock any in-flight callers immediately
	s.pendingMu.Lock()
	s.closed = true
	for id, ch := range s.pending {
		delete(s.pending, id)
		close(ch)
	}
	s.pendingMu.Unlock()
}

func (s *upstreamSession) isClosed() bool {
	s.pendingMu.Lock()
	closed := s.closed
	s.pendingMu.Unlock()
	return closed
}

func (s *upstreamSession) currentInitEpoch() uint64 {
	s.initMu.Lock()
	epoch := s.initEpoch
	s.initMu.Unlock()
	return epoch
}

func (s *upstreamSession) resetInit(expectedEpoch uint64) {
	s.initMu.Lock()
	if s.initEpoch == expectedEpoch {
		s.initialized = false
	}
	s.initMu.Unlock()
}

func (s *upstreamSession) roundTripWithRetry(ctx context.Context, version, method string, params any) (core.JSONRPCMessage, error) {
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
