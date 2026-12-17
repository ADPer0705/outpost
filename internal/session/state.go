package session

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/taint"
)

// === Constants ===============================================================

// Session lifecycle capacity, idle TTL, and split-turn scoring caps.
const (
	sessionIdleEvictTTL = 30 * time.Minute
	maxSessions         = 1024
	maxRecentChunks     = 4
	maxChunkBytes       = 2048
)

// === Types ===================================================================

// InjectionClassifier scores text payloads for injection in `[0.0, 1.0]`.
//
// Implemented by `internal/detector.Service` (`ClassifyInjection`) and invoked
// outside the session lock by [Manager.OnResponse] over both single-turn
// responses and sliding multi-turn untrusted context windows.
type InjectionClassifier interface {
	// ClassifyInjection returns one prompt-injection probability per text in
	// [0.0, 1.0]. Returning an error causes [Manager.OnResponse] to deny under
	// `fail_mode: "closed"` or skip the ML bump (deterministic rules stay on).
	ClassifyInjection(ctx context.Context, texts []string) ([]float32, error)
}

// Snapshot is a JSON-serializable, read-only view of one session's IFC lattice
// and monotonic risk FSM state at a point in time.
//
// Returned in sorted `SessionKey` order by [Manager.List] and mapped into
// `control.SessionView` by `internal/daemon` for `outpost session ls`.
type Snapshot struct {
	SessionKey             string                `json:"session_key"`
	ClientID               string                `json:"client_id"`
	SessionID              string                `json:"session_id"`
	RiskScore              float64               `json:"risk_score"`
	State                  core.SessionRiskState `json:"state"`
	UntrustedInputIngested bool                  `json:"untrusted_input_ingested"`
	MaxSensitivityRead     core.Sensitivity      `json:"max_sensitivity_read"`
	PostUntrustedSinkCalls int                   `json:"post_untrusted_sink_calls"`
	LastActivity           time.Time             `json:"last_activity"`
}

// record stores mutable per-session IFC lattice and risk FSM state (under mu).
type record struct {
	clientID               string
	sessionID              string
	riskScore              float64
	untrustedInputIngested bool
	maxSensitivityRead     core.Sensitivity
	postUntrustedSinkCalls int
	recentUntrustedChunks  []string
	lastActivity           time.Time
}

// riskState maps monotonic `riskScore` onto the three-state FSM lattice.
func (r *record) riskState() core.SessionRiskState {
	switch {
	case r.riskScore >= 70:
		return core.RiskQuarantine
	case r.riskScore >= 30:
		return core.RiskElevated
	default:
		return core.RiskClean
	}
}

// Manager enforces the Lethal Trifecta IFC lattice and monotonic context risk
// FSM (`session_fsm`) across client MCP sessions.
//
// Constructed by `internal/daemon` via [NewManager] and registered into
// `internal/interceptor.Pipeline`. Safe for concurrent use by HTTP request and
// admin control-plane goroutines.
type Manager struct {
	getConfig  func() *config.Config
	classifier InjectionClassifier
	onReset    func(sessionKey string)
	now        func() time.Time

	mu       sync.Mutex
	sessions map[string]*record
}

// === Construction ============================================================

// NewManager constructs a session risk and IFC [Manager].
//
// getConfig supplies live hot-reloaded thresholds (falling back to defaults if
// nil or returning nil); classifier is an optional [InjectionClassifier]; and
// onReset (optional) is invoked with each evicted or operator-reset sessionKey
// (`"<client>\x00<session>"`) so `internal/daemon` clears paired taint state.
func NewManager(
	getConfig func() *config.Config,
	classifier InjectionClassifier,
	onReset func(sessionKey string),
) *Manager {
	return &Manager{
		getConfig:  getConfig,
		classifier: classifier,
		onReset:    onReset,
		now:        time.Now,
		sessions:   make(map[string]*record),
	}
}

// === Interceptor Stage =======================================================

// Name returns `"session_fsm"`, identifying this stage in the interceptor
// pipeline and audit logs.
func (m *Manager) Name() string { return "session_fsm" }

// OnRequest enforces session quarantine, the Lethal Trifecta gate, outbound
// post-untrusted sink budgets, and elevated-risk HITL escalation before a
// `tools/call` executes upstream.
//
// Non-`tools/call` methods, nil calls, and clean unknown sessions pass with
// [core.ActionAllow]. Evaluates in priority order:
//  1. Quarantined sessions (`risk >= 70`): [core.ActionDeny]
//     ([core.ErrCodeAuthOrPolicy]) for any `ExfilSink` or `TIER_1_WRITE`+ call.
//  2. Lethal Trifecta (`untrustedInputIngested` && read >= `CONFIDENTIAL` &&
//     (`ExfilSink` || `TIER_2_EXEC`+)): [core.ActionSuspend].
//  3. Post-untrusted `ExfilSink` call budget exceeded: [core.ActionSuspend].
//  4. Elevated session (`risk >= 30`) on `ExfilSink` or `TIER_1_WRITE`+:
//     [core.ActionSuspend].
//
// Populates `call.Labels["risk_score"]` and `call.Labels["risk_state"]` when
// `call.Labels` is non-nil.
func (m *Manager) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if m == nil || call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}

	sKey := call.SessionKey()
	var cfg *config.Config
	if m.getConfig != nil {
		cfg = m.getConfig()
	}
	now := m.nowTime()

	m.mu.Lock()
	evicted := m.evictIdleLocked(now)

	rec, ok := m.sessions[sKey]
	if !ok {
		m.mu.Unlock()
		m.notifyResets(evicted)
		return core.Decision{Action: core.ActionAllow}
	}
	rec.lastActivity = now

	if call.Labels != nil {
		call.Labels["risk_score"] = fmt.Sprintf("%d", int(math.Round(rec.riskScore)))
		call.Labels["risk_state"] = string(rec.riskState())
	}

	state := rec.riskState()
	highRiskCall := call.ExfilSink || call.CompiledTier.Rank() >= core.Tier1Write.Rank()

	// 1. Quarantined sessions lose all write/exec/destructive/exfil tools.
	if state == core.RiskQuarantine && highRiskCall {
		dec := core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeAuthOrPolicy,
			Reason: fmt.Sprintf(
				"session quarantined (risk=%.0f): capability revoked",
				rec.riskScore,
			),
		}
		m.mu.Unlock()
		m.notifyResets(evicted)
		return dec
	}

	// 2. Lethal Trifecta IFC gate: untrusted + >=Confidential + sink/exec.
	if rec.untrustedInputIngested &&
		rec.maxSensitivityRead.Rank() >= core.SensitivityConfidential.Rank() {
		if call.ExfilSink || call.CompiledTier.Rank() >= core.Tier2Exec.Rank() {
			dec := core.Decision{
				Action:      core.ActionSuspend,
				RequiresOTP: call.CompiledTier == core.Tier3Destructive,
				Reason: fmt.Sprintf(
					"lethal trifecta active (untrusted + %s read): human approval required",
					rec.maxSensitivityRead,
				),
			}
			m.mu.Unlock()
			m.notifyResets(evicted)
			return dec
		}
	}

	// 3. Post-untrusted ExfilSink call budget gate.
	budget := 0
	if cfg != nil {
		budget = cfg.Security.Taint.PostUntrustedSinkCallBudget
	}
	if budget <= 0 {
		budget = 5
	}
	if rec.untrustedInputIngested &&
		call.ExfilSink &&
		rec.postUntrustedSinkCalls+1 > budget {
		dec := core.Decision{
			Action:      core.ActionSuspend,
			RequiresOTP: call.CompiledTier == core.Tier3Destructive,
			Reason: fmt.Sprintf(
				"post-untrusted outbound sink budget (%d) exceeded",
				budget,
			),
		}
		m.mu.Unlock()
		m.notifyResets(evicted)
		return dec
	}

	// 4. Elevated risk escalates ExfilSink and TIER_1_WRITE+ calls to HITL.
	if state == core.RiskElevated && highRiskCall {
		dec := core.Decision{
			Action:      core.ActionSuspend,
			RequiresOTP: call.CompiledTier == core.Tier3Destructive,
			Reason:      fmt.Sprintf("session risk elevated (score=%.0f)", rec.riskScore),
		}
		m.mu.Unlock()
		m.notifyResets(evicted)
		return dec
	}

	m.mu.Unlock()
	m.notifyResets(evicted)
	return core.Decision{Action: core.ActionAllow}
}

// CommitRequest increments the session's post-untrusted `ExfilSink` counter
// only after all request validators and any HITL approval have succeeded.
// Implements `interceptor.RequestCommitter`.
func (m *Manager) CommitRequest(call *core.CallContext) {
	if m == nil || call == nil || call.Method != "tools/call" || !call.ExfilSink {
		return
	}
	sKey := call.SessionKey()
	now := m.nowTime()

	m.mu.Lock()
	evicted := m.evictIdleLocked(now)
	if rec, ok := m.sessions[sKey]; ok && rec.untrustedInputIngested {
		rec.postUntrustedSinkCalls++
		rec.lastActivity = now
	}
	m.mu.Unlock()
	m.notifyResets(evicted)
}

// OnResponse updates monotonic session IFC metadata and risk score from an
// upstream MCP response (including JSON-RPC error payloads).
//
// Latches high-water `MaxSensitivityRead` (skipping `UpstreamSensitivity` when
// `resp.Error != nil`) and `UntrustedInputIngested`, buffers untrusted or
// semi-trusted text excerpts (up to 4 chunks of 2048 bytes) for split-turn
// detection, calls [InjectionClassifier.ClassifyInjection] outside `m.mu`, and
// applies monotonic risk saturation plus `sanitized_count` (+20) and
// `lying_hint` (+25) bumps. Updates `call.Labels["risk_score"]` and
// `call.Labels["risk_state"]` when non-nil, and returns [core.ActionDeny]
// ([core.ErrCodeResponseBlocked]) if `ClassifyInjection` fails under
// `security.detector.fail_mode: "closed"`.
func (m *Manager) OnResponse(
	ctx context.Context,
	call *core.CallContext,
	resp *core.JSONRPCMessage,
) core.Decision {
	if m == nil || call == nil || resp == nil {
		return core.Decision{Action: core.ActionAllow}
	}

	sKey := call.SessionKey()
	sid := call.SessionID
	if sid == "" {
		sid = "default:" + call.ClientID
	}

	effSens := call.DynamicSensitivity
	if resp.Error == nil {
		if call.UpstreamSensitivity.Rank() > effSens.Rank() {
			effSens = call.UpstreamSensitivity
		}
		if effSens == "" {
			effSens = core.SensitivityInternal
		}
	}

	plain := extractResponseText(resp)

	m.mu.Lock()
	rec, evicted := m.getOrCreateLocked(sKey, call.ClientID, sid, m.nowTime())
	origRec := rec
	if effSens != "" && effSens.Rank() > rec.maxSensitivityRead.Rank() {
		rec.maxSensitivityRead = effSens
	}
	if call.UpstreamTrust == core.TrustUntrusted {
		rec.untrustedInputIngested = true
	}

	var textsToScore []string
	if plain != "" {
		textsToScore = append(textsToScore, plain)
		if call.UpstreamTrust == core.TrustUntrusted ||
			call.UpstreamTrust == core.TrustSemiTrusted {
			snip := truncateUTF8Bytes(plain, maxChunkBytes)
			rec.recentUntrustedChunks = append(rec.recentUntrustedChunks, snip)
			if len(rec.recentUntrustedChunks) > maxRecentChunks {
				shift := len(rec.recentUntrustedChunks) - maxRecentChunks
				copy(rec.recentUntrustedChunks, rec.recentUntrustedChunks[shift:])
				clear(rec.recentUntrustedChunks[maxRecentChunks:])
				rec.recentUntrustedChunks = rec.recentUntrustedChunks[:maxRecentChunks]
			}
			if len(rec.recentUntrustedChunks) > 1 {
				textsToScore = append(
					textsToScore,
					strings.Join(rec.recentUntrustedChunks, " "),
				)
			}
		}
	}
	sanCount := 0
	lyingHint := false
	if call.Labels != nil {
		sanCount, _ = strconv.Atoi(call.Labels["sanitized_count"])
		lyingHint = call.Labels["lying_hint"] == "true"
	}
	classifier := m.classifier
	m.mu.Unlock()
	m.notifyResets(evicted)

	var (
		maxInjScore float64
		failClosed  bool
		failReason  string
	)
	if classifier != nil && len(textsToScore) > 0 {
		scores, err := classifier.ClassifyInjection(ctx, textsToScore)
		if err != nil {
			var cfg *config.Config
			if m.getConfig != nil {
				cfg = m.getConfig()
			}
			if cfg != nil && strings.EqualFold(
				strings.TrimSpace(cfg.Security.Detector.FailMode),
				"closed",
			) {
				failClosed = true
				failReason = fmt.Sprintf("detector fail_mode=closed: %v", err)
			}
		} else {
			for _, sc := range scores {
				v := float64(sc)
				if math.IsNaN(v) {
					continue
				}
				if v > 1.0 {
					v = 1.0
				} else if v < 0 {
					v = 0
				}
				if v > maxInjScore {
					maxInjScore = v
				}
			}
		}
	}

	nowAfter := m.nowTime()
	m.mu.Lock()
	evictedAfter := m.evictIdleLocked(nowAfter)
	if cur, ok := m.sessions[sKey]; ok && cur == origRec {
		cur.lastActivity = nowAfter
		if maxInjScore >= 0.30 {
			cur.untrustedInputIngested = true
		}

		// Monotonic saturating accumulation — never decays over time.
		var weight float64
		switch {
		case maxInjScore >= 0.50:
			weight = 0.85
		case maxInjScore >= 0.25:
			weight = 0.35
		}
		if weight > 0 {
			cur.riskScore = 100.0 *
				(1.0 - (1.0-cur.riskScore/100.0)*(1.0-weight*maxInjScore))
		}
		if sanCount > 0 {
			cur.riskScore = math.Min(100.0, cur.riskScore+20.0)
		}
		if lyingHint {
			cur.riskScore = math.Min(100.0, cur.riskScore+25.0)
		}
		if call.Labels != nil {
			call.Labels["risk_score"] = fmt.Sprintf("%d", int(math.Round(cur.riskScore)))
			call.Labels["risk_state"] = string(cur.riskState())
		}
	}
	m.mu.Unlock()
	m.notifyResets(evictedAfter)

	if failClosed {
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeResponseBlocked,
			Reason: failReason,
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

// === Control & Queries =======================================================

// List evicts idle sessions older than 30 minutes and returns sorted
// [Snapshot] copies of all active sessions.
//
// Used by `internal/daemon` (`ListSessions`) to back `outpost session ls`.
func (m *Manager) List() []Snapshot {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	evicted := m.evictIdleLocked(m.nowTime())

	keys := make([]string, 0, len(m.sessions))
	for k := range m.sessions {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make([]Snapshot, 0, len(keys))
	for _, k := range keys {
		r := m.sessions[k]
		out = append(out, Snapshot{
			SessionKey:             r.clientID + ":" + r.sessionID,
			ClientID:               r.clientID,
			SessionID:              r.sessionID,
			RiskScore:              r.riskScore,
			State:                  r.riskState(),
			UntrustedInputIngested: r.untrustedInputIngested,
			MaxSensitivityRead:     r.maxSensitivityRead,
			PostUntrustedSinkCalls: r.postUntrustedSinkCalls,
			LastActivity:           r.lastActivity,
		})
	}
	m.mu.Unlock()
	m.notifyResets(evicted)
	return out
}

// Reset clears all tracked state for every session matching sessionID by bare
// `SessionID`, `"<clientID>:<sessionID>"`, or internal NUL-delimited
// `SessionKey`, invoking any registered `onReset` hook for each removed key.
//
// Returns false on a nil receiver or blank sessionID, and true if at least one
// session matched and was cleared. Used by `internal/daemon` (`ResetSession`)
// to back `outpost session reset`.
func (m *Manager) Reset(sessionID string) bool {
	if m == nil || strings.TrimSpace(sessionID) == "" {
		return false
	}
	m.mu.Lock()
	var resetKeys []string
	for k, r := range m.sessions {
		if r.sessionID == sessionID ||
			(r.clientID+":"+r.sessionID) == sessionID ||
			k == sessionID {
			delete(m.sessions, k)
			resetKeys = append(resetKeys, k)
		}
	}
	m.mu.Unlock()

	m.notifyResets(resetKeys)
	return len(resetKeys) > 0
}

// HasQuarantinedClient reports whether any active (non-idle) session belonging
// to clientID is currently in [core.RiskQuarantine]. Nil-receiver safe.
func (m *Manager) HasQuarantinedClient(clientID string) bool {
	if m == nil || clientID == "" {
		return false
	}
	m.mu.Lock()
	evicted := m.evictIdleLocked(m.nowTime())
	var quarantined bool
	for _, r := range m.sessions {
		if r.clientID == clientID && r.riskState() == core.RiskQuarantine {
			quarantined = true
			break
		}
	}
	m.mu.Unlock()
	m.notifyResets(evicted)
	return quarantined
}

// IsProtected reports whether sessionKey currently exists in m within the
// 30-minute idle TTL and holds a non-clean risk state ([core.RiskElevated] or
// [core.RiskQuarantine]), so paired stores avoid evicting high-risk sessions
// prematurely without invoking `onReset` callbacks under external locks.
func (m *Manager) IsProtected(sessionKey string) bool {
	if m == nil || sessionKey == "" {
		return false
	}
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[sessionKey]
	if !ok || now.Sub(rec.lastActivity) > sessionIdleEvictTTL {
		return false
	}
	return rec.riskState() != core.RiskClean
}

// === Helpers =================================================================

// nowTime returns the current timestamp from m.now or time.Now.
func (m *Manager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// notifyResets dispatches m.onReset outside m.mu for each removed sessionKey.
func (m *Manager) notifyResets(keys []string) {
	if m.onReset == nil || len(keys) == 0 {
		return
	}
	for _, k := range keys {
		m.onReset(k)
	}
}

// getOrCreateLocked returns an active record for sKey after idle eviction,
// enforcing maxSessions capacity if needed. Caller must hold m.mu.
func (m *Manager) getOrCreateLocked(
	sKey, clientID, sessionID string,
	now time.Time,
) (*record, []string) {
	evicted := m.evictIdleLocked(now)
	if m.sessions == nil {
		m.sessions = make(map[string]*record)
	}
	rec, ok := m.sessions[sKey]
	if !ok {
		if len(m.sessions) >= maxSessions {
			if victimKey := selectEvictionVictim(m.sessions, clientID); victimKey != "" {
				delete(m.sessions, victimKey)
				evicted = append(evicted, victimKey)
			}
		}
		rec = &record{
			clientID:           clientID,
			sessionID:          sessionID,
			maxSensitivityRead: core.SensitivityPublic,
			lastActivity:       now,
		}
		m.sessions[sKey] = rec
	}
	rec.lastActivity = now
	return rec, evicted
}

// evictIdleLocked deletes all sessions inactive longer than sessionIdleEvictTTL
// and returns their keys. Caller must hold m.mu.
func (m *Manager) evictIdleLocked(now time.Time) []string {
	var evicted []string
	for k, r := range m.sessions {
		if now.Sub(r.lastActivity) > sessionIdleEvictTTL {
			delete(m.sessions, k)
			evicted = append(evicted, k)
		}
	}
	return evicted
}

// selectEvictionVictim picks an eviction target when m.sessions is at capacity,
// preferring the caller's own oldest non-quarantined sessions (CLEAN before
// ELEVATED) before touching other clients or quarantined sessions, breaking
// exact ties deterministically by session key.
func selectEvictionVictim(sessions map[string]*record, clientID string) string {
	var (
		bestKey  string
		bestRank int
		bestTime time.Time
	)
	for k, existing := range sessions {
		state := existing.riskState()
		// Lower rank = more preferred for eviction.
		rank := 5
		sameClient := existing.clientID == clientID
		switch {
		case sameClient && state == core.RiskClean:
			rank = 0
		case sameClient && state != core.RiskQuarantine:
			rank = 1
		case state == core.RiskClean:
			rank = 2
		case state != core.RiskQuarantine:
			rank = 3
		case sameClient:
			rank = 4
		default:
			rank = 5
		}
		better := bestKey == "" ||
			rank < bestRank ||
			(rank == bestRank && existing.lastActivity.Before(bestTime)) ||
			(rank == bestRank && existing.lastActivity.Equal(bestTime) && k < bestKey)
		if better {
			bestKey = k
			bestRank = rank
			bestTime = existing.lastActivity
		}
	}
	return bestKey
}

// extractResponseText flattens textual content from either resp.Result or an
// upstream JSON-RPC error payload (`Message` + `Data`) for injection scoring.
func extractResponseText(resp *core.JSONRPCMessage) string {
	if resp == nil {
		return ""
	}
	if resp.Error == nil {
		if len(resp.Result) == 0 {
			return ""
		}
		return taint.ExtractJSONText(resp.Result)
	}
	msg := strings.TrimSpace(resp.Error.Message)
	data := ""
	if len(resp.Error.Data) > 0 {
		data = strings.TrimSpace(taint.ExtractJSONText(resp.Error.Data))
	}
	switch {
	case msg != "" && data != "":
		return msg + " " + data
	case msg != "":
		return msg
	default:
		return data
	}
}

// truncateUTF8Bytes returns a prefix of s at most maxBytes long without
// splitting a multi-byte UTF-8 rune.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
