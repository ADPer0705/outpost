package session

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/taint"
)

const (
	sessionIdleEvictTTL = 30 * time.Minute
	maxSessions         = 1024
	maxRecentChunks     = 4
	maxChunkBytes       = 2048
)

// InjectionClassifier scores text payloads for prompt injection in `[0.0, 1.0]`.
//
// Implemented by `internal/detector.Service` (`ClassifyInjection`) and
// invoked asynchronously outside the session lock by [Manager.OnResponse] over
// both single-turn responses and sliding multi-turn untrusted context windows.
type InjectionClassifier interface {
	// ClassifyInjection returns one prompt-injection probability per input text
	// in [0.0, 1.0]. Returning an error or empty slice causes [Manager.OnResponse]
	// to skip the ML risk bump for that turn while keeping deterministic rules active.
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

// NewManager constructs a session risk and IFC [Manager].
//
// getConfig supplies live hot-reloaded thresholds (falling back to defaults if
// nil or returning nil); classifier is an optional [InjectionClassifier]; and
// onReset (optional) is invoked with each evicted or operator-reset sessionKey
// (`"<client>\x00<session>"`) so `internal/daemon` can clear paired taint state.
func NewManager(getConfig func() *config.Config, classifier InjectionClassifier, onReset func(sessionKey string)) *Manager {
	return &Manager{
		getConfig:  getConfig,
		classifier: classifier,
		onReset:    onReset,
		now:        time.Now,
		sessions:   make(map[string]*record),
	}
}

// Name returns `"session_fsm"`, identifying this stage in the interceptor
// pipeline and audit logs.
func (m *Manager) Name() string { return "session_fsm" }

// OnRequest enforces session quarantine, the Lethal Trifecta gate, outbound
// post-untrusted sink budgets, and elevated-risk HITL escalation before a
// `tools/call` executes upstream.
//
// Non-`tools/call` methods, nil calls, and clean unknown sessions pass with
// [core.ActionAllow]. Evaluates in priority order:
//  1. Quarantined sessions (`risk >= 70`): [core.ActionDeny] ([core.ErrCodeAuthOrPolicy])
//     for any `ExfilSink` or `TIER_1_WRITE`+ call.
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

	// 1. Quarantined sessions lose all write/exec/destructive/exfil-sink capabilities.
	if state == core.RiskQuarantine && (call.ExfilSink || call.CompiledTier.Rank() >= core.Tier1Write.Rank()) {
		dec := core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeAuthOrPolicy,
			Reason: fmt.Sprintf("session quarantined (risk=%.0f): capability revoked", rec.riskScore),
		}
		m.mu.Unlock()
		m.notifyResets(evicted)
		return dec
	}

	// 2. Lethal Trifecta IFC Gate: Untrusted input + Confidential/Secret read + ExfilSink or Exec/Destructive.
	if rec.untrustedInputIngested && rec.maxSensitivityRead.Rank() >= core.SensitivityConfidential.Rank() {
		if call.ExfilSink || call.CompiledTier.Rank() >= core.Tier2Exec.Rank() {
			dec := core.Decision{
				Action:      core.ActionSuspend,
				RequiresOTP: call.CompiledTier == core.Tier3Destructive,
				Reason:      fmt.Sprintf("lethal trifecta active (untrusted + %s read): human approval required", rec.maxSensitivityRead),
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
	if rec.untrustedInputIngested && call.ExfilSink && rec.postUntrustedSinkCalls+1 > budget {
		dec := core.Decision{
			Action:      core.ActionSuspend,
			RequiresOTP: call.CompiledTier == core.Tier3Destructive,
			Reason:      fmt.Sprintf("post-untrusted outbound sink budget (%d) exceeded", budget),
		}
		m.mu.Unlock()
		m.notifyResets(evicted)
		return dec
	}

	// 4. Elevated Risk Gate escalates ExfilSink and TIER_1+ calls to HITL.
	if state == core.RiskElevated && (call.ExfilSink || call.CompiledTier.Rank() >= core.Tier1Write.Rank()) {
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

// CommitRequest increments the session's post-untrusted `ExfilSink` call counter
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
// upstream MCP response.
//
// Latches the session's high-water `MaxSensitivityRead` and
// `UntrustedInputIngested` flags, appends untrusted/semi-trusted text excerpts
// (up to 4 chunks of 2048 bytes) to detect split-turn prompt injections, invokes
// [InjectionClassifier.ClassifyInjection] outside `m.mu`, and applies monotonic
// risk saturation plus `sanitized_count` (+20) and `lying_hint` (+25) bumps.
// Updates `call.Labels["risk_score"]` and `call.Labels["risk_state"]` when
// non-nil. Returns [core.ActionDeny] ([core.ErrCodeResponseBlocked]) if
// `ClassifyInjection` returns an error under `security.detector.fail_mode: "closed"`,
// and [core.ActionAllow] otherwise (enforcement happens on the next tool call in
// [Manager.OnRequest]).
func (m *Manager) OnResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if m == nil || call == nil || resp == nil {
		return core.Decision{Action: core.ActionAllow}
	}

	sKey := call.SessionKey()
	sid := call.SessionID
	if sid == "" {
		sid = "default:" + call.ClientID
	}

	effSens := call.UpstreamSensitivity
	if call.DynamicSensitivity.Rank() > effSens.Rank() {
		effSens = call.DynamicSensitivity
	}
	if effSens == "" {
		effSens = core.SensitivityInternal
	}

	plain := ""
	if resp.Error == nil && len(resp.Result) > 0 {
		plain = taint.ExtractJSONText(resp.Result)
	}

	m.mu.Lock()
	rec, evicted := m.getOrCreateLocked(sKey, call.ClientID, sid, m.nowTime())
	origRec := rec
	if effSens.Rank() > rec.maxSensitivityRead.Rank() {
		rec.maxSensitivityRead = effSens
	}
	if call.UpstreamTrust == core.TrustUntrusted {
		rec.untrustedInputIngested = true
	}

	var textsToScore []string
	if plain != "" {
		textsToScore = append(textsToScore, plain)
		if call.UpstreamTrust == core.TrustUntrusted || call.UpstreamTrust == core.TrustSemiTrusted {
			snip := truncateUTF8Bytes(plain, maxChunkBytes)
			rec.recentUntrustedChunks = append(rec.recentUntrustedChunks, snip)
			if len(rec.recentUntrustedChunks) > maxRecentChunks {
				rec.recentUntrustedChunks = rec.recentUntrustedChunks[len(rec.recentUntrustedChunks)-maxRecentChunks:]
			}
			if len(rec.recentUntrustedChunks) > 1 {
				textsToScore = append(textsToScore, strings.Join(rec.recentUntrustedChunks, " "))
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

	var maxInjScore float64
	if classifier != nil && len(textsToScore) > 0 {
		scores, err := classifier.ClassifyInjection(ctx, textsToScore)
		if err != nil {
			var cfg *config.Config
			if m.getConfig != nil {
				cfg = m.getConfig()
			}
			if cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.Security.Detector.FailMode), "closed") {
				return core.Decision{
					Action: core.ActionDeny,
					Code:   core.ErrCodeResponseBlocked,
					Reason: fmt.Sprintf("detector fail_mode=closed: %v", err),
				}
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

	m.mu.Lock()
	evictedAfter := m.evictIdleLocked(m.nowTime())
	if cur, ok := m.sessions[sKey]; ok && cur == origRec {
		if maxInjScore >= 0.30 {
			cur.untrustedInputIngested = true
		}

		// Monotonic saturating accumulation — NEVER decays over wall-clock time.
		var weight float64
		switch {
		case maxInjScore >= 0.50:
			weight = 0.85
		case maxInjScore >= 0.25:
			weight = 0.35
		}
		if weight > 0 {
			cur.riskScore = 100.0 * (1.0 - (1.0-cur.riskScore/100.0)*(1.0-weight*maxInjScore))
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

	return core.Decision{Action: core.ActionAllow}
}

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
	sort.Strings(keys)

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
// Returns true if at least one session matched and was cleared. Used by
// `internal/daemon` (`ResetSession`) to back `outpost session reset`.
func (m *Manager) Reset(sessionID string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	var resetKeys []string
	for k, r := range m.sessions {
		if r.sessionID == sessionID || (r.clientID+":"+r.sessionID) == sessionID || k == sessionID {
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

// IsProtected reports whether sessionKey currently exists in m with a
// non-clean risk state ([core.RiskElevated] or [core.RiskQuarantine]), so
// paired stores can avoid evicting active high-risk sessions prematurely.
func (m *Manager) IsProtected(sessionKey string) bool {
	if m == nil || sessionKey == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[sessionKey]
	return ok && rec.riskState() != core.RiskClean
}

func (m *Manager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *Manager) notifyResets(keys []string) {
	if m.onReset == nil || len(keys) == 0 {
		return
	}
	for _, k := range keys {
		m.onReset(k)
	}
}

func (m *Manager) getOrCreateLocked(sKey, clientID, sessionID string, now time.Time) (*record, []string) {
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
// ELEVATED) before touching other clients or quarantined sessions.
func selectEvictionVictim(sessions map[string]*record, clientID string) string {
	var (
		bestKey   string
		bestRank  int
		bestTime  time.Time
	)
	for k, existing := range sessions {
		state := existing.riskState()
		// Lower rank = more preferred for eviction.
		rank := 4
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
		if bestKey == "" || rank < bestRank || (rank == bestRank && existing.lastActivity.Before(bestTime)) {
			bestKey = k
			bestRank = rank
			bestTime = existing.lastActivity
		}
	}
	return bestKey
}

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
