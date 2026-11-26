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

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/taint"
)

const (
	sessionIdleEvictTTL = 30 * time.Minute
	maxRecentChunks     = 4
	maxChunkBytes       = 2048
)

// InjectionClassifier scores text payloads for prompt injection in [0.0, 1.0].
type InjectionClassifier interface {
	ClassifyInjection(ctx context.Context, texts []string) ([]float32, error)
}

// Snapshot is a read-only view of one session's IFC & monotonic risk state.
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

// Manager enforces the Lethal Trifecta IFC Lattice and monotonic context risk FSM.
type Manager struct {
	getConfig  func() *config.Config
	classifier InjectionClassifier
	onReset    func(sessionKey string)
	now        func() time.Time

	mu       sync.Mutex
	sessions map[string]*record
}

func NewManager(getConfig func() *config.Config, classifier InjectionClassifier, onReset func(sessionKey string)) *Manager {
	return &Manager{
		getConfig:  getConfig,
		classifier: classifier,
		onReset:    onReset,
		now:        time.Now,
		sessions:   make(map[string]*record),
	}
}

func (m *Manager) Name() string { return "session_fsm" }

func (m *Manager) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}

	sKey := call.SessionKey()
	cfg := m.getConfig()
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictIdleLocked(now)

	rec, ok := m.sessions[sKey]
	if !ok {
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
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeAuthOrPolicy,
			Reason: fmt.Sprintf("session quarantined (risk=%.0f): capability revoked", rec.riskScore),
		}
	}

	// Track outbound ExfilSink budget after untrusted ingestion.
	if rec.untrustedInputIngested && call.ExfilSink {
		rec.postUntrustedSinkCalls++
	}

	// 2. Lethal Trifecta IFC Gate: Untrusted input + Confidential/Secret read + ExfilSink or Exec/Destructive.
	if rec.untrustedInputIngested && rec.maxSensitivityRead.Rank() >= core.SensitivityConfidential.Rank() {
		if call.ExfilSink || call.CompiledTier.Rank() >= core.Tier2Exec.Rank() {
			return core.Decision{
				Action:      core.ActionSuspend,
				RequiresOTP: call.CompiledTier == core.Tier3Destructive,
				Reason:      fmt.Sprintf("lethal trifecta active (untrusted + %s read): human approval required", rec.maxSensitivityRead),
			}
		}
	}

	// 3. Post-untrusted ExfilSink call budget gate.
	budget := cfg.Security.Taint.PostUntrustedSinkCallBudget
	if budget <= 0 {
		budget = 5
	}
	if rec.untrustedInputIngested && call.ExfilSink && rec.postUntrustedSinkCalls > budget {
		return core.Decision{
			Action:      core.ActionSuspend,
			RequiresOTP: call.CompiledTier == core.Tier3Destructive,
			Reason:      fmt.Sprintf("post-untrusted outbound sink budget (%d) exceeded", budget),
		}
	}

	// 4. Elevated Risk Gate escalates ExfilSink and TIER_1+ calls to HITL.
	if state == core.RiskElevated && (call.ExfilSink || call.CompiledTier.Rank() >= core.Tier1Write.Rank()) {
		return core.Decision{
			Action:      core.ActionSuspend,
			RequiresOTP: call.CompiledTier == core.Tier3Destructive,
			Reason:      fmt.Sprintf("session risk elevated (score=%.0f)", rec.riskScore),
		}
	}

	return core.Decision{Action: core.ActionAllow}
}

func (m *Manager) OnResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if call == nil || resp == nil {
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
	now := m.now()
	rec := m.getOrCreateLocked(sKey, call.ClientID, sid, now)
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
			snip := plain
			if len(snip) > maxChunkBytes {
				snip = snip[:maxChunkBytes]
			}
			rec.recentUntrustedChunks = append(rec.recentUntrustedChunks, snip)
			if len(rec.recentUntrustedChunks) > maxRecentChunks {
				rec.recentUntrustedChunks = rec.recentUntrustedChunks[len(rec.recentUntrustedChunks)-maxRecentChunks:]
			}
			if len(rec.recentUntrustedChunks) > 1 {
				textsToScore = append(textsToScore, strings.Join(rec.recentUntrustedChunks, " "))
			}
		}
	}
	sanCount, _ := strconv.Atoi(call.Labels["sanitized_count"])
	classifier := m.classifier
	m.mu.Unlock()

	var maxInjScore float64
	if classifier != nil && len(textsToScore) > 0 {
		if scores, err := classifier.ClassifyInjection(ctx, textsToScore); err == nil {
			for _, sc := range scores {
				if float64(sc) > maxInjScore {
					maxInjScore = float64(sc)
				}
			}
		}
	}

	m.mu.Lock()
	rec = m.getOrCreateLocked(sKey, call.ClientID, sid, m.now())
	if maxInjScore >= 0.30 {
		rec.untrustedInputIngested = true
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
		rec.riskScore = 100.0 * (1.0 - (1.0-rec.riskScore/100.0)*(1.0-weight*maxInjScore))
	}
	if sanCount > 0 {
		rec.riskScore = math.Min(100.0, rec.riskScore+20.0)
	}
	if call.Labels["lying_hint"] == "true" {
		rec.riskScore = math.Min(100.0, rec.riskScore+25.0)
	}
	if call.Labels != nil {
		call.Labels["risk_score"] = fmt.Sprintf("%d", int(math.Round(rec.riskScore)))
		call.Labels["risk_state"] = string(rec.riskState())
	}
	m.mu.Unlock()

	return core.Decision{Action: core.ActionAllow}
}

func (m *Manager) List() []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictIdleLocked(m.now())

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
	return out
}

func (m *Manager) Reset(sessionID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	var found bool
	for k, r := range m.sessions {
		if r.sessionID == sessionID || (r.clientID+":"+r.sessionID) == sessionID || k == sessionID {
			delete(m.sessions, k)
			if m.onReset != nil {
				m.onReset(k)
			}
			found = true
		}
	}
	return found
}

func (m *Manager) getOrCreateLocked(sKey, clientID, sessionID string, now time.Time) *record {
	m.evictIdleLocked(now)
	rec, ok := m.sessions[sKey]
	if !ok {
		rec = &record{
			clientID:           clientID,
			sessionID:          sessionID,
			maxSensitivityRead: core.SensitivityPublic,
			lastActivity:       now,
		}
		m.sessions[sKey] = rec
	}
	rec.lastActivity = now
	return rec
}

func (m *Manager) evictIdleLocked(now time.Time) {
	for k, r := range m.sessions {
		if now.Sub(r.lastActivity) > sessionIdleEvictTTL {
			delete(m.sessions, k)
			if m.onReset != nil {
				m.onReset(k)
			}
		}
	}
}
