package taint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/inspector"
)

// =============================================================================
// Constants & types
// =============================================================================

// Per-session capacity limits, buffer caps, traversal depth bound, and idle
// session expiration enforced by [Store].
const (
	maxEntitiesPerSession = 512
	maxShinglesPerSession = 4096
	maxSinkBufferBytes    = 64 * 1024
	maxSemanticVectors    = 256
	maxSessions           = 1024
	maxJSONTextDepth      = 16
	defaultSessionIdleTTL = 30 * time.Minute
)

// SemanticEmbedder provides optional Tier-2 clause embeddings (implemented in
// production by `internal/detector.Service` using the in-process pure-Go
// Model2Vec engine).
//
// Attached to [Store] via [Store.SetEmbedder].
type SemanticEmbedder interface {
	// EmbedClauses computes L2-normalized embedding vectors for clauses.
	EmbedClauses(ctx context.Context, clauses []string) ([][]float32, error)
	// Healthy reports whether the embedding backend can serve requests.
	Healthy() bool
}

// taintEntity stores precomputed normalized, separator-stripped, and Base64
// representations of a tracked confidential literal.
type taintEntity struct {
	norm    string
	compact string
	b64     string
	b64URL  string
}

// sessionState holds bounded Tier-1 entities/shingles/Salami buffers and Tier-2
// semantic clause vectors accumulated for one client session.
type sessionState struct {
	lastSeen     time.Time
	entities     map[string]taintEntity
	entityOrder  []string
	shingleSens  map[uint64]core.Sensitivity
	shingleOrder []uint64
	vectors      [][]float32
	sinkStream   map[string]string
	compactSink  map[string]string
}

// precomputedVariant caches raw, normalized, and compacted forms of one
// outbound argument variant for lock-free matching inside [Store.OnRequest].
type precomputedVariant struct {
	raw     string
	norm    string
	compact string
}

// Store implements `interceptor.Interceptor` for Tier-1 entities, Winnowing
// shingles, Salami drip buffers, and Tier-2 semantic clause vectors across
// conversation turns for each client session.
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewStore] and safe for
// concurrent use and nil-receiver calls.
type Store struct {
	getConfig   func() *config.Config
	embedder    SemanticEmbedder
	isProtected func(sessionKey string) bool
	now         func() time.Time

	mu       sync.Mutex
	sessions map[string]*sessionState
}

// =============================================================================
// Construction & configuration
// =============================================================================

// NewStore returns a [Store] that reads dynamic [config.TaintConfig] settings
// from getConfig on each request and response.
//
// Called by `internal/daemon.New` when wiring `interceptor.Pipeline`.
func NewStore(getConfig func() *config.Config) *Store {
	return &Store{
		getConfig: getConfig,
		now:       time.Now,
		sessions:  make(map[string]*sessionState),
	}
}

// nowFn returns the current timestamp using s.now when configured.
func (s *Store) nowFn() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// configOrDefault returns live proxy configuration or an empty fallback config.
func (s *Store) configOrDefault() *config.Config {
	if s != nil && s.getConfig != nil {
		if cfg := s.getConfig(); cfg != nil {
			return cfg
		}
	}
	return &config.Config{}
}

// SetEmbedder attaches or replaces the optional Tier-2 [SemanticEmbedder].
//
// Called by `internal/daemon.New` to connect `detector.Service` (nil-safe).
func (s *Store) SetEmbedder(emb SemanticEmbedder) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.embedder = emb
	s.mu.Unlock()
}

// SetProtectedCheck attaches an optional callback reporting whether a session
// key is elevated or quarantined in `internal/session.Manager`, preventing
// premature LRU eviction of active high-risk taint state. Nil-receiver safe.
func (s *Store) SetProtectedCheck(fn func(sessionKey string) bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.isProtected = fn
	s.mu.Unlock()
}

// ResetSession deletes all accumulated Tier-1 and Tier-2 taint state for
// sessionKey.
//
// Registered as the reset callback on `internal/session.Manager` by
// `internal/daemon` so `outpost session reset` clears both session risk state
// and IFC taint state together. Nil-receiver safe.
func (s *Store) ResetSession(sessionKey string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.sessions, sessionKey)
	s.mu.Unlock()
}

// =============================================================================
// Interceptor & RequestCommitter
// =============================================================================

// Name returns the interceptor identifier `"taint"` used in pipeline audit and
// diagnostic logs.
func (s *Store) Name() string { return "taint" }

// OnRequest inspects outbound `tools/call` arguments on `ExfilSink` or
// `TIER_1_WRITE+` tools for Tier-1 entity/Base64/Salami/Winnowing-shingle
// leaks and (for `ExfilSink` tools) Tier-2 semantic clause similarity.
//
// Called by `interceptor.Pipeline.RunRequest` after `argInspector` and before
// `sessionFSM`. Argument normalization, compacting, and query shingling run
// lock-free before acquiring `s.mu`; cumulative per-upstream Salami buffers
// are checked against candidate increments without mutating state, and are
// committed via [Store.CommitRequest] only after all request checks and HITL
// approval succeed. Returns [core.ActionAllow], [core.ActionSuspend], or
// [core.ActionDeny] ([core.ErrCodeTaintExfil]).
func (s *Store) OnRequest(ctx context.Context, call *core.CallContext) core.Decision {
	if s == nil || call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}
	cfg := s.configOrDefault()
	if !config.BoolVal(cfg.Security.Taint.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	// Evaluate any ExfilSink (including TIER_0_READ search/fetch) or TIER_1+.
	if !call.ExfilSink && call.CompiledTier.Rank() < core.Tier1Write.Rank() {
		return core.Decision{Action: core.ActionAllow}
	}

	leaves := inspector.UnwrapArguments(call.Arguments)
	if len(leaves) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	// Precompute normalized variants, Salami parts, and shingles lock-free.
	var outboundTexts []string
	var variants []precomputedVariant
	seenShingles := make(map[uint64]struct{})
	var queryShingles []uint64

	for _, leaf := range leaves {
		for _, v := range leaf.Variants {
			outboundTexts = append(outboundTexts, v)
			variants = append(variants, precomputedVariant{
				raw:     v,
				norm:    NormalizeText(v),
				compact: CompactStream(v),
			})
			for _, h := range ExtractQueryShingles(v) {
				if _, dup := seenShingles[h]; !dup {
					seenShingles[h] = struct{}{}
					queryShingles = append(queryShingles, h)
				}
			}
		}
	}

	combined := collectLeafVariants(leaves)
	normAdd := NormalizeText(combined)
	compactAdd := CompactStream(combined)

	sKey := call.SessionKey()
	now := s.nowFn()

	s.mu.Lock()
	st, ok := s.sessions[sKey]
	if !ok {
		s.mu.Unlock()
		return core.Decision{Action: core.ActionAllow}
	}
	if now.Sub(st.lastSeen) > defaultSessionIdleTTL {
		delete(s.sessions, sKey)
		s.mu.Unlock()
		return core.Decision{Action: core.ActionAllow}
	}
	st.lastSeen = now
	if len(st.entities) == 0 && len(st.shingleSens) == 0 && len(st.vectors) == 0 {
		s.mu.Unlock()
		return core.Decision{Action: core.ActionAllow}
	}

	// Build candidate Salami buffers without mutating state until checks pass.
	nextNorm := st.sinkStream[call.UpstreamName]
	if normAdd != "" {
		if nextNorm != "" {
			nextNorm = appendBounded(nextNorm, " "+normAdd, maxSinkBufferBytes)
		} else {
			nextNorm = appendBounded(nextNorm, normAdd, maxSinkBufferBytes)
		}
	}
	nextCompact := st.compactSink[call.UpstreamName]
	if compactAdd != "" {
		nextCompact = appendBounded(nextCompact, compactAdd, maxSinkBufferBytes)
	}

	// 1. Tier-1 Entity, Base64, and Cumulative Salami checks (< 1 ms)
	for _, ent := range st.entities {
		if (ent.norm != "" && strings.Contains(nextNorm, ent.norm)) ||
			(len(ent.compact) >= 10 && strings.Contains(nextCompact, ent.compact)) {
			s.mu.Unlock()
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeTaintExfil,
				Reason: "tier-1 taint match: confidential entity exfiltration blocked",
			}
		}
		for _, pv := range variants {
			if (ent.norm != "" && strings.Contains(pv.norm, ent.norm)) ||
				(len(ent.compact) >= 10 && strings.Contains(pv.compact, ent.compact)) ||
				(ent.b64 != "" && strings.Contains(pv.raw, ent.b64)) ||
				(ent.b64URL != "" && strings.Contains(pv.raw, ent.b64URL)) {
				s.mu.Unlock()
				return core.Decision{
					Action: core.ActionDeny,
					Code:   core.ErrCodeTaintExfil,
					Reason: "tier-1 taint match: encoded or exact confidential entity blocked",
				}
			}
		}
	}

	// 2. Tier-1 Winnowing shingle containment check
	var shingleHits int
	var secretShingleHit bool
	for _, h := range queryShingles {
		if sens, ok := st.shingleSens[h]; ok {
			shingleHits++
			if sens == core.SensitivitySecret {
				secretShingleHit = true
			}
		}
	}
	if shingleHits >= 2 || (secretShingleHit && shingleHits >= 1) {
		s.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeTaintExfil,
			Reason: fmt.Sprintf(
				"tier-1 shingle containment (%d matching fingerprints) blocked",
				shingleHits,
			),
		}
	}

	vectorsCopy := append([][]float32(nil), st.vectors...)
	emb := s.embedder
	s.mu.Unlock()

	// 3. Tier-2 Clause-Window Asymmetric MaxSim (ExfilSink + embeddings).
	if call.ExfilSink && emb != nil && emb.Healthy() && len(vectorsCopy) > 0 {
		requiresOTP := call.CompiledTier == core.Tier3Destructive
		return evaluateSemanticMaxSim(
			ctx, emb, outboundTexts, vectorsCopy, cfg.Security.Taint, requiresOTP,
		)
	}

	return core.Decision{Action: core.ActionAllow}
}

// CommitRequest appends outbound argument variants into the session's
// cumulative per-upstream Salami buffers once all request validators and any
// HITL approval have allowed the call. Implements
// `interceptor.RequestCommitter`.
func (s *Store) CommitRequest(call *core.CallContext) {
	if s == nil || call == nil || call.Method != "tools/call" {
		return
	}
	cfg := s.configOrDefault()
	if !config.BoolVal(cfg.Security.Taint.Enabled, true) {
		return
	}
	if !call.ExfilSink && call.CompiledTier.Rank() < core.Tier1Write.Rank() {
		return
	}
	leaves := inspector.UnwrapArguments(call.Arguments)
	if len(leaves) == 0 {
		return
	}
	combined := collectLeafVariants(leaves)
	normAdd := NormalizeText(combined)
	compactAdd := CompactStream(combined)
	if normAdd == "" && compactAdd == "" {
		return
	}

	sKey := call.SessionKey()
	now := s.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[sKey]
	if !ok {
		return
	}
	if now.Sub(st.lastSeen) > defaultSessionIdleTTL {
		delete(s.sessions, sKey)
		return
	}
	st.lastSeen = now
	if len(st.entities) == 0 && len(st.shingleSens) == 0 && len(st.vectors) == 0 {
		return
	}
	if normAdd != "" {
		if cur := st.sinkStream[call.UpstreamName]; cur != "" {
			st.sinkStream[call.UpstreamName] = appendBounded(cur, " "+normAdd, maxSinkBufferBytes)
		} else {
			st.sinkStream[call.UpstreamName] = appendBounded(cur, normAdd, maxSinkBufferBytes)
		}
	}
	if compactAdd != "" {
		nextCompact := appendBounded(
			st.compactSink[call.UpstreamName], compactAdd, maxSinkBufferBytes,
		)
		st.compactSink[call.UpstreamName] = nextCompact
	}
}

// OnResponse ingests confidential entities, Winnowing shingles, and optional
// Tier-2 semantic clause vectors from non-error tool responses into the
// caller's session state.
//
// Called by `interceptor.Pipeline.RunResponse` on the reverse pass after
// `sanitizer`, `dlpRedactor`, and `sessionFSM` so DLP placeholders are stripped
// prior to fingerprinting. Shingle sensitivity updates monotonically (never
// downgrading `SensitivitySecret` to `SensitivityConfidential`), and async
// Tier-2 embeddings never resurrect a session cleared via [Store.ResetSession].
// Always returns [core.ActionAllow].
func (s *Store) OnResponse(
	ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage,
) core.Decision {
	if s == nil || call == nil || resp == nil || resp.Error != nil || len(resp.Result) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}
	cfg := s.configOrDefault()
	if !config.BoolVal(cfg.Security.Taint.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	effSens := call.UpstreamSensitivity
	if call.DynamicSensitivity.Rank() > effSens.Rank() {
		effSens = call.DynamicSensitivity
	}

	plain := ExtractJSONText(resp.Result)
	if plain == "" {
		return core.Decision{Action: core.ActionAllow}
	}

	entities := ExtractEntities(plain)
	isConfidential := effSens.Rank() >= core.SensitivityConfidential.Rank()
	if !isConfidential && len(entities) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	var shingles []uint64
	if isConfidential {
		shingles = ExtractShingles(plain)
	}

	sKey := call.SessionKey()
	now := s.nowFn()
	s.mu.Lock()
	st := s.getOrCreateLocked(sKey, now)
	for _, e := range entities {
		norm := NormalizeText(e)
		if _, exists := st.entities[norm]; !exists {
			if len(st.entities) >= maxEntitiesPerSession && len(st.entityOrder) > 0 {
				victim := st.entityOrder[0]
				st.entityOrder = st.entityOrder[1:]
				delete(st.entities, victim)
			}
			st.entityOrder = append(st.entityOrder, norm)
		}
		st.entities[norm] = taintEntity{
			norm:    norm,
			compact: CompactStream(e),
			b64:     base64.RawStdEncoding.EncodeToString([]byte(e)),
			b64URL:  base64.RawURLEncoding.EncodeToString([]byte(e)),
		}
	}
	if isConfidential {
		for _, h := range shingles {
			if existing, exists := st.shingleSens[h]; !exists {
				if len(st.shingleSens) >= maxShinglesPerSession && len(st.shingleOrder) > 0 {
					evictIdx := 0
					for idx, cand := range st.shingleOrder {
						if st.shingleSens[cand].Rank() < effSens.Rank() {
							evictIdx = idx
							break
						}
					}
					delete(st.shingleSens, st.shingleOrder[evictIdx])
					head := st.shingleOrder[:evictIdx]
					st.shingleOrder = append(head, st.shingleOrder[evictIdx+1:]...)
				}
				st.shingleSens[h] = effSens
				st.shingleOrder = append(st.shingleOrder, h)
			} else if effSens.Rank() > existing.Rank() {
				st.shingleSens[h] = effSens
			}
		}
	}
	emb := s.embedder
	s.mu.Unlock()

	if isConfidential && emb != nil && emb.Healthy() {
		clauses := SplitClauses(StripRedactedPlaceholders(plain))
		if len(clauses) > 0 {
			if vecs, err := emb.EmbedClauses(ctx, clauses); err == nil && len(vecs) > 0 {
				s.mu.Lock()
				if cur, ok := s.sessions[sKey]; ok && cur == st {
					for _, v := range vecs {
						if len(st.vectors) >= maxSemanticVectors {
							copy(st.vectors, st.vectors[1:])
							st.vectors[len(st.vectors)-1] = v
						} else {
							st.vectors = append(st.vectors, v)
						}
					}
				}
				s.mu.Unlock()
			}
		}
	}

	return core.Decision{Action: core.ActionAllow}
}

// =============================================================================
// Session eviction & helpers
// =============================================================================

// getOrCreateLocked purges idle sessions, evicts at capacity, and returns the
// active [sessionState] for sessionKey while holding `s.mu`.
func (s *Store) getOrCreateLocked(sessionKey string, now time.Time) *sessionState {
	if s.sessions == nil {
		s.sessions = make(map[string]*sessionState)
	}
	for k, st := range s.sessions {
		if now.Sub(st.lastSeen) > defaultSessionIdleTTL {
			delete(s.sessions, k)
		}
	}
	st, ok := s.sessions[sessionKey]
	if !ok {
		if len(s.sessions) >= maxSessions {
			victimKey := selectTaintEvictionVictim(s.sessions, sessionKey, s.isProtected)
			if victimKey != "" {
				delete(s.sessions, victimKey)
			}
		}
		st = &sessionState{
			lastSeen:    now,
			entities:    make(map[string]taintEntity),
			shingleSens: make(map[uint64]core.Sensitivity),
			sinkStream:  make(map[string]string),
			compactSink: make(map[string]string),
		}
		s.sessions[sessionKey] = st
	}
	st.lastSeen = now
	return st
}

// selectTaintEvictionVictim picks a taint session to evict at capacity,
// preferring unprotected sessions (especially belonging to the same client)
// before falling back to protected elevated/quarantined sessions, breaking
// equal-timestamp ties deterministically by key.
func selectTaintEvictionVictim(
	sessions map[string]*sessionState,
	sessionKey string,
	isProtected func(string) bool,
) string {
	clientPrefix := ""
	if idx := strings.IndexByte(sessionKey, '\x00'); idx >= 0 {
		clientPrefix = sessionKey[:idx+1]
	}

	var (
		bestKey  string
		bestRank int
		bestTime time.Time
	)
	for k, existing := range sessions {
		sameClient := clientPrefix != "" && strings.HasPrefix(k, clientPrefix)
		protected := isProtected != nil && isProtected(k)
		var rank int
		switch {
		case !protected && sameClient:
			rank = 0
		case !protected:
			rank = 1
		case sameClient:
			rank = 2
		default:
			rank = 3
		}
		earlier := existing.lastSeen.Before(bestTime)
		tie := existing.lastSeen.Equal(bestTime) && k < bestKey
		if bestKey == "" || rank < bestRank || (rank == bestRank && (earlier || tie)) {
			bestKey = k
			bestRank = rank
			bestTime = existing.lastSeen
		}
	}
	return bestKey
}

// collectLeafVariants concatenates unique non-empty decoded leaf variants into
// a space-joined string for cumulative Salami buffer tracking.
func collectLeafVariants(leaves []inspector.LeafValue) string {
	var parts []string
	seen := make(map[string]struct{})
	for _, l := range leaves {
		if len(l.Variants) == 0 {
			if l.Raw != "" {
				if _, ok := seen[l.Raw]; !ok {
					seen[l.Raw] = struct{}{}
					parts = append(parts, l.Raw)
				}
			}
			continue
		}
		for _, v := range l.Variants {
			if v == "" {
				continue
			}
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				parts = append(parts, v)
			}
		}
	}
	return strings.Join(parts, " ")
}

// appendBounded appends add onto cur, retaining a UTF-8-valid trailing slice
// of at most maxBytes bytes.
func appendBounded(cur, add string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	combined := cur + add
	if len(combined) <= maxBytes {
		return combined
	}
	tail := combined[len(combined)-maxBytes:]
	for len(tail) > 0 && (tail[0]&0xC0) == 0x80 {
		tail = tail[1:]
	}
	return tail
}

// =============================================================================
// JSON text extraction
// =============================================================================

// ExtractJSONText flattens all non-whitespace string fields of a JSON-RPC
// result payload into deterministically ordered newline-joined prose, skipping
// MCP `type: "text"` marker fields and stopping at depth [maxJSONTextDepth].
//
// Used by [Store.OnResponse] and `internal/session` (`Manager.OnResponse`).
func ExtractJSONText(raw json.RawMessage) string {
	var val any
	if json.Unmarshal(raw, &val) != nil {
		return ""
	}
	var parts []string
	collectStrings(val, &parts, 0)
	return strings.Join(parts, "\n")
}

// collectStrings recursively extracts non-whitespace string values in sorted
// object-key order up to [maxJSONTextDepth].
func collectStrings(v any, out *[]string, depth int) {
	if depth > maxJSONTextDepth || v == nil {
		return
	}
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) != "" {
			*out = append(*out, x)
		}
	case []any:
		for _, item := range x {
			collectStrings(item, out, depth+1)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			val := x[k]
			// Skip JSON-RPC/MCP type metadata fields.
			if k == "type" && val == "text" {
				continue
			}
			collectStrings(val, out, depth+1)
		}
	}
}
