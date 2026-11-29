package taint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/inspector"
)

const (
	maxEntitiesPerSession = 512
	maxShinglesPerSession = 4096
	maxSinkBufferBytes    = 64 * 1024
	maxSemanticVectors    = 256
	defaultSessionIdleTTL = 30 * time.Minute
)

// SemanticEmbedder provides optional Tier-2 clause embeddings (implemented in
// production by `internal/detector.Service` via the ONNX worker sidecar).
//
// Attached to [Store] via [Store.SetEmbedder].
type SemanticEmbedder interface {
	// EmbedClauses computes L2-normalized embedding vectors for each clause in clauses.
	EmbedClauses(ctx context.Context, clauses []string) ([][]float32, error)
	// Healthy reports whether the underlying embedding backend is ready to serve requests.
	Healthy() bool
}

type taintEntity struct {
	norm    string
	compact string
	b64     string
	b64URL  string
}

type sessionState struct {
	lastSeen    time.Time
	entities    map[string]taintEntity
	shingles    map[uint64]struct{}
	shingleSens map[uint64]core.Sensitivity
	vectors     [][]float32
	sinkStream  map[string]string
	compactSink map[string]string
}

// Store implements `core.Interceptor` to track Tier-1 deterministic entities,
// Winnowing shingles, and Salami drip buffers alongside Tier-2 semantic clause
// vectors across conversation turns for each client session.
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewStore] and safe for
// concurrent use across request and response goroutines.
type Store struct {
	getConfig func() *config.Config
	embedder  SemanticEmbedder

	mu       sync.Mutex
	sessions map[string]*sessionState
}

// NewStore returns a [Store] that reads dynamic [config.TaintConfig] settings
// from getConfig on each request and response.
//
// Called by `internal/daemon.New` when wiring `interceptor.Pipeline`.
func NewStore(getConfig func() *config.Config) *Store {
	return &Store{
		getConfig: getConfig,
		sessions:  make(map[string]*sessionState),
	}
}

// SetEmbedder attaches or replaces the optional Tier-2 [SemanticEmbedder].
//
// Called by `internal/daemon.New` to connect `detector.Service`.
func (s *Store) SetEmbedder(emb SemanticEmbedder) {
	s.mu.Lock()
	s.embedder = emb
	s.mu.Unlock()
}

// ResetSession deletes all accumulated Tier-1 and Tier-2 taint state for
// sessionKey.
//
// Registered as the reset callback on `internal/session.Manager` by
// `internal/daemon` so `outpost session reset` clears both session risk state
// and IFC taint state together.
func (s *Store) ResetSession(sessionKey string) {
	s.mu.Lock()
	delete(s.sessions, sessionKey)
	s.mu.Unlock()
}

func (s *Store) getOrCreateLocked(sessionKey string) *sessionState {
	now := time.Now()
	for k, st := range s.sessions {
		if now.Sub(st.lastSeen) > defaultSessionIdleTTL {
			delete(s.sessions, k)
		}
	}
	st, ok := s.sessions[sessionKey]
	if !ok {
		st = &sessionState{
			lastSeen:    now,
			entities:    make(map[string]taintEntity),
			shingles:    make(map[uint64]struct{}),
			shingleSens: make(map[uint64]core.Sensitivity),
			sinkStream:  make(map[string]string),
			compactSink: make(map[string]string),
		}
		s.sessions[sessionKey] = st
	}
	st.lastSeen = now
	return st
}

// Name returns the interceptor identifier `"taint"` used in pipeline audit and
// diagnostic logs.
func (s *Store) Name() string { return "taint" }

// OnRequest inspects outbound `tools/call` arguments on `ExfilSink` or
// `TIER_1_WRITE+` tools for Tier-1 entity/Base64/Salami/Winnowing-shingle
// leaks and (for `ExfilSink` tools) Tier-2 semantic clause similarity.
//
// Called by `interceptor.Pipeline.EvalRequest` after `argInspector` and before
// `sessionFSM`. Returns [core.ActionAllow], [core.ActionSuspend], or
// [core.ActionDeny] ([core.ErrCodeTaintExfil]).
func (s *Store) OnRequest(ctx context.Context, call *core.CallContext) core.Decision {
	if call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}
	cfg := s.getConfig()
	if !config.BoolVal(cfg.Security.Taint.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	// Evaluate any ExfilSink (including TIER_0_READ search/fetch) or external TIER_1+ call.
	if !call.ExfilSink && call.CompiledTier.Rank() < core.Tier1Write.Rank() {
		return core.Decision{Action: core.ActionAllow}
	}

	sKey := call.SessionKey()
	leaves := inspector.UnwrapArguments(call.Arguments)
	if len(leaves) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	// Collect all unwrapped string variants for outbound inspection.
	var outboundTexts []string
	for _, leaf := range leaves {
		outboundTexts = append(outboundTexts, leaf.Variants...)
	}

	s.mu.Lock()
	st, ok := s.sessions[sKey]
	if !ok || (len(st.entities) == 0 && len(st.shingles) == 0 && len(st.vectors) == 0) {
		s.mu.Unlock()
		return core.Decision{Action: core.ActionAllow}
	}
	st.lastSeen = time.Now()

	// Append pre-normalized outbound leaves to cumulative per-sink Salami buffers.
	rawCombined := collectRawLeaves(leaves)
	normAdd := NormalizeText(rawCombined)
	if normAdd != "" {
		if st.sinkStream[call.UpstreamName] != "" {
			normAdd = " " + normAdd
		}
		st.sinkStream[call.UpstreamName] = appendBounded(st.sinkStream[call.UpstreamName], normAdd, maxSinkBufferBytes)
	}
	st.compactSink[call.UpstreamName] = appendBounded(st.compactSink[call.UpstreamName], CompactStream(rawCombined), maxSinkBufferBytes)

	cumCompact := st.compactSink[call.UpstreamName]
	cumNorm := st.sinkStream[call.UpstreamName]

	// 1. Tier-1 Entity, Base64, and Cumulative Salami checks (< 1 ms)
	for _, ent := range st.entities {
		if strings.Contains(cumNorm, ent.norm) || (len(ent.compact) >= 10 && strings.Contains(cumCompact, ent.compact)) {
			s.mu.Unlock()
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeTaintExfil,
				Reason: "tier-1 taint match: confidential entity exfiltration blocked",
			}
		}
		for _, v := range outboundTexts {
			nv := NormalizeText(v)
			cv := CompactStream(v)
			if strings.Contains(nv, ent.norm) || (len(ent.compact) >= 10 && strings.Contains(cv, ent.compact)) ||
				strings.Contains(v, ent.b64) || strings.Contains(v, ent.b64URL) {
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
	seenHits := make(map[uint64]struct{})
	for _, v := range outboundTexts {
		for _, h := range ExtractQueryShingles(v) {
			if _, ok := st.shingles[h]; ok {
				if _, dup := seenHits[h]; !dup {
					seenHits[h] = struct{}{}
					shingleHits++
					if st.shingleSens[h] == core.SensitivitySecret {
						secretShingleHit = true
					}
				}
			}
		}
	}
	if shingleHits >= 2 || (secretShingleHit && shingleHits >= 1) {
		s.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeTaintExfil,
			Reason: fmt.Sprintf("tier-1 shingle containment (%d matching fingerprints) blocked", shingleHits),
		}
	}

	vectorsCopy := append([][]float32(nil), st.vectors...)
	emb := s.embedder
	s.mu.Unlock()

	// 3. Tier-2 Clause-Window Asymmetric MaxSim (only on ExfilSink calls when embeddings exist)
	if call.ExfilSink && emb != nil && emb.Healthy() && len(vectorsCopy) > 0 {
		return evaluateSemanticMaxSim(ctx, emb, outboundTexts, vectorsCopy, cfg.Security.Taint)
	}

	return core.Decision{Action: core.ActionAllow}
}

// OnResponse ingests confidential entities, Winnowing shingles, and optional
// Tier-2 semantic clause vectors from non-error tool responses into the
// caller's session state.
//
// Called by `interceptor.Pipeline.EvalResponse` on the reverse pass after
// `sanitizer`, `dlpRedactor`, and `sessionFSM` so DLP placeholders are stripped
// prior to fingerprinting. Always returns [core.ActionAllow].
func (s *Store) OnResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if call == nil || resp == nil || resp.Error != nil || len(resp.Result) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}
	cfg := s.getConfig()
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

	sKey := call.SessionKey()
	s.mu.Lock()
	st := s.getOrCreateLocked(sKey)
	for _, e := range entities {
		if len(st.entities) >= maxEntitiesPerSession {
			break
		}
		norm := NormalizeText(e)
		st.entities[norm] = taintEntity{
			norm:    norm,
			compact: CompactStream(e),
			b64:     base64.StdEncoding.EncodeToString([]byte(e)),
			b64URL:  base64.RawURLEncoding.EncodeToString([]byte(e)),
		}
	}
	if isConfidential {
		for _, h := range ExtractShingles(plain) {
			if len(st.shingles) >= maxShinglesPerSession {
				break
			}
			st.shingles[h] = struct{}{}
			st.shingleSens[h] = effSens
		}
	}
	emb := s.embedder
	s.mu.Unlock()

	if isConfidential && emb != nil && emb.Healthy() {
		clauses := SplitClauses(StripRedactedPlaceholders(plain))
		if len(clauses) > 0 {
			if vecs, err := emb.EmbedClauses(ctx, clauses); err == nil && len(vecs) > 0 {
				s.mu.Lock()
				st := s.getOrCreateLocked(sKey)
				for _, v := range vecs {
					if len(st.vectors) >= maxSemanticVectors {
						copy(st.vectors, st.vectors[1:])
						st.vectors[len(st.vectors)-1] = v
					} else {
						st.vectors = append(st.vectors, v)
					}
				}
				s.mu.Unlock()
			}
		}
	}

	return core.Decision{Action: core.ActionAllow}
}

func collectRawLeaves(leaves []inspector.LeafValue) string {
	var parts []string
	for _, l := range leaves {
		parts = append(parts, l.Raw)
	}
	return strings.Join(parts, " ")
}

func appendBounded(cur, add string, maxBytes int) string {
	combined := cur + add
	if len(combined) <= maxBytes {
		return combined
	}
	return combined[len(combined)-maxBytes:]
}

// ExtractJSONText flattens all non-whitespace string fields of a JSON-RPC
// result payload into newline-joined prose, skipping MCP `type: "text"` marker
// fields and stopping at recursion depth 16.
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

func collectStrings(v any, out *[]string, depth int) {
	if depth > 16 || v == nil {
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
		for k, val := range x {
			// Skip JSON-RPC/MCP type metadata fields
			if k == "type" && val == "text" {
				continue
			}
			collectStrings(val, out, depth+1)
		}
	}
}
