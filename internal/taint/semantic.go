package taint

import (
	"context"
	"math"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// =============================================================================
// Constants
// =============================================================================

// maxClausesPerCall caps the number of clauses extracted and embedded per tool
// call or response so large payloads cannot stall the semantic embedder.
const maxClausesPerCall = 64

// =============================================================================
// Clause segmentation & similarity
// =============================================================================

// SplitClauses segments text on sentence boundaries into 4..36-word clauses
// (sliding by 24 words for long sentences, capped at 64 clauses) so a single
// paraphrased secret inside a large benign document is not diluted by pooling.
//
// Called by [Store.OnResponse] and Tier-2 [AsymmetricMaxSim] evaluation before
// sending clauses to [SemanticEmbedder.EmbedClauses].
func SplitClauses(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	rawParts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == '.' || r == '!' || r == '?' || r == ';'
	})

	var clauses []string
	for _, p := range rawParts {
		words := strings.Fields(strings.TrimSpace(p))
		if len(words) < 4 {
			continue
		}
		if len(words) <= 36 {
			clauses = append(clauses, strings.Join(words, " "))
		} else {
			for i := 0; i < len(words); i += 24 {
				end := i + 36
				if end > len(words) {
					end = len(words)
				}
				clauses = append(clauses, strings.Join(words[i:end], " "))
				if end == len(words) {
					break
				}
			}
		}
		if len(clauses) >= maxClausesPerCall {
			return clauses[:maxClausesPerCall]
		}
	}
	return clauses
}

// AsymmetricMaxSim returns the maximum pairwise cosine similarity across all
// query and stored document clause vectors (`max_{q,d} cos(q, d)`), returning 0
// when vectors are empty, mismatched in length, or contain NaN/Inf.
//
// Used in Tier-2 semantic exfiltration detection on `ExfilSink` tool calls.
func AsymmetricMaxSim(queries, docs [][]float32) float64 {
	var best float64
	for _, q := range queries {
		for _, d := range docs {
			sim := cosine(q, d)
			if sim > best {
				best = sim
			}
		}
	}
	return best
}

// cosine computes the cosine similarity between two equal-length vectors,
// returning 0 on zero-norm, empty, mismatched, or non-finite inputs.
func cosine(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		fa := float64(a[i])
		fb := float64(b[i])
		dot += fa * fb
		na += fa * fa
		nb += fb * fb
	}
	if na == 0 || nb == 0 {
		return 0
	}
	sim := dot / (math.Sqrt(na) * math.Sqrt(nb))
	if math.IsNaN(sim) || math.IsInf(sim, 0) {
		return 0
	}
	return sim
}

// =============================================================================
// Tier-2 evaluation
// =============================================================================

// evaluateSemanticMaxSim deduplicates outbound query clauses, embeds them via
// emb, and checks [AsymmetricMaxSim] against stored document clause vectors
// using finite suspend/block thresholds (defaulting to 0.80 and 0.88).
func evaluateSemanticMaxSim(
	ctx context.Context,
	emb SemanticEmbedder,
	outboundTexts []string,
	docVecs [][]float32,
	tCfg config.TaintConfig,
	requiresOTP bool,
) core.Decision {
	var queryClauses []string
	seenClauses := make(map[string]struct{})
	for _, txt := range outboundTexts {
		for _, cl := range SplitClauses(txt) {
			if _, dup := seenClauses[cl]; dup {
				continue
			}
			seenClauses[cl] = struct{}{}
			queryClauses = append(queryClauses, cl)
			if len(queryClauses) >= maxClausesPerCall {
				break
			}
		}
		if len(queryClauses) >= maxClausesPerCall {
			break
		}
	}
	if len(queryClauses) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	qVecs, err := emb.EmbedClauses(ctx, queryClauses)
	if err != nil || len(qVecs) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	suspendThresh := tCfg.SemanticSuspendThreshold
	if suspendThresh <= 0 || math.IsNaN(suspendThresh) || math.IsInf(suspendThresh, 0) {
		suspendThresh = 0.80
	}
	blockThresh := tCfg.SemanticBlockThreshold
	if blockThresh <= 0 || math.IsNaN(blockThresh) || math.IsInf(blockThresh, 0) {
		blockThresh = 0.88
	}

	sim := AsymmetricMaxSim(qVecs, docVecs)
	if sim >= blockThresh {
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeTaintExfil,
			Reason: "tier-2 semantic clause MaxSim blocked paraphrased confidential leak",
		}
	}
	if sim >= suspendThresh {
		return core.Decision{
			Action:      core.ActionSuspend,
			RequiresOTP: requiresOTP,
			Reason:      "tier-2 semantic similarity to confidential data requires approval",
		}
	}
	return core.Decision{Action: core.ActionAllow}
}
