package taint

import (
	"context"
	"math"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

const maxClausesPerCall = 64

// SplitClauses segments text into sentence-level / <=36-word clauses so a single
// paraphrased secret inside a large benign document is never diluted by pooling.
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

// AsymmetricMaxSim computes max_{q in queries, d in docs} cosine(q, d) assuming
// L2-normalized vectors (with dot-product fallback safety normalization).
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
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

func evaluateSemanticMaxSim(ctx context.Context, emb SemanticEmbedder, outboundTexts []string, docVecs [][]float32, tCfg config.TaintConfig) core.Decision {
	var queryClauses []string
	for _, txt := range outboundTexts {
		queryClauses = append(queryClauses, SplitClauses(txt)...)
		if len(queryClauses) >= maxClausesPerCall {
			queryClauses = queryClauses[:maxClausesPerCall]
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
	if suspendThresh <= 0 {
		suspendThresh = 0.80
	}
	blockThresh := tCfg.SemanticBlockThreshold
	if blockThresh <= 0 {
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
			Action: core.ActionSuspend,
			Reason: "tier-2 semantic similarity to confidential session data requires approval",
		}
	}
	return core.Decision{Action: core.ActionAllow}
}
