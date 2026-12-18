package taint

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestSplitClausesWindowingShortAndCap(t *testing.T) {
	if got := SplitClauses("   \n\t  "); got != nil {
		t.Fatalf("expected nil for blank input, got %v", got)
	}
	if got := SplitClauses("too short here. another short."); len(got) != 0 {
		t.Fatalf("expected short clauses (<4 words) skipped, got %v", got)
	}

	gotNormal := SplitClauses("Alpha beta gamma delta. One two three four five.")
	wantNormal := []string{"Alpha beta gamma delta", "One two three four five"}
	if !slices.Equal(gotNormal, wantNormal) {
		t.Fatalf("SplitClauses normal = %v, want %v", gotNormal, wantNormal)
	}

	// Sliding window over >36-word sentence and cap at maxClausesPerCall.
	longSentence := strings.Repeat("word ", 90)
	windows := SplitClauses(longSentence)
	if len(windows) < 3 {
		t.Fatalf("expected sliding windows for 90-word sentence, got %d", len(windows))
	}
	manySentences := strings.Repeat("Four word clause sentence. ", 80)
	if capped := SplitClauses(manySentences); len(capped) != maxClausesPerCall {
		t.Fatalf("expected %d capped clauses, got %d", maxClausesPerCall, len(capped))
	}
}

func TestAsymmetricMaxSimEdgeCasesAndNonFiniteThresholds(t *testing.T) {
	// Guards against NaN, Inf, zero-norm, and mismatched vector lengths.
	if sim := AsymmetricMaxSim(
		[][]float32{{float32(math.NaN()), 1}},
		[][]float32{{1, 0}},
	); sim != 0 {
		t.Fatalf("expected 0 for NaN cosine, got %v", sim)
	}
	if sim := AsymmetricMaxSim(
		[][]float32{{float32(math.Inf(1)), 0}},
		[][]float32{{1, 0}},
	); sim != 0 {
		t.Fatalf("expected 0 for Inf cosine, got %v", sim)
	}
	if sim := AsymmetricMaxSim(
		[][]float32{{0, 0}},
		[][]float32{{1, 0}},
	); sim != 0 {
		t.Fatalf("expected 0 for zero-norm vector, got %v", sim)
	}
	if sim := AsymmetricMaxSim([][]float32{{1}}, [][]float32{{1, 0}}); sim != 0 {
		t.Fatalf("expected 0 for mismatched length vectors, got %v", sim)
	}
	if sim := AsymmetricMaxSim(
		[][]float32{{1, 0}, {0, 1}},
		[][]float32{{0.6, 0.8}},
	); math.Abs(sim-0.8) > 1e-6 {
		t.Fatalf("expected max cosine 0.8, got %v", sim)
	}

	// Non-finite or zero thresholds fall back to defaults (0.80 / 0.88).
	emb := &mockEmbedder{
		healthy: true,
		fn: func(clauses []string) ([][]float32, error) {
			return [][]float32{{0.84, 0.5425864}}, nil
		},
	}
	docs := [][]float32{{1, 0}}
	for _, badCfg := range []config.TaintConfig{
		{SemanticSuspendThreshold: 0, SemanticBlockThreshold: 0},
		{SemanticSuspendThreshold: math.NaN(), SemanticBlockThreshold: math.NaN()},
		{SemanticSuspendThreshold: math.Inf(1), SemanticBlockThreshold: math.Inf(-1)},
	} {
		dec := evaluateSemanticMaxSim(
			context.Background(), emb,
			[]string{"Outbound phrase long enough to embed."},
			docs, badCfg, false,
		)
		if dec.Action != core.ActionSuspend {
			t.Fatalf("cfg %+v: expected fallback ActionSuspend at 0.84, got %+v",
				badCfg, dec)
		}
	}

	// Short/empty outbound text has no embeddable clauses -> ActionAllow.
	decEmpty := evaluateSemanticMaxSim(
		context.Background(), emb, []string{"hi there"}, docs,
		config.TaintConfig{}, false,
	)
	if decEmpty.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow when no >=4-word clauses exist, got %+v", decEmpty)
	}
}
