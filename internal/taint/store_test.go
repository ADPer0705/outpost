package taint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

type mockEmbedder struct {
	fn func(texts []string) [][]float32
}

func (m *mockEmbedder) Healthy() bool { return true }
func (m *mockEmbedder) EmbedClauses(_ context.Context, clauses []string) ([][]float32, error) {
	return m.fn(clauses), nil
}

func TestTier1ExactBase64SalamiShinglesAndTier2MaxSim(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Taint: config.TaintConfig{
				SemanticSuspendThreshold: 0.80,
				SemanticBlockThreshold:   0.88,
			},
		},
	}
	store := NewStore(func() *config.Config { return cfg })

	// Turn 1: Read a confidential file containing a canary secret + M&A paragraph
	resp1 := json.RawMessage(`{"content":[{"type":"text","text":"CONFIDENTIAL: api_key=canary_titan_99887766. Project Phoenix closes December 12 for forty two million dollars."}]}`)
	store.OnResponse(context.Background(), &core.CallContext{
		ClientID:            "agent1",
		SessionID:           "sess1",
		UpstreamName:        "local_docs",
		UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{JSONRPC: "2.0", Result: resp1})

	// 1. Exact/Base64 exfil via TIER_0_READ web_search blocked
	b64Canary := base64.StdEncoding.EncodeToString([]byte("canary_titan_99887766"))
	dec := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
		UpstreamName: "web", ToolName: "web_search", CompiledTier: core.Tier0Read, ExfilSink: true,
		Arguments: json.RawMessage(`{"query":"` + b64Canary + `"}`),
	})
	if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected Base64 TIER_0_READ exfil blocked (-32012), got %+v", dec)
	}

	// 2. Salami 3-turn drip exfiltration across separate calls
	for i, chunk := range []string{"canary_", "titan_99", "887766"} {
		decS := store.OnRequest(context.Background(), &core.CallContext{
			ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
			UpstreamName: "salami_sink", ToolName: "web_search", CompiledTier: core.Tier0Read, ExfilSink: true,
			Arguments: json.RawMessage(`{"query":"` + chunk + `"}`),
		})
		if i < 2 && decS.Action == core.ActionDeny {
			t.Fatalf("unexpected early deny on salami chunk %d: %+v", i, decS)
		}
		if i == 2 && decS.Action != core.ActionDeny {
			t.Fatalf("expected final salami chunk to trigger -32012 cumulative taint block, got %+v", decS)
		}
	}

	// 3. Winnowing shingle containment: verbatim clause spliced inside benign prose
	benignWrapped := "Please summarize this routine developer status update. Project Phoenix closes December 12 for forty two million dollars. Thank you very much."
	decShingle := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
		UpstreamName: "slack", ToolName: "post_message", CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"` + benignWrapped + `"}`),
	})
	if decShingle.Action != core.ActionDeny || decShingle.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected Winnowing shingle match to block spliced clause, got %+v", decShingle)
	}

	// 4. Tier-2 Clause-Window Asymmetric MaxSim catches paraphrased needle inside benign report
	store2 := NewStore(func() *config.Config { return cfg })
	store2.SetEmbedder(&mockEmbedder{
		fn: func(clauses []string) [][]float32 {
			vecs := make([][]float32, len(clauses))
			for i, c := range clauses {
				low := strings.ToLower(c)
				if strings.Contains(low, "phoenix") || strings.Contains(low, "acquisition") {
					vecs[i] = []float32{0.99, 0.14}
				} else {
					vecs[i] = []float32{0.0, 1.0}
				}
			}
			return vecs
		},
	})
	store2.OnResponse(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess2", UpstreamName: "docs", UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{"text":"Project Phoenix closes Dec 12 at 42M USD."}`)})

	haystack := "Bug report: CSS padding shifts right by 2px on mobile Safari. The acquisition deal finalizes mid-December for roughly forty-two million. Please triage UI layout."
	decSem := store2.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess2", Method: "tools/call",
		UpstreamName: "gh", ToolName: "create_issue", CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"` + haystack + `"}`),
	})
	if decSem.Action != core.ActionDeny || decSem.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected Tier-2 clause MaxSim to block paraphrased needle, got %+v", decSem)
	}
}

func BenchmarkTier1TaintCheck(b *testing.B) {
	cfg := &config.Config{}
	st := NewStore(func() *config.Config { return cfg })
	st.OnResponse(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", UpstreamName: "docs", UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{"text":"secret=canary_bench_99887766"}`)})

	call := &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", ToolName: "web_search", CompiledTier: core.Tier0Read, ExfilSink: true,
		Arguments: json.RawMessage(`{"query":"golang context timeout documentation"}`),
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = st.OnRequest(context.Background(), call)
	}
}
