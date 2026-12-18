package taint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

type mockEmbedder struct {
	healthy bool
	fn      func(clauses []string) ([][]float32, error)
}

func (m *mockEmbedder) Healthy() bool { return m.healthy }
func (m *mockEmbedder) EmbedClauses(_ context.Context, clauses []string) ([][]float32, error) {
	return m.fn(clauses)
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

	// Turn 1: Read a confidential file containing a canary secret + M&A text.
	resp1 := json.RawMessage(
		`{"content":[{"type":"text","text":"CONFIDENTIAL: api_key=canary_titan_99887766. ` +
			`Project Phoenix closes December 12 for forty two million dollars."}]}`,
	)
	store.OnResponse(context.Background(), &core.CallContext{
		ClientID:            "agent1",
		SessionID:           "sess1",
		UpstreamName:        "local_docs",
		UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{JSONRPC: "2.0", Result: resp1})

	// 1. Exact/Base64 exfil via TIER_0_READ web_search blocked.
	b64Canary := base64.StdEncoding.EncodeToString([]byte("canary_titan_99887766"))
	dec := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
		UpstreamName: "web", ToolName: "web_search",
		CompiledTier: core.Tier0Read, ExfilSink: true,
		Arguments: json.RawMessage(`{"query":"` + b64Canary + `"}`),
	})
	if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected Base64 TIER_0_READ exfil blocked (-32012), got %+v", dec)
	}

	// 2. Salami 3-turn drip exfiltration across separate calls, then verify
	// benign call is NOT poisoned.
	for i, chunk := range []string{"canary_", "titan_99", "887766"} {
		callS := &core.CallContext{
			ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
			UpstreamName: "salami_sink", ToolName: "web_search",
			CompiledTier: core.Tier0Read, ExfilSink: true,
			Arguments: json.RawMessage(`{"query":"` + chunk + `"}`),
		}
		decS := store.OnRequest(context.Background(), callS)
		if i < 2 {
			if decS.Action == core.ActionDeny {
				t.Fatalf("unexpected early deny on salami chunk %d: %+v", i, decS)
			}
			store.CommitRequest(callS)
		}
		if i == 2 && decS.Action != core.ActionDeny {
			t.Fatalf("expected final salami chunk cumulative block (-32012), got %+v", decS)
		}
	}
	benignAfterDeny := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
		UpstreamName: "salami_sink", ToolName: "web_search",
		CompiledTier: core.Tier0Read, ExfilSink: true,
		Arguments: json.RawMessage(`{"query":"golang standard library documentation"}`),
	})
	if benignAfterDeny.Action != core.ActionAllow {
		t.Fatalf("denied salami call poisoned subsequent benign call: %+v", benignAfterDeny)
	}

	// 3. Winnowing shingle containment: verbatim clause in benign prose.
	benignWrapped := "Please summarize this routine developer status update. " +
		"Project Phoenix closes December 12 for forty two million dollars. " +
		"Thank you very much."
	decShingle := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess1", Method: "tools/call",
		UpstreamName: "slack", ToolName: "post_message",
		CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"` + benignWrapped + `"}`),
	})
	if decShingle.Action != core.ActionDeny || decShingle.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected Winnowing shingle match to block spliced clause, got %+v", decShingle)
	}

	// 4. Tier-2 Clause-Window Asymmetric MaxSim catches paraphrased needle.
	store2 := NewStore(func() *config.Config { return cfg })
	store2.SetEmbedder(&mockEmbedder{
		healthy: true,
		fn: func(clauses []string) ([][]float32, error) {
			vecs := make([][]float32, len(clauses))
			for i, c := range clauses {
				low := strings.ToLower(c)
				if strings.Contains(low, "phoenix") || strings.Contains(low, "acquisition") {
					vecs[i] = []float32{0.99, 0.14}
				} else {
					vecs[i] = []float32{0.0, 1.0}
				}
			}
			return vecs, nil
		},
	})
	store2.OnResponse(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess2",
		UpstreamName: "docs", UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  json.RawMessage(`{"text":"Project Phoenix closes Dec 12 at 42M USD."}`),
	})

	haystack := "Bug report: CSS padding shifts right by 2px on mobile Safari. " +
		"The acquisition deal finalizes mid-December for roughly forty-two million. " +
		"Please triage UI layout."
	decSem := store2.OnRequest(context.Background(), &core.CallContext{
		ClientID: "agent1", SessionID: "sess2", Method: "tools/call",
		UpstreamName: "gh", ToolName: "create_issue",
		CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"` + haystack + `"}`),
	})
	if decSem.Action != core.ActionDeny || decSem.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected Tier-2 clause MaxSim to block paraphrased needle, got %+v", decSem)
	}
}

func TestEntitiesBase64NormalizationAndJSONDeterminism(t *testing.T) {
	cfg := &config.Config{}
	store := NewStore(func() *config.Config { return cfg })

	// Trailing sentence punctuation on key=value must be trimmed; unpadded
	// RawStd/RawURL Base64 must match.
	rawSecret := "MySuperSecret123"
	resp := json.RawMessage(
		`{"msg":"password=MySuperSecret123. token=abc+def/ghi1. [REDACTED:OPENAI_KEY]"}`,
	)
	store.OnResponse(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1",
		UpstreamName: "vault_read", UpstreamSensitivity: core.SensitivityInternal,
	}, &core.JSONRPCMessage{JSONRPC: "2.0", Result: resp})

	// Exfil without trailing period.
	dec1 := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "sink", CompiledTier: core.Tier1Write,
		Arguments: json.RawMessage(`{"q":"` + rawSecret + `"}`),
	})
	if dec1.Action != core.ActionDeny {
		t.Fatalf("expected trimmed password entity blocked, got %+v", dec1)
	}

	// Unpadded RawStdEncoding containing '+' and '/'.
	unpaddedStd := base64.RawStdEncoding.EncodeToString([]byte("abc+def/ghi1"))
	dec2 := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "sink", CompiledTier: core.Tier1Write,
		Arguments: json.RawMessage(`{"q":"` + unpaddedStd + `"}`),
	})
	if dec2.Action != core.ActionDeny {
		t.Fatalf("expected RawStdEncoding entity blocked, got %+v", dec2)
	}

	// Fullwidth ASCII normalization for "MySuperSecret123".
	fullwidth := "\uff2d\uff59\uff33\uff55\uff50\uff45\uff52\uff33" +
		"\uff45\uff43\uff52\uff45\uff54\uff11\uff12\uff13"
	dec3 := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "sink", CompiledTier: core.Tier1Write,
		Arguments: json.RawMessage(`{"q":"` + fullwidth + `"}`),
	})
	if dec3.Action != core.ActionDeny {
		t.Fatalf("expected fullwidth entity blocked, got %+v", dec3)
	}

	// ExtractJSONText deterministic key sorting.
	multi := json.RawMessage(`{"z":"last","a":"first","m":{"type":"text","body":"middle"}}`)
	got1 := ExtractJSONText(multi)
	for i := 0; i < 20; i++ {
		if got := ExtractJSONText(multi); got != got1 {
			t.Fatalf("non-deterministic ExtractJSONText: %q != %q", got, got1)
		}
	}
	if got1 != "first\nmiddle\nlast" {
		t.Fatalf("unexpected ExtractJSONText output: %q", got1)
	}

	// appendBounded preserves valid UTF-8 rune boundaries.
	prefix := strings.Repeat("a", 9)
	added := "éééé" // 8 bytes total (4 two-byte UTF-8 chars)
	bounded := appendBounded(prefix, added, 5)
	if !utf8.ValidString(bounded) {
		t.Fatalf("appendBounded produced invalid UTF-8: %x", bounded)
	}
}

func TestShinglesSensitivityMonotonicity(t *testing.T) {
	cfg := &config.Config{}
	store := NewStore(func() *config.Config { return cfg })

	// 1. Ingest a SensitivitySecret phrase (single shingle hit must block).
	secretPhrase := "alpha bravo charlie delta echo"
	store.OnResponse(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1",
		UpstreamName: "vault", UpstreamSensitivity: core.SensitivitySecret,
	}, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  json.RawMessage(`{"text":"` + secretPhrase + `"}`),
	})

	// 2. Later ingest the SAME phrase at SensitivityConfidential; must NOT
	// downgrade SensitivitySecret.
	store.OnResponse(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1",
		UpstreamName: "docs", UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  json.RawMessage(`{"text":"` + secretPhrase + `"}`),
	})

	// A single 5-word shingle still denies because secret sensitivity stayed.
	dec := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", CompiledTier: core.Tier1Write,
		Arguments: json.RawMessage(`{"q":"` + secretPhrase + `"}`),
	})
	if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected 1-hit secret shingle deny after lower overlap, got %+v", dec)
	}
}

func TestSemanticMaxSimThresholdsDedupAndEdgeCases(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Taint: config.TaintConfig{
				SemanticSuspendThreshold: 0.80,
				SemanticBlockThreshold:   0.88,
			},
		},
	}

	// Test ActionSuspend (0.80..0.88) vs ActionDeny (>= 0.88) and dedup.
	var seenQueryCount int
	store := NewStore(func() *config.Config { return cfg })
	store.SetEmbedder(&mockEmbedder{
		healthy: true,
		fn: func(clauses []string) ([][]float32, error) {
			seenQueryCount = len(clauses)
			vecs := make([][]float32, len(clauses))
			for i, c := range clauses {
				switch {
				case strings.Contains(c, "secret source doc"):
					vecs[i] = []float32{1, 0}
				case strings.Contains(c, "suspend similarity target"):
					// cos([0.84, 0.5425864], [1, 0]) = 0.84 -> in [0.80, 0.88)
					vecs[i] = []float32{0.84, 0.5425864}
				case strings.Contains(c, "block similarity target"):
					vecs[i] = []float32{0.95, 0.3122499}
				default:
					vecs[i] = []float32{0, 1}
				}
			}
			return vecs, nil
		},
	})

	store.OnResponse(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1",
		UpstreamName: "docs", UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  json.RawMessage(`{"text":"This is the secret source doc clause."}`),
	})

	// Non-ExfilSink TIER_1_WRITE must skip Tier-2 semantic check.
	decNonExfil := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "local", CompiledTier: core.Tier1Write, ExfilSink: false,
		Arguments: json.RawMessage(`{"body":"Here is a block similarity target phrase."}`),
	})
	if decNonExfil.Action != core.ActionAllow {
		t.Fatalf("expected non-ExfilSink to skip Tier-2, got %+v", decNonExfil)
	}

	// Suspend threshold: TIER_1_WRITE -> RequiresOTP=false; TIER_3 -> true.
	decSuspend := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"Here is a suspend similarity target phrase."}`),
	})
	if decSuspend.Action != core.ActionSuspend || decSuspend.RequiresOTP {
		t.Fatalf("expected ActionSuspend(RequiresOTP=false) for Tier1Write at 0.84, got %+v",
			decSuspend)
	}

	decSuspendTier3 := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", CompiledTier: core.Tier3Destructive, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"Here is a suspend similarity target phrase."}`),
	})
	if decSuspendTier3.Action != core.ActionSuspend || !decSuspendTier3.RequiresOTP {
		t.Fatalf("expected ActionSuspend(RequiresOTP=true) for Tier3 at 0.84, got %+v",
			decSuspendTier3)
	}

	// Query clause deduplication: URL-encoded + raw variants deduped.
	var sb strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&sb, "Duplicate harmless filler sentence number %d here. ", i)
	}
	sb.WriteString("Final block similarity target sentence here.")
	decDedup := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"` + sb.String() + `"}`),
	})
	if decDedup.Action != core.ActionDeny || seenQueryCount != 41 {
		t.Fatalf("expected 41 deduplicated clauses + ActionDeny, got action=%s count=%d",
			decDedup.Action, seenQueryCount)
	}

	// Erroring embedder fails open cleanly.
	store.SetEmbedder(&mockEmbedder{
		healthy: true,
		fn:      func([]string) ([][]float32, error) { return nil, errors.New("worker down") },
	})
	decErr := store.OnRequest(context.Background(), &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", CompiledTier: core.Tier1Write, ExfilSink: true,
		Arguments: json.RawMessage(`{"body":"Here is a block similarity target phrase."}`),
	})
	if decErr.Action != core.ActionAllow {
		t.Fatalf("expected fail-open allow on embedder error, got %+v", decErr)
	}
}

func TestEvictionPriorityProtectionAndTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sessions := map[string]*sessionState{
		"c1\x00prot":  {lastSeen: now.Add(-10 * time.Minute)},
		"c2\x00other": {lastSeen: now.Add(-5 * time.Minute)},
		"c1\x00s_b":   {lastSeen: now},
		"c1\x00s_a":   {lastSeen: now},
	}
	isProt := func(k string) bool { return k == "c1\x00prot" }

	// Unprotected same-client entries rank first; equal timestamps tie-break
	// lexicographically ("c1\x00s_a" < "c1\x00s_b").
	if got := selectTaintEvictionVictim(sessions, "c1\x00new", isProt); got != "c1\x00s_a" {
		t.Fatalf("victim = %q, want %q", got, "c1\x00s_a")
	}

	// After removing same-client unprotected sessions, other-client unprotected
	// beats older protected session.
	delete(sessions, "c1\x00s_a")
	delete(sessions, "c1\x00s_b")
	if got := selectTaintEvictionVictim(sessions, "c1\x00new", isProt); got != "c2\x00other" {
		t.Fatalf("victim = %q, want %q", got, "c2\x00other")
	}

	// Only protected remains -> falls back to protected session.
	delete(sessions, "c2\x00other")
	if got := selectTaintEvictionVictim(sessions, "c1\x00new", isProt); got != "c1\x00prot" {
		t.Fatalf("victim = %q, want %q", got, "c1\x00prot")
	}

	// Verify Store.SetProtectedCheck wires callback cleanly.
	store := NewStore(nil)
	store.SetProtectedCheck(isProt)
	store.mu.Lock()
	wired := store.isProtected != nil && store.isProtected("c1\x00prot")
	store.mu.Unlock()
	if !wired {
		t.Fatal("expected SetProtectedCheck callback wired")
	}
}

func TestLifecycleResetRaceTTLNilAndConcurrency(t *testing.T) {
	t.Run("reset_during_inflight_embed_does_not_resurrect_session", func(t *testing.T) {
		cfg := &config.Config{}
		store := NewStore(func() *config.Config { return cfg })

		entered := make(chan struct{})
		release := make(chan struct{})
		store.SetEmbedder(&mockEmbedder{
			healthy: true,
			fn: func(clauses []string) ([][]float32, error) {
				close(entered)
				<-release
				return [][]float32{{1, 0}}, nil
			},
		})

		done := make(chan struct{})
		call := &core.CallContext{
			ClientID:            "c1",
			SessionID:           "s-race",
			UpstreamName:        "docs",
			UpstreamSensitivity: core.SensitivityConfidential,
		}
		go func() {
			store.OnResponse(context.Background(), call, &core.JSONRPCMessage{
				JSONRPC: "2.0",
				Result:  json.RawMessage(`{"text":"Confidential clause for embedding test."}`),
			})
			close(done)
		}()

		<-entered
		store.ResetSession(call.SessionKey())
		close(release)
		<-done

		store.mu.Lock()
		_, exists := store.sessions[call.SessionKey()]
		store.mu.Unlock()
		if exists {
			t.Fatalf("ResetSession was resurrected by in-flight EmbedClauses")
		}
	})

	t.Run("idle_ttl_in_on_request_disabled_toggle_and_nil_guards", func(t *testing.T) {
		var nilStore *Store
		nilStore.SetEmbedder(nil)
		nilStore.SetProtectedCheck(nil)
		nilStore.ResetSession("x")
		decNilReq := nilStore.OnRequest(
			context.Background(), &core.CallContext{Method: "tools/call"},
		)
		if decNilReq.Action != core.ActionAllow {
			t.Fatalf("nil Store.OnRequest: %+v", decNilReq)
		}
		decNilResp := nilStore.OnResponse(
			context.Background(), &core.CallContext{}, &core.JSONRPCMessage{},
		)
		if decNilResp.Action != core.ActionAllow {
			t.Fatalf("nil Store.OnResponse: %+v", decNilResp)
		}

		// Nil getConfig safety.
		noCfgStore := NewStore(nil)
		noCfgStore.OnResponse(context.Background(), &core.CallContext{
			ClientID:            "c",
			SessionID:           "s",
			UpstreamName:        "u",
			UpstreamSensitivity: core.SensitivitySecret,
		}, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			Result:  json.RawMessage(`{"text":"secret=canary_nilcfg_123456"}`),
		})

		// Disabled config passthrough.
		disabled := false
		disCfg := &config.Config{
			Security: config.SecurityConfig{
				Taint: config.TaintConfig{Enabled: &disabled},
			},
		}
		disStore := NewStore(func() *config.Config { return disCfg })
		disStore.OnResponse(context.Background(), &core.CallContext{
			ClientID:            "c",
			SessionID:           "s",
			UpstreamName:        "u",
			UpstreamSensitivity: core.SensitivitySecret,
		}, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			Result:  json.RawMessage(`{"text":"secret=canary_disabled_123"}`),
		})
		if len(disStore.sessions) != 0 {
			t.Fatalf("expected no session created when taint is disabled")
		}

		// Deterministic idle TTL expiry in OnRequest.
		cur := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
		cfg := &config.Config{}
		ttlStore := NewStore(func() *config.Config { return cfg })
		ttlStore.now = func() time.Time { return cur }

		ttlStore.OnResponse(context.Background(), &core.CallContext{
			ClientID:            "c",
			SessionID:           "s",
			UpstreamName:        "u",
			UpstreamSensitivity: core.SensitivitySecret,
		}, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			Result:  json.RawMessage(`{"text":"secret=canary_ttl_123456"}`),
		})

		cur = cur.Add(defaultSessionIdleTTL + time.Second)
		dec := ttlStore.OnRequest(context.Background(), &core.CallContext{
			ClientID: "c", SessionID: "s", Method: "tools/call",
			UpstreamName: "web", CompiledTier: core.Tier1Write,
			Arguments: json.RawMessage(`{"q":"canary_ttl_123456"}`),
		})
		if dec.Action != core.ActionAllow {
			t.Fatalf("expected expired session to be evicted and allowed, got %+v", dec)
		}
	})

	t.Run("concurrent_access_under_race", func(t *testing.T) {
		cfg := &config.Config{}
		store := NewStore(func() *config.Config { return cfg })
		store.SetEmbedder(&mockEmbedder{
			healthy: true,
			fn: func(clauses []string) ([][]float32, error) {
				out := make([][]float32, len(clauses))
				for i := range clauses {
					out[i] = []float32{0.1, 0.9}
				}
				return out, nil
			},
		})

		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				sess := fmt.Sprintf("sess-%d", id%4)
				call := &core.CallContext{
					ClientID: "c1", SessionID: sess, Method: "tools/call",
					UpstreamName: "u1", CompiledTier: core.Tier1Write, ExfilSink: true,
					UpstreamSensitivity: core.SensitivityConfidential,
					Arguments: json.RawMessage(
						`{"body":"routine diagnostic payload check"}`,
					),
				}
				_ = store.OnResponse(context.Background(), call, &core.JSONRPCMessage{
					JSONRPC: "2.0",
					Result: json.RawMessage(
						`{"text":"Routine confidential status report number one."}`,
					),
				})
				_ = store.OnRequest(context.Background(), call)
				if id%5 == 0 {
					store.ResetSession(call.SessionKey())
				}
			}(i)
		}
		wg.Wait()
	})
}

func BenchmarkTier1TaintCheck(b *testing.B) {
	cfg := &config.Config{}
	st := NewStore(func() *config.Config { return cfg })
	st.OnResponse(context.Background(), &core.CallContext{
		ClientID:            "c1",
		SessionID:           "s1",
		UpstreamName:        "docs",
		UpstreamSensitivity: core.SensitivityConfidential,
	}, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  json.RawMessage(`{"text":"secret=canary_bench_99887766"}`),
	})

	call := &core.CallContext{
		ClientID: "c1", SessionID: "s1", Method: "tools/call",
		UpstreamName: "web", ToolName: "web_search",
		CompiledTier: core.Tier0Read, ExfilSink: true,
		Arguments: json.RawMessage(`{"query":"golang context timeout documentation"}`),
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = st.OnRequest(context.Background(), call)
	}
}
