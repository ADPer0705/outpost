package compiler

import (
	"slices"
	"sync"
	"testing"

	"github.com/ADPer0705/outpost/internal/core"
)

func TestRegistryOperationsPrefixSafetyAndConcurrency(t *testing.T) {
	// Nil receiver must not panic.
	var nilReg *Registry
	nilReg.Put(ToolManifest{Upstream: "a", Tool: "t"})
	if _, ok := nilReg.Get("a", "t"); ok {
		t.Fatal("expected nil Registry.Get to return false")
	}
	nilReg.InvalidateUpstream("a")
	nilReg.InvalidateAll()

	// Zero-value Registry must work safely.
	var zeroReg Registry
	zeroReg.Put(ToolManifest{Upstream: "u", Tool: "t", Tier: core.Tier1Write})
	if got, ok := zeroReg.Get("u", "t"); !ok || got.Tier != core.Tier1Write {
		t.Fatalf("zero-value Registry Get failed: (%+v, %v)", got, ok)
	}
	zeroReg.InvalidateAll()
	if _, ok := zeroReg.Get("u", "t"); ok {
		t.Fatal("expected zero-value Registry miss after InvalidateAll")
	}

	// Prefix collision test: invalidating "db" must NOT evict "db__prod".
	reg := NewRegistry()
	reg.Put(ToolManifest{Upstream: "db", Tool: "query", Tier: core.Tier0Read})
	reg.Put(ToolManifest{Upstream: "db__prod", Tool: "query", Tier: core.Tier1Write})

	reg.InvalidateUpstream("db")
	if _, ok := reg.Get("db", "query"); ok {
		t.Fatal("expected db/query to be invalidated")
	}
	if got, ok := reg.Get("db__prod", "query"); !ok || got.Tier != core.Tier1Write {
		t.Fatalf("expected db__prod/query to survive InvalidateUpstream(db), got (%+v, %v)",
			got, ok)
	}

	reg.InvalidateAll()
	if _, ok := reg.Get("db__prod", "query"); ok {
		t.Fatal("expected db__prod/query evicted after InvalidateAll")
	}

	// Concurrency test (run under -race).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				reg.Put(ToolManifest{
					Upstream: "up",
					Tool:     "tool",
					Tier:     core.Tier2Exec,
					Reasons:  []string{"exec tool token: run"},
				})
				got, ok := reg.Get("up", "tool")
				if ok && len(got.Reasons) > 0 {
					got.Reasons[0] = "caller_mutated"
				}
				if j%10 == 0 {
					reg.InvalidateUpstream("up")
				}
				if id == 0 && j%25 == 0 {
					reg.InvalidateAll()
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestRegistryDefensiveCloningIsolation(t *testing.T) {
	reg := NewRegistry()
	ro := true
	dest := false
	orig := ToolManifest{
		Upstream:            "srv",
		Tool:                "run_cmd",
		Tier:                core.Tier2Exec,
		DeclaredReadOnly:    &ro,
		DeclaredDestructive: &dest,
		Reasons:             []string{"exec/sql tool token: cmd"},
	}

	reg.Put(orig)

	// Mutating caller's input after Put must not alter cached entry.
	ro = false
	dest = true
	orig.Reasons[0] = "mutated_after_put"

	got1, ok := reg.Get("srv", "run_cmd")
	if !ok {
		t.Fatal("expected srv/run_cmd in registry")
	}
	if got1.DeclaredReadOnly == nil || !*got1.DeclaredReadOnly {
		t.Fatalf("expected isolated DeclaredReadOnly=true, got %+v", got1.DeclaredReadOnly)
	}
	if got1.DeclaredDestructive == nil || *got1.DeclaredDestructive {
		t.Fatalf("expected isolated DeclaredDestructive=false, got %+v", got1.DeclaredDestructive)
	}
	if !slices.Equal(got1.Reasons, []string{"exec/sql tool token: cmd"}) {
		t.Fatalf("expected isolated Reasons, got %v", got1.Reasons)
	}

	// Mutating Get result must not alter subsequent Get calls.
	*got1.DeclaredReadOnly = false
	*got1.DeclaredDestructive = true
	got1.Reasons[0] = "mutated_after_get"

	got2, ok := reg.Get("srv", "run_cmd")
	if !ok {
		t.Fatal("expected srv/run_cmd on second Get")
	}
	if got2.DeclaredReadOnly == nil || !*got2.DeclaredReadOnly {
		t.Fatalf("expected cached DeclaredReadOnly unaffected by Get mutation, got %+v",
			got2.DeclaredReadOnly)
	}
	if got2.DeclaredDestructive == nil || *got2.DeclaredDestructive {
		t.Fatalf("expected cached DeclaredDestructive unaffected by Get mutation, got %+v",
			got2.DeclaredDestructive)
	}
	if !slices.Equal(got2.Reasons, []string{"exec/sql tool token: cmd"}) {
		t.Fatalf("expected cached Reasons unaffected by Get mutation, got %v", got2.Reasons)
	}
}

func TestRegistryListDeterministicOrderingCloningAndNilSafety(t *testing.T) {
	var nilReg *Registry
	if got := nilReg.List(); got != nil {
		t.Fatalf("expected nil Registry.List() == nil, got %+v", got)
	}

	reg := NewRegistry()
	if got := reg.List(); len(got) != 0 {
		t.Fatalf("expected empty Registry.List() to have length 0, got %+v", got)
	}

	ro := true
	dest := false
	reg.Put(ToolManifest{Upstream: "zeta", Tool: "b_tool", Tier: core.Tier0Read})
	reg.Put(ToolManifest{
		Upstream:            "alpha",
		Tool:                "z_tool",
		Tier:                core.Tier2Exec,
		DeclaredReadOnly:    &ro,
		DeclaredDestructive: &dest,
		Reasons:             []string{"exec reason"},
	})
	reg.Put(ToolManifest{Upstream: "alpha", Tool: "a_tool", Tier: core.Tier1Write})

	list := reg.List()
	if len(list) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(list))
	}
	wantOrder := []string{"alpha/a_tool", "alpha/z_tool", "zeta/b_tool"}
	for i, m := range list {
		gotKey := m.Upstream + "/" + m.Tool
		if gotKey != wantOrder[i] {
			t.Fatalf("list[%d] = %q, want %q", i, gotKey, wantOrder[i])
		}
	}

	// Mutating returned slice entries must not mutate cached registry state.
	*list[1].DeclaredReadOnly = false
	*list[1].DeclaredDestructive = true
	list[1].Reasons[0] = "tampered"

	again := reg.List()
	if again[1].DeclaredReadOnly == nil || !*again[1].DeclaredReadOnly {
		t.Fatalf("expected cloned DeclaredReadOnly=true, got %+v", again[1].DeclaredReadOnly)
	}
	if again[1].DeclaredDestructive == nil || *again[1].DeclaredDestructive {
		t.Fatalf("expected cloned DeclaredDestructive=false, got %+v", again[1].DeclaredDestructive)
	}
	if !slices.Equal(again[1].Reasons, []string{"exec reason"}) {
		t.Fatalf("expected cloned Reasons unaffected, got %v", again[1].Reasons)
	}
}
