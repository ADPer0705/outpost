package interceptor

import (
	"context"
	"errors"
	"testing"
)

type recorder struct {
	name  string
	calls *[]string
	block bool
}

func (r recorder) Name() string { return r.name }

func (r recorder) Before(context.Context, *Event) error {
	*r.calls = append(*r.calls, r.name+":before")
	if r.block {
		return errors.New("blocked")
	}
	return nil
}

func (r recorder) After(context.Context, *Event) {
	*r.calls = append(*r.calls, r.name+":after")
}

func TestChainOrderAndBlocking(t *testing.T) {
	var calls []string
	c := New(
		recorder{name: "a", calls: &calls},
		recorder{name: "b", calls: &calls, block: true},
		recorder{name: "c", calls: &calls},
	)
	ev := &Event{}
	err := c.Before(context.Background(), ev)
	if err == nil {
		t.Fatal("expected Before to stop at the blocking interceptor")
	}
	if got := calls; len(got) != 2 || got[0] != "a:before" || got[1] != "b:before" {
		t.Fatalf("Before calls = %v", got)
	}

	calls = nil
	c.After(context.Background(), ev)
	if got := calls; len(got) != 3 || got[2] != "c:after" {
		t.Fatalf("After calls = %v", got)
	}
}

func TestPhaseString(t *testing.T) {
	if PhaseClientRequest.String() != "client_request" {
		t.Errorf("PhaseClientRequest.String = %q", PhaseClientRequest.String())
	}
	if PhaseUpstreamResult.String() != "upstream_result" {
		t.Errorf("PhaseUpstreamResult.String = %q", PhaseUpstreamResult.String())
	}
	if PhaseBlocked.String() != "blocked" {
		t.Errorf("PhaseBlocked.String = %q", PhaseBlocked.String())
	}
}
