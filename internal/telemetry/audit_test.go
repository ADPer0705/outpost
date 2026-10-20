package telemetry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditWriteAndTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	a.Write(AuditEvent{Agent: "cli", Method: "tools/call", Tool: "echo", Direction: DirectionClientToProxy, OK: true})
	a.Write(AuditEvent{Agent: "cli", Method: "tools/call", Tool: "echo", Direction: DirectionUpstreamToProxy, OK: false, Error: "boom"})
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("audit permissions = %o, want 600", info.Mode().Perm())
	}

	var b strings.Builder
	if err := Tail(context.Background(), path, &b, false); err != nil {
		t.Fatalf("Tail: %v", err)
	}
	out := b.String()
	if got := strings.Count(out, "\n"); got != 2 {
		t.Errorf("expected 2 lines, got %d:\n%s", got, out)
	}
	if !strings.Contains(out, `"error":"boom"`) {
		t.Errorf("error field missing:\n%s", out)
	}
}

func TestAuditNull(t *testing.T) {
	a := NullAudit()
	a.Write(AuditEvent{Method: "x"}) // must not panic
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
}
