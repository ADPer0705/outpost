package interceptor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/telemetry"
)

func TestAuditBlockedOutcome(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := telemetry.OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAudit(audit, nil, nil)
	a.After(context.Background(), &Event{
		Phase:    PhaseBlocked,
		Time:     time.Now().UTC(),
		Agent:    "tester",
		Server:   "echo",
		Method:   "tools/call",
		Tool:     "echo",
		Duration: time.Millisecond,
		OK:       false,
		Err:      errors.New("policy rejected"),
	})
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.Contains(got, `"direction":"proxy->client"`) {
		t.Fatalf("blocked result direction missing:\n%s", got)
	}
	if !strings.Contains(got, `"error":"policy rejected"`) {
		t.Fatalf("blocked result error missing:\n%s", got)
	}
}
