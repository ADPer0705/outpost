package interceptor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/security"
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

func TestAuditRecordsSecurityDecisionWithoutContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := telemetry.OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAudit(audit, nil, nil)
	a.After(context.Background(), &Event{
		Phase:    PhaseUpstreamResult,
		Time:     time.Now().UTC(),
		Agent:    "tester",
		Server:   "echo",
		Method:   "tools/call",
		Tool:     "echo",
		Duration: time.Millisecond,
		OK:       false,
		Err:      ErrPromptInjectionBlocked,
		Decision: security.Decision{
			Action:   security.ActionBlock,
			Policy:   security.PolicyPromptInjection,
			Duration: 3 * time.Millisecond,
			Findings: []security.Finding{{
				Path:     "result.content[0].text",
				Category: security.CategoryPromptInjection,
				Detector: "onnx",
				Label:    security.LabelInjection,
				Score:    0.99,
				Hash:     security.HashText("poison"),
			}},
		},
	})
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{
		`"security":{"decision":"block","policy":"prompt_injection","action":"block"`,
		`"category":"prompt_injection"`,
		`"path":"result.content[0].text"`,
		`"score":0.99`,
		`"content_sha256":"`,
		`"findings":1`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("audit missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "poison") {
		t.Fatalf("audit contains raw content:\n%s", got)
	}
}
