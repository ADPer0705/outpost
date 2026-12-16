package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggerSubscribeCloseRace(t *testing.T) {
	for range 40 {
		l, err := NewSignedLogger("", nil)
		if err != nil {
			t.Fatalf("NewSignedLogger: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, ch, unsub := l.Subscribe(10)
			defer unsub()
			for range ch {
			}
		}()
		go func() {
			defer wg.Done()
			l.Record(Event{ClientID: "c1", Method: "tools/call", Verdict: "ALLOW"})
			_ = l.Close()
		}()
		wg.Wait()
	}
}

func TestLoggerNilReceiverSafe(t *testing.T) {
	var l *Logger
	l.Record(Event{ClientID: "c1", Method: "tools/call", Verdict: "ALLOW"})
	hist, ch, unsub := l.Subscribe(10)
	if hist != nil {
		t.Fatalf("expected nil history from nil Logger.Subscribe, got %+v", hist)
	}
	if _, ok := <-ch; ok {
		t.Fatal("expected closed channel from nil Logger.Subscribe")
	}
	unsub()
	if err := l.Close(); err != nil {
		t.Fatalf("nil Logger.Close() = %v, want nil", err)
	}
}

func TestLoggerSubscribeHistoryLiveAndRingEviction(t *testing.T) {
	l, err := NewSignedLogger("", nil)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}

	_, liveCh, unsubLive := l.Subscribe(0)
	defer unsubLive()

	const total = ringCapacity + 20
	for i := range total {
		l.Record(Event{
			TraceID:  fmt.Sprintf("tr-%03d", i),
			ClientID: "c1",
			Method:   "tools/call",
			Verdict:  "ALLOW",
		})
		select {
		case got := <-liveCh:
			wantTrace := fmt.Sprintf("tr-%03d", i)
			if got.TraceID != wantTrace {
				t.Fatalf("live[%d].TraceID = %q, want %q", i, got.TraceID, wantTrace)
			}
			if got.Timestamp.IsZero() || got.Timestamp.Location() != time.UTC {
				t.Fatalf("expected non-zero UTC timestamp, got %v", got.Timestamp)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for live event %d", i)
		}
	}

	// Double unsubscribe must be idempotent.
	unsubLive()
	unsubLive()

	hist10, ch10, unsub10 := l.Subscribe(10)
	defer unsub10()
	if len(hist10) != 10 {
		t.Fatalf("len(Subscribe(10)) = %d, want 10", len(hist10))
	}
	if hist10[0].TraceID != fmt.Sprintf("tr-%03d", total-10) {
		t.Fatalf("hist10[0].TraceID = %q, want tr-%03d", hist10[0].TraceID, total-10)
	}
	_ = ch10

	histAll, chAll, unsubAll := l.Subscribe(ringCapacity + 50)
	defer unsubAll()
	if len(histAll) != ringCapacity {
		t.Fatalf("len(Subscribe(over)) = %d, want %d", len(histAll), ringCapacity)
	}
	if histAll[0].TraceID != fmt.Sprintf("tr-%03d", total-ringCapacity) {
		t.Fatalf(
			"histAll[0].TraceID = %q, want tr-%03d",
			histAll[0].TraceID,
			total-ringCapacity,
		)
	}
	_ = chAll

	if err := l.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	// Subscribe after Close returns nil history and an already-closed channel.
	postHist, postCh, postUnsub := l.Subscribe(5)
	if postHist != nil {
		t.Fatalf("expected nil history after Close, got %+v", postHist)
	}
	if _, ok := <-postCh; ok {
		t.Fatal("expected closed channel from Subscribe after Close")
	}
	postUnsub()
}

func TestLoggerUnsignedPersistenceAndMalformedLineSkip(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	seed := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","trace_id":"t1","client_id":"c1",` +
			`"method":"ping","upstream":"u1","tool":"t","verdict":"ALLOW",` +
			`"duration_ms":1}`,
		`{not-valid-json`,
		"",
		`{"timestamp":"2026-01-01T00:00:01Z","trace_id":"t2","client_id":"c1",` +
			`"method":"tools/call","upstream":"u1","tool":"t","verdict":"DENY",` +
			`"duration_ms":2}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	l, err := NewSignedLogger(logPath, nil)
	if err != nil {
		t.Fatalf("NewSignedLogger unsigned: %v", err)
	}
	defer l.Close()

	hist, _, unsub := l.Subscribe(10)
	defer unsub()
	if len(hist) != 2 || hist[0].TraceID != "t1" || hist[1].TraceID != "t2" {
		t.Fatalf("unexpected preloaded unsigned history: %+v", hist)
	}
}

func TestLoggerSignedPreloadRejectsTampering(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(line string) string
		want   string
	}{
		{
			name: "tampered verdict",
			mutate: func(line string) string {
				return strings.Replace(line, `"ALLOW"`, `"DENY!"`, 1)
			},
			want: "payload hash mismatch",
		},
		{
			name: "unknown json field",
			mutate: func(line string) string {
				return strings.TrimSuffix(line, "}") + `,"extra":"bad"}`
			},
			want: "unknown field",
		},
		{
			name: "trailing json tokens",
			mutate: func(line string) string {
				return line + `{"extra":1}`
			},
			want: "trailing tokens",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			privPath := filepath.Join(dir, "audit.key")
			pubPath := filepath.Join(dir, "audit.pub")
			logPath := filepath.Join(dir, "audit.jsonl")

			signer, err := LoadOrCreateSigner(privPath, pubPath)
			if err != nil {
				t.Fatalf("LoadOrCreateSigner: %v", err)
			}
			l, err := NewSignedLogger(logPath, signer)
			if err != nil {
				t.Fatalf("NewSignedLogger: %v", err)
			}
			l.Record(Event{
				Timestamp: time.Now().UTC(),
				TraceID:   "tr1",
				ClientID:  "c1",
				Method:    "tools/call",
				Upstream:  "fs",
				Tool:      "read_file",
				Verdict:   "ALLOW",
			})
			if err := l.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			mutated := tc.mutate(strings.TrimSpace(string(raw))) + "\n"
			if err := os.WriteFile(logPath, []byte(mutated), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := NewSignedLogger(logPath, signer); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got: %v", tc.want, err)
			}
		})
	}
}
