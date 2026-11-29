package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignedAuditChainRestartAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")
	logPath := filepath.Join(dir, "audit.jsonl")

	signer, err := LoadOrCreateSigner(privPath, pubPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSigner: %v", err)
	}
	info, err := os.Stat(privPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 private key perms, got %v (err=%v)", info.Mode().Perm(), err)
	}

	l, err := NewSignedLogger(logPath, "", signer)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	for i := 0; i < 3; i++ {
		l.Record(Event{
			Timestamp:  time.Now().UTC(),
			TraceID:    "0123456789abcdef0123456789abcdef",
			ClientID:   "c1",
			SessionID:  "s1",
			Method:     "tools/call",
			Upstream:   "fs",
			Tool:       "read_file",
			Tier:       "TIER_0_READ",
			Verdict:    "ALLOW",
			DurationMs: int64(i + 1),
		})
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Re-open logger across simulated daemon restart and append entry #4
	signer2, err := LoadOrCreateSigner(privPath, pubPath)
	if err != nil {
		t.Fatalf("reload signer: %v", err)
	}
	l2, err := NewSignedLogger(logPath, "", signer2)
	if err != nil {
		t.Fatalf("NewSignedLogger 2: %v", err)
	}
	l2.Record(Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "fedcba9876543210fedcba9876543210",
		ClientID:  "c1",
		SessionID: "s1",
		Method:    "tools/call",
		Upstream:  "fs",
		Tool:      "write_file",
		Tier:      "TIER_1_WRITE",
		Verdict:   "DENY",
		Reason:    "policy denied",
	})
	if err := l2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	n, err := VerifyChain(logPath, pub)
	if err != nil || n != 4 {
		t.Fatalf("VerifyChain = (%d, %v), want (4, nil)", n, err)
	}

	// Flip 1 character in line 2 -> VerifyChain must pinpoint line 2 / seq=2!
	raw, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	lines[1] = strings.Replace(lines[1], `"ALLOW"`, `"DENY!"`, 1)
	_ = os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600)

	if _, err := VerifyChain(logPath, pub); err == nil || !strings.Contains(err.Error(), "seq=2") {
		t.Fatalf("expected tamper error pinpointing seq=2, got %v", err)
	}
}

func BenchmarkEd25519SignEvent(b *testing.B) {
	signer, err := LoadOrCreateSigner("", "")
	if err != nil {
		b.Fatal(err)
	}
	ev := Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "0123456789abcdef0123456789abcdef",
		ClientID:  "c1",
		SessionID: "s1",
		Method:    "tools/call",
		Upstream:  "fs",
		Tool:      "read_file",
		Tier:      "TIER_0_READ",
		Verdict:   "ALLOW",
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		evCopy := ev
		if err := signer.signEvent(&evCopy, uint64(i+1), genesisPrevHash); err != nil {
			b.Fatal(err)
		}
	}
}
