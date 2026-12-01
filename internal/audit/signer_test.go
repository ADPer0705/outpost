package audit

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestLoadOrCreateSignerAtomicTempFile(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "sub", "audit.key")
	pubPath := filepath.Join(dir, "sub", "audit.pub")

	// Pre-populate stale fixed .tmp file to ensure LoadOrCreateSigner uses unique CreateTemp files cleanly.
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		t.Fatal(err)
	}
	staleTmp := privPath + ".tmp"
	if err := os.WriteFile(staleTmp, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := LoadOrCreateSigner(privPath, pubPath); err != nil {
				t.Errorf("concurrent LoadOrCreateSigner: %v", err)
			}
		}()
	}
	wg.Wait()

	privInfo, err := os.Stat(privPath)
	if err != nil || privInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on %s, got %v (err=%v)", privPath, privInfo.Mode().Perm(), err)
	}
	pubInfo, err := os.Stat(pubPath)
	if err != nil || pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected 0644 perms on %s, got %v (err=%v)", pubPath, pubInfo.Mode().Perm(), err)
	}
	entries, err := os.ReadDir(filepath.Dir(privPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "audit.key" && e.Name() != "audit.pub" && e.Name() != "audit.key.tmp" {
			t.Fatalf("unexpected leftover temp file %q", e.Name())
		}
	}
}

func TestLoadOrCreateSignerPubPathErrors(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")

	if _, err := LoadOrCreateSigner(privPath, pubPath); err != nil {
		t.Fatalf("initial LoadOrCreateSigner: %v", err)
	}

	// Non-directory parent on pubPath surfaces stat error instead of silently succeeding.
	notADir := filepath.Join(dir, "file-parent")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSigner(privPath, filepath.Join(notADir, "audit.pub")); err == nil || !strings.Contains(err.Error(), "stat audit public key") {
		t.Fatalf("expected stat audit public key error, got: %v", err)
	}

	// Read-only pubPath directory surfaces write error when reconstructing missing audit.pub.
	if os.Geteuid() != 0 {
		roDir := filepath.Join(dir, "ro-pub")
		if err := os.MkdirAll(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
		if _, err := LoadOrCreateSigner(privPath, filepath.Join(roDir, "audit.pub")); err == nil || !strings.Contains(err.Error(), "write audit public key") {
			t.Fatalf("expected write audit public key error, got: %v", err)
		}
	}
}
