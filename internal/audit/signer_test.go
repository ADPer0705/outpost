package audit

import (
	"crypto/ed25519"
	"crypto/rand"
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
		t.Fatalf(
			"expected 0600 private key perms, got %v (err=%v)",
			info.Mode().Perm(),
			err,
		)
	}

	l, err := NewSignedLogger(logPath, signer)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	for i := range 3 {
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

	// Re-open logger across simulated daemon restart and append entry #4.
	signer2, err := LoadOrCreateSigner(privPath, pubPath)
	if err != nil {
		t.Fatalf("reload signer: %v", err)
	}
	l2, err := NewSignedLogger(logPath, signer2)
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

	// Flip 1 character in line 2 -> VerifyChain must pinpoint line 2 / seq=2.
	raw, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	lines[1] = strings.Replace(lines[1], `"ALLOW"`, `"DENY!"`, 1)
	_ = os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600)

	if _, err := VerifyChain(logPath, pub); err == nil ||
		!strings.Contains(err.Error(), "seq=2") {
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
	for i := range b.N {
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

	// Pre-populate stale fixed .tmp file to ensure LoadOrCreateSigner uses
	// unique CreateTemp files cleanly.
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		t.Fatal(err)
	}
	staleTmp := privPath + ".tmp"
	if err := os.WriteFile(staleTmp, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 4 {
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
		t.Fatalf(
			"expected 0600 perms on %s, got %v (err=%v)",
			privPath,
			privInfo.Mode().Perm(),
			err,
		)
	}
	pubInfo, err := os.Stat(pubPath)
	if err != nil || pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf(
			"expected 0644 perms on %s, got %v (err=%v)",
			pubPath,
			pubInfo.Mode().Perm(),
			err,
		)
	}
	entries, err := os.ReadDir(filepath.Dir(privPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "audit.key" &&
			e.Name() != "audit.pub" &&
			e.Name() != "audit.key.tmp" {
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

	// Non-directory parent on pubPath surfaces stat error.
	notADir := filepath.Join(dir, "file-parent")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badPub := filepath.Join(notADir, "audit.pub")
	if _, err := LoadOrCreateSigner(privPath, badPub); err == nil ||
		!strings.Contains(err.Error(), "stat audit public key") {
		t.Fatalf("expected stat audit public key error, got: %v", err)
	}

	// Read-only pubPath dir surfaces write error when reconstructing audit.pub.
	if os.Geteuid() != 0 {
		roDir := filepath.Join(dir, "ro-pub")
		if err := os.MkdirAll(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
		roPub := filepath.Join(roDir, "audit.pub")
		if _, err := LoadOrCreateSigner(privPath, roPub); err == nil ||
			!strings.Contains(err.Error(), "write audit public key") {
			t.Fatalf("expected write audit public key error, got: %v", err)
		}
	}
}

func TestLoadOrCreateSignerHardeningAndRawKeys(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")

	// Reject directory at privPath.
	dirPriv := filepath.Join(dir, "dir.key")
	if err := os.MkdirAll(dirPriv, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSigner(dirPriv, ""); err == nil ||
		!strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected not a regular file error, got: %v", err)
	}

	// Reject insecure 0644 permissions on private key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		badPerms := filepath.Join(dir, "open.key")
		if err := os.WriteFile(badPerms, priv, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateSigner(badPerms, ""); err == nil ||
			!strings.Contains(err.Error(), "insecure permissions") {
			t.Fatalf("expected insecure permissions error, got: %v", err)
		}
	}

	// Raw 64-byte private key + raw 32-byte public key load cleanly.
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := LoadOrCreateSigner(privPath, pubPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSigner raw keys: %v", err)
	}
	if len(s.publicKey()) != ed25519.PublicKeySize {
		t.Fatalf("unexpected public key length %d", len(s.publicKey()))
	}

	// Reject mismatched public key.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, otherPub, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSigner(privPath, pubPath); err == nil ||
		!strings.Contains(err.Error(), "does not match private key") {
		t.Fatalf("expected key mismatch error, got: %v", err)
	}
}

func TestVerifyChainErrorModes(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")
	logPath := filepath.Join(dir, "audit.jsonl")

	signer, err := LoadOrCreateSigner(privPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid public key length fails immediately.
	if _, err := VerifyChain(logPath, ed25519.PublicKey{1, 2, 3}); err == nil {
		t.Fatal("expected error for short public key")
	}

	// Empty log file returns (0, nil).
	emptyLog := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(emptyLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := VerifyChain(emptyLog, pub); err != nil || n != 0 {
		t.Fatalf("VerifyChain(empty) = (%d, %v), want (0, nil)", n, err)
	}

	l, err := NewSignedLogger(logPath, signer)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		l.Record(Event{
			Timestamp: time.Now().UTC(),
			TraceID:   "tr",
			ClientID:  "c1",
			Method:    "tools/call",
			Upstream:  "fs",
			Tool:      "read_file",
			Verdict:   "ALLOW",
		})
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	// Sequence break when line 1 is deleted.
	seqBreakLog := filepath.Join(dir, "seq-break.jsonl")
	if err := os.WriteFile(seqBreakLog, []byte(lines[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(seqBreakLog, pub); err == nil ||
		!strings.Contains(err.Error(), "sequence break") {
		t.Fatalf("expected sequence break error, got: %v", err)
	}

	// prev_hash mismatch on line 2 when line 1's hash is altered via re-signing
	// a different event for line 1.
	otherLog := filepath.Join(dir, "other.jsonl")
	lOther, err := NewSignedLogger(otherLog, signer)
	if err != nil {
		t.Fatal(err)
	}
	lOther.Record(Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "different",
		ClientID:  "c1",
		Method:    "tools/call",
		Upstream:  "fs",
		Tool:      "read_file",
		Verdict:   "DENY",
	})
	if err := lOther.Close(); err != nil {
		t.Fatal(err)
	}
	otherRaw, err := os.ReadFile(otherLog)
	if err != nil {
		t.Fatal(err)
	}
	mixedLog := filepath.Join(dir, "mixed.jsonl")
	mixed := strings.TrimSpace(string(otherRaw)) + "\n" + lines[1] + "\n"
	if err := os.WriteFile(mixedLog, []byte(mixed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(mixedLog, pub); err == nil ||
		!strings.Contains(err.Error(), "prev_hash mismatch") {
		t.Fatalf("expected prev_hash mismatch error, got: %v", err)
	}

	// Wrong public key fails signature verification.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(logPath, otherPub); err == nil ||
		!strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("expected signature verification error, got: %v", err)
	}
}
