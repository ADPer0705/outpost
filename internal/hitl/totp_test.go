package hitl

import (
	"encoding/base32"
	"strings"
	"sync"
	"testing"
	"time"
)

// === TOTP & Replay Verifier Tests ============================================

func TestTOTP_RFC6238VectorsValidationAndURI(t *testing.T) {
	// Official RFC 6238 Appendix B SHA-1 test secret: "12345678901234567890".
	rfcSecret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(
		[]byte("12345678901234567890"),
	)
	vectors := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tc := range vectors {
		got, err := ComputeCode(rfcSecret, time.Unix(tc.unix, 0))
		if err != nil || got != tc.want {
			t.Fatalf(
				"RFC 6238 vector unix=%d: got %q err=%v, want %q",
				tc.unix,
				got,
				err,
				tc.want,
			)
		}
	}

	// Empty, whitespace, and padding-only secrets must be rejected.
	for _, bad := range []string{"", "   ", "====", "not-base32!"} {
		if _, err := ComputeCode(bad, time.Unix(1_700_000_000, 0)); err == nil {
			t.Fatalf("ComputeCode(%q) should fail", bad)
		}
		v := NewTOTPVerifier()
		if err := v.Verify(bad, "123456", time.Unix(1_700_000_000, 0)); err == nil {
			t.Fatalf("Verify(%q) should fail", bad)
		}
	}

	// Negative timestamp rejected.
	if _, err := ComputeCode(rfcSecret, time.Unix(-1, 0)); err == nil {
		t.Fatal("expected negative timestamp rejected in ComputeCode")
	}
	if err := NewTOTPVerifier().Verify(
		rfcSecret, "123456", time.Unix(-1, 0),
	); err == nil {
		t.Fatal("expected negative timestamp rejected in Verify")
	}

	// Non-digit and wrong-length codes rejected.
	for _, badCode := range []string{"", "12345", "1234567", "12345a", "abcdef"} {
		err := NewTOTPVerifier().Verify(rfcSecret, badCode, time.Unix(1_700_000_000, 0))
		if err == nil {
			t.Fatalf("Verify(code=%q) should fail", badCode)
		}
	}

	// +-1 step skew accepted, +-2 step rejected, replay blocked, pruning works.
	v := &ReplayProtectedVerifier{} // zero-value safe
	t0 := time.Unix(1_700_000_010, 0)
	prevCode, _ := ComputeCode(rfcSecret, t0.Add(-30*time.Second))
	nextCode, _ := ComputeCode(rfcSecret, t0.Add(30*time.Second))
	tooOldCode, _ := ComputeCode(rfcSecret, t0.Add(-60*time.Second))
	tooNewCode, _ := ComputeCode(rfcSecret, t0.Add(60*time.Second))

	if err := v.Verify(rfcSecret, prevCode, t0); err != nil {
		t.Fatalf("expected -1 step skew accepted, got %v", err)
	}
	if err := v.Verify(rfcSecret, prevCode, t0); err == nil {
		t.Fatal("expected replay of -1 step code rejected")
	}
	if err := v.Verify(rfcSecret, nextCode, t0); err != nil {
		t.Fatalf("expected +1 step skew accepted, got %v", err)
	}
	if err := v.Verify(rfcSecret, tooOldCode, t0); err == nil {
		t.Fatal("expected -2 step code rejected")
	}
	if err := v.Verify(rfcSecret, tooNewCode, t0); err == nil {
		t.Fatal("expected +2 step code rejected")
	}

	// Verify replay map prunes stale steps older than curStep-5.
	later := t0.Add(10 * 30 * time.Second)
	laterCode, _ := ComputeCode(rfcSecret, later)
	if err := v.Verify(rfcSecret, laterCode, later); err != nil {
		t.Fatalf("later Verify failed: %v", err)
	}
	v.mu.Lock()
	usedLen := len(v.used)
	v.mu.Unlock()
	if usedLen != 1 {
		t.Fatalf("expected old replay entries pruned leaving 1, got %d", usedLen)
	}

	// Nil verifier safety.
	var nilV *ReplayProtectedVerifier
	if err := nilV.Verify(rfcSecret, laterCode, later); err == nil {
		t.Fatal("expected error from nil ReplayProtectedVerifier")
	}

	// FormatOTPAuthURI escaping and default account.
	uriDefault := FormatOTPAuthURI("JBSWY3DPEHPK3PXP", "")
	wantURI := "otpauth://totp/Outpost:admin" +
		"?secret=JBSWY3DPEHPK3PXP&issuer=Outpost&algorithm=SHA1&digits=6&period=30"
	if uriDefault != wantURI {
		t.Fatalf("unexpected default URI: %q", uriDefault)
	}
	uriEscaped := FormatOTPAuthURI("ABC&foo=1", "alice@corp + 1")
	if !strings.Contains(uriEscaped, "Outpost:alice@corp%20+%201?") ||
		!strings.Contains(uriEscaped, "secret=ABC%26foo%3D1&") {
		t.Fatalf("expected escaped account/secret in URI, got %q", uriEscaped)
	}
}

func TestTOTP_ConcurrentReplayRace(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	code, err := ComputeCode(sec, now)
	if err != nil {
		t.Fatalf("ComputeCode: %v", err)
	}

	v := NewTOTPVerifier()
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- v.Verify(sec, code, now)
		}()
	}
	wg.Wait()
	close(errs)

	var okCount, errCount int
	for e := range errs {
		if e == nil {
			okCount++
		} else {
			errCount++
		}
	}
	if okCount != 1 || errCount != workers-1 {
		t.Fatalf(
			"expected exactly 1 Verify success under race, got ok=%d err=%d",
			okCount,
			errCount,
		)
	}
}
