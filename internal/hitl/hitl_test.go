package hitl

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func openTestVault(t *testing.T) *secrets.Vault {
	t.Helper()
	dir := t.TempDir()
	kp := filepath.Join(dir, "master.key")
	vp := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(kp); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	vault, err := secrets.OpenVault(kp, vp)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	return vault
}

func waitForPendingCount(t *testing.T, gate *Gate, n int) []control.PendingApprovalView {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		list := gate.List()
		if len(list) == n {
			return list
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d pending approvals (got %d)", n, len(gate.List()))
	return nil
}

func TestHITLYieldResumeAndTOTPReplayProtection(t *testing.T) {
	vault := openTestVault(t)
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if err := vault.Set(VaultTOTPKey, secret); err != nil {
		t.Fatalf("Set TOTP: %v", err)
	}

	now := time.Unix(1_700_000_000, 0)
	cfg := &config.Config{
		Security: config.SecurityConfig{
			HITL: config.HITLConfig{
				Timeout:                   "5s",
				RequireTOTPForDestructive: true,
			},
		},
	}
	gate := NewGate(func() *config.Config { return cfg }, vault, nil, nil)
	gate.now = func() time.Time { return now }

	call := &core.CallContext{
		TraceID: "tr1", ClientID: "c1", SessionID: "s1",
		Method: "tools/call", UpstreamName: "gh", ToolName: "delete_repo",
		CompiledTier: core.Tier3Destructive,
		Arguments:    json.RawMessage(`{"repo":"acme/prod"}`),
	}

	resCh := make(chan core.Decision, 1)
	go func() {
		resCh <- gate.WaitApproval(context.Background(), call, "destructive call", true)
	}()

	list := waitForPendingCount(t, gate, 1)
	id := list[0].ID

	// 1. Missing/bad OTP rejected without resolving pending request
	if err := gate.Decide(id, true, "000000", ""); err == nil {
		t.Fatal("expected invalid TOTP rejected")
	}

	// 2. Valid OTP approves and unblocks WaitApproval
	code, err := ComputeCode(secret, now)
	if err != nil {
		t.Fatalf("ComputeCode: %v", err)
	}
	if err := gate.Decide(id, true, code, ""); err != nil {
		t.Fatalf("expected valid TOTP Decide to succeed, got %v", err)
	}

	dec := <-resCh
	if dec.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow after TOTP approval, got %+v", dec)
	}

	// 3. Replaying the same TOTP code in the same window fails!
	if err := gate.verifier.Verify(secret, code, now); err == nil {
		t.Fatal("expected TOTP replay to be rejected")
	}
}

func TestGate_LifecycleScrubAuditNotifyAndLimits(t *testing.T) {
	t.Run("scrub_truncate_audit_notify_and_deny_without_otp", func(t *testing.T) {
		auditLog, err := audit.NewSignedLogger("", "", nil)
		if err != nil {
			t.Fatalf("NewSignedLogger: %v", err)
		}
		defer auditLog.Close()
		_, subCh, unsub := auditLog.Subscribe(10)
		defer unsub()

		notifyCh := make(chan control.PendingApprovalView, 1)
		cfg := &config.Config{
			Security: config.SecurityConfig{
				HITL: config.HITLConfig{
					Timeout:                   "5s",
					NotifyDesktop:             true,
					RequireTOTPForDestructive: true,
				},
			},
		}
		scrubber := func(s string) string {
			return strings.ReplaceAll(s, "SECRET_VAL", "[REDACTED:SECRET]")
		}

		gate := NewGate(func() *config.Config { return cfg }, nil, auditLog, scrubber)
		gate.notifyFn = func(v control.PendingApprovalView) {
			notifyCh <- v
		}

		// Craft multi-byte UTF-8 args exceeding 1024 bytes so truncation hits mid-rune without UTF-8 helper.
		longArgs := strings.Repeat("a", 1023) + "éééSECRET_VAL"
		call := &core.CallContext{
			TraceID: "tr-scrub", ClientID: "c1", SessionID: "s1",
			Method: "tools/call", UpstreamName: "shell", ToolName: "exec",
			CompiledTier: core.Tier3Destructive,
			Arguments:    json.RawMessage(longArgs),
		}

		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gate.WaitApproval(context.Background(), call, "contains SECRET_VAL here", true)
		}()

		view := waitForPendingCount(t, gate, 1)[0]
		if !utf8.ValidString(view.RedactedArgs) || !strings.HasSuffix(view.RedactedArgs, "...") {
			t.Fatalf("expected valid UTF-8 truncated RedactedArgs, got len=%d valid=%v", len(view.RedactedArgs), utf8.ValidString(view.RedactedArgs))
		}
		if strings.Contains(view.Reason, "SECRET_VAL") || !strings.Contains(view.Reason, "[REDACTED:SECRET]") {
			t.Fatalf("expected scrubbed reason, got %q", view.Reason)
		}

		select {
		case nv := <-notifyCh:
			if nv.ID != view.ID || strings.Contains(nv.Reason, "SECRET_VAL") {
				t.Fatalf("unexpected desktop notify view: %+v", nv)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for notifyFn")
		}

		select {
		case ev := <-subCh:
			if ev.Verdict != "SUSPEND" || strings.Contains(ev.Reason, "SECRET_VAL") {
				t.Fatalf("unexpected SUSPEND audit event: %+v", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for SUSPEND audit event")
		}

		// Denying must succeed without OTP even when RequiresOTP is true and vault is nil.
		if err := gate.Decide(view.ID, false, "", "too dangerous"); err != nil {
			t.Fatalf("Decide(deny) failed: %v", err)
		}
		dec := <-resCh
		if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeHITLRejected || !strings.Contains(dec.Reason, "too dangerous") {
			t.Fatalf("unexpected deny decision: %+v", dec)
		}
	})

	t.Run("timeout_cancel_list_sorting_and_set_vault", func(t *testing.T) {
		// Timeout path
		cfgTimeout := &config.Config{Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "20ms"}}}
		gTimeout := NewGate(func() *config.Config { return cfgTimeout }, nil, nil, nil)
		dec := gTimeout.WaitApproval(context.Background(), &core.CallContext{UpstreamName: "u", ToolName: "t"}, "wait", false)
		if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeHITLRejected || !strings.Contains(dec.Reason, "timed out") {
			t.Fatalf("expected timeout deny, got %+v", dec)
		}

		// Context cancel path
		cfgLong := &config.Config{Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "5s"}}}
		gCancel := NewGate(func() *config.Config { return cfgLong }, nil, nil, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		decC := gCancel.WaitApproval(ctx, &core.CallContext{UpstreamName: "u", ToolName: "t"}, "wait", false)
		if decC.Action != core.ActionDeny || decC.Code != core.ErrCodeHITLRejected || !strings.Contains(decC.Reason, "disconnected") {
			t.Fatalf("expected cancel deny, got %+v", decC)
		}

		// Deterministic List() tie-breaking by ID when CreatedAt is equal
		fixedNow := time.Unix(1_700_000_000, 0).UTC()
		gSort := NewGate(func() *config.Config { return cfgLong }, nil, nil, nil)
		gSort.now = func() time.Time { return fixedNow }
		gSort.pending["apr_b"] = &pendingEntry{view: control.PendingApprovalView{ID: "apr_b", CreatedAt: fixedNow}}
		gSort.pending["apr_a"] = &pendingEntry{view: control.PendingApprovalView{ID: "apr_a", CreatedAt: fixedNow}}
		gSort.pending["apr_done"] = &pendingEntry{view: control.PendingApprovalView{ID: "apr_done", CreatedAt: fixedNow}, resolved: true}
		listed := gSort.List()
		if len(listed) != 2 || listed[0].ID != "apr_a" || listed[1].ID != "apr_b" {
			t.Fatalf("unexpected sorted List(): %+v", listed)
		}

		// SetVault reload supplies TOTP secret after startup
		vault := openTestVault(t)
		sec, _ := GenerateTOTPSecret()
		_ = vault.Set(VaultTOTPKey, sec)
		cfgOTP := &config.Config{Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "5s", RequireTOTPForDestructive: true}}}
		gReload := NewGate(func() *config.Config { return cfgOTP }, nil, nil, nil)
		gReload.now = func() time.Time { return fixedNow }
		gReload.SetVault(vault)

		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gReload.WaitApproval(context.Background(), &core.CallContext{UpstreamName: "u", ToolName: "t"}, "op", true)
		}()
		id := waitForPendingCount(t, gReload, 1)[0].ID
		code, _ := ComputeCode(sec, fixedNow)
		if err := gReload.Decide(id, true, code, ""); err != nil {
			t.Fatalf("Decide after SetVault failed: %v", err)
		}
		if dec := <-resCh; dec.Action != core.ActionAllow {
			t.Fatalf("expected ActionAllow, got %+v", dec)
		}
	})

	t.Run("pending_cap_and_nil_zero_value_guards", func(t *testing.T) {
		var nilGate *Gate
		nilGate.SetVault(nil)
		if nilGate.List() != nil {
			t.Fatal("expected nil List on nil Gate")
		}
		if err := nilGate.Decide("apr_1", true, "", ""); err == nil {
			t.Fatal("expected error from nil Gate.Decide")
		}
		if dec := nilGate.WaitApproval(context.Background(), &core.CallContext{}, "r", false); dec.Action != core.ActionDeny {
			t.Fatalf("expected deny from nil Gate.WaitApproval, got %+v", dec)
		}

		zeroGate := &Gate{}
		if dec := zeroGate.WaitApproval(nil, nil, "r", false); dec.Action != core.ActionDeny {
			t.Fatalf("expected deny for nil CallContext, got %+v", dec)
		}
		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()
		if dec := zeroGate.WaitApproval(preCanceled, &core.CallContext{UpstreamName: "u", ToolName: "t"}, "r", false); dec.Action != core.ActionDeny {
			t.Fatalf("expected deny on zero Gate with cancelled ctx, got %+v", dec)
		}

		// Cap pending approvals at maxPendingApprovals
		capGate := NewGate(nil, nil, nil, nil)
		for i := 0; i < maxPendingApprovals; i++ {
			capGate.pending[fmt.Sprintf("apr_%03d", i)] = &pendingEntry{}
		}
		decCap := capGate.WaitApproval(context.Background(), &core.CallContext{UpstreamName: "u", ToolName: "t"}, "r", false)
		if decCap.Action != core.ActionDeny || !strings.Contains(decCap.Reason, "too many pending") {
			t.Fatalf("expected cap deny, got %+v", decCap)
		}
	})
}

func TestGate_DecideTimeoutAndDoubleDecideRace(t *testing.T) {
	// Race Decide against WaitApproval timeout across iterations and assert zero split-brain:
	// if Decide returns nil, WaitApproval must return ActionAllow; if Decide returns error,
	// WaitApproval must return ActionDeny.
	cfg := &config.Config{Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "2ms"}}}
	gate := NewGate(func() *config.Config { return cfg }, nil, nil, nil)

	for i := 0; i < 40; i++ {
		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gate.WaitApproval(context.Background(), &core.CallContext{UpstreamName: "u", ToolName: "t"}, "race", false)
		}()

		var id string
		for j := 0; j < 200; j++ {
			if list := gate.List(); len(list) == 1 {
				id = list[0].ID
				break
			}
			time.Sleep(50 * time.Microsecond)
		}

		var decideErr error
		if id != "" {
			decideErr = gate.Decide(id, true, "", "")
		} else {
			decideErr = fmt.Errorf("already timed out")
		}
		dec := <-resCh

		if decideErr == nil && dec.Action != core.ActionAllow {
			t.Fatalf("iter %d split-brain: Decide succeeded but WaitApproval returned %+v", i, dec)
		}
		if decideErr != nil && dec.Action != core.ActionDeny {
			t.Fatalf("iter %d split-brain: Decide failed (%v) but WaitApproval returned %+v", i, decideErr, dec)
		}
	}

	// Double Decide on the same approval ID: exactly one succeeds.
	cfgLong := &config.Config{Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "5s"}}}
	g2 := NewGate(func() *config.Config { return cfgLong }, nil, nil, nil)
	done := make(chan core.Decision, 1)
	go func() {
		done <- g2.WaitApproval(context.Background(), &core.CallContext{UpstreamName: "u", ToolName: "t"}, "double", false)
	}()
	id := waitForPendingCount(t, g2, 1)[0].ID

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- g2.Decide(id, true, "", "")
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
	if okCount != 1 || errCount != 1 {
		t.Fatalf("expected exactly 1 success and 1 error on double Decide, got ok=%d err=%d", okCount, errCount)
	}
	if dec := <-done; dec.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow, got %+v", dec)
	}
}

func TestTOTP_RFC6238VectorsValidationAndURI(t *testing.T) {
	// Official RFC 6238 Appendix B SHA-1 test secret: "12345678901234567890"
	rfcSecret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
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
			t.Fatalf("RFC 6238 vector unix=%d: got %q err=%v, want %q", tc.unix, got, err, tc.want)
		}
	}

	// Empty / whitespace / padding-only secrets must be rejected.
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
	if err := NewTOTPVerifier().Verify(rfcSecret, "123456", time.Unix(-1, 0)); err == nil {
		t.Fatal("expected negative timestamp rejected in Verify")
	}

	// Non-digit and wrong-length codes rejected.
	for _, badCode := range []string{"", "12345", "1234567", "12345a", "abcdef"} {
		if err := NewTOTPVerifier().Verify(rfcSecret, badCode, time.Unix(1_700_000_000, 0)); err == nil {
			t.Fatalf("Verify(code=%q) should fail", badCode)
		}
	}

	// +-1 step skew accepted, +-2 step rejected, replay rejected, and pruning works.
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
		t.Fatalf("expected old replay entries pruned leaving 1 entry, got %d", usedLen)
	}

	// Nil verifier safety.
	var nilV *ReplayProtectedVerifier
	if err := nilV.Verify(rfcSecret, laterCode, later); err == nil {
		t.Fatal("expected error from nil ReplayProtectedVerifier")
	}

	// FormatOTPAuthURI escaping and default account.
	uriDefault := FormatOTPAuthURI("JBSWY3DPEHPK3PXP", "")
	if uriDefault != "otpauth://totp/Outpost:admin?secret=JBSWY3DPEHPK3PXP&issuer=Outpost&algorithm=SHA1&digits=6&period=30" {
		t.Fatalf("unexpected default URI: %q", uriDefault)
	}
	uriEscaped := FormatOTPAuthURI("ABC&foo=1", "alice@corp + 1")
	if !strings.Contains(uriEscaped, "Outpost:alice@corp%20+%201?") || !strings.Contains(uriEscaped, "secret=ABC%26foo%3D1&") {
		t.Fatalf("expected escaped account/secret in URI, got %q", uriEscaped)
	}
}
