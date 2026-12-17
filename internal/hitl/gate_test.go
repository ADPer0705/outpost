package hitl

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// === Test Helpers ============================================================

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

func waitForPendingCount(
	t *testing.T,
	gate *Gate,
	n int,
) []control.PendingApprovalView {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		list := gate.List()
		if len(list) == n {
			return list
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf(
		"timed out waiting for %d pending approvals (got %d)",
		n,
		len(gate.List()),
	)
	return nil
}

// === Gate Lifecycle & Security Tests =========================================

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
		TraceID:      "tr1",
		ClientID:     "c1",
		SessionID:    "s1",
		Method:       "tools/call",
		UpstreamName: "gh",
		ToolName:     "delete_repo",
		CompiledTier: core.Tier3Destructive,
		Arguments:    json.RawMessage(`{"repo":"acme/prod"}`),
	}

	resCh := make(chan core.Decision, 1)
	go func() {
		resCh <- gate.WaitApproval(
			context.Background(),
			call,
			"destructive call",
			true,
		)
	}()

	list := waitForPendingCount(t, gate, 1)
	id := list[0].ID

	// 1. Missing/bad OTP rejected without resolving pending request.
	if err := gate.Decide(id, true, "000000", ""); err == nil {
		t.Fatal("expected invalid TOTP rejected")
	}

	// 2. Valid OTP approves and unblocks WaitApproval.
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

	// 3. Replaying the same TOTP code in the same window fails.
	if err := gate.verifier.Verify(secret, code, now); err == nil {
		t.Fatal("expected TOTP replay to be rejected")
	}
}

func TestGate_LifecycleScrubAuditNotifyAndLimits(t *testing.T) {
	t.Run("scrub_truncate_audit_notify_and_deny_without_otp", func(t *testing.T) {
		auditLog, err := audit.NewSignedLogger("", nil)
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

		// Exceed 1024 bytes mid-rune to verify UTF-8 boundary truncation.
		longArgs := strings.Repeat("a", 1023) + "éééSECRET_VAL"
		call := &core.CallContext{
			TraceID:      "tr-scrub",
			ClientID:     "c1",
			SessionID:    "s1",
			Method:       "tools/call",
			UpstreamName: "shell",
			ToolName:     "exec",
			CompiledTier: core.Tier3Destructive,
			Arguments:    json.RawMessage(longArgs),
		}

		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gate.WaitApproval(
				context.Background(),
				call,
				"contains SECRET_VAL here",
				true,
			)
		}()

		view := waitForPendingCount(t, gate, 1)[0]
		if !utf8.ValidString(view.RedactedArgs) ||
			!strings.HasSuffix(view.RedactedArgs, "...") {
			t.Fatalf(
				"expected valid UTF-8 truncated RedactedArgs, len=%d valid=%v",
				len(view.RedactedArgs),
				utf8.ValidString(view.RedactedArgs),
			)
		}
		if strings.Contains(view.Reason, "SECRET_VAL") ||
			!strings.Contains(view.Reason, "[REDACTED:SECRET]") {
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

		// Denying must succeed without OTP and scrub operator reason.
		if err := gate.Decide(
			view.ID,
			false,
			"",
			"too SECRET_VAL dangerous\x1b[31m",
		); err != nil {
			t.Fatalf("Decide(deny) failed: %v", err)
		}
		dec := <-resCh
		if dec.Action != core.ActionDeny ||
			dec.Code != core.ErrCodeHITLRejected ||
			strings.Contains(dec.Reason, "SECRET_VAL") ||
			strings.Contains(dec.Reason, "\x1b") ||
			!strings.Contains(dec.Reason, "[REDACTED:SECRET]") {
			t.Fatalf("unexpected scrubbed deny decision: %+v", dec)
		}

		select {
		case ev := <-subCh:
			if ev.Method != "control/hitl/deny" ||
				strings.Contains(ev.Reason, "SECRET_VAL") ||
				strings.Contains(ev.Reason, "\x1b") {
				t.Fatalf("unexpected scrubbed deny audit event: %+v", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for deny audit event")
		}
	})

	t.Run("timeout_cancel_list_sorting_and_set_vault", func(t *testing.T) {
		cfgTimeout := &config.Config{
			Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "20ms"}},
		}
		gTimeout := NewGate(func() *config.Config { return cfgTimeout }, nil, nil, nil)
		dec := gTimeout.WaitApproval(
			context.Background(),
			&core.CallContext{UpstreamName: "u", ToolName: "t"},
			"wait",
			false,
		)
		if dec.Action != core.ActionDeny ||
			dec.Code != core.ErrCodeHITLRejected ||
			!strings.Contains(dec.Reason, "timed out") {
			t.Fatalf("expected timeout deny, got %+v", dec)
		}

		// Cancelled ctx skips pending registration, audit log, and notify.
		auditLog, err := audit.NewSignedLogger("", nil)
		if err != nil {
			t.Fatalf("NewSignedLogger: %v", err)
		}
		defer auditLog.Close()
		_, subCh, unsub := auditLog.Subscribe(5)
		defer unsub()

		var notified atomic.Bool
		cfgLong := &config.Config{
			Security: config.SecurityConfig{
				HITL: config.HITLConfig{Timeout: "5s", NotifyDesktop: true},
			},
		}
		gCancel := NewGate(func() *config.Config { return cfgLong }, nil, auditLog, nil)
		gCancel.notifyFn = func(control.PendingApprovalView) { notified.Store(true) }

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		decC := gCancel.WaitApproval(
			ctx,
			&core.CallContext{UpstreamName: "u", ToolName: "t"},
			"wait",
			false,
		)
		if decC.Action != core.ActionDeny ||
			decC.Code != core.ErrCodeHITLRejected ||
			!strings.Contains(decC.Reason, "disconnected") {
			t.Fatalf("expected cancel deny, got %+v", decC)
		}
		if notified.Load() || len(gCancel.List()) != 0 {
			t.Fatal("pre-cancelled ctx must not register pending or notify")
		}
		select {
		case ev := <-subCh:
			t.Fatalf("pre-cancelled ctx emitted unexpected audit event: %+v", ev)
		default:
		}

		// List() filters expired/resolved entries and sorts tie-breaks by ID.
		fixedNow := time.Unix(1_700_000_000, 0).UTC()
		gSort := NewGate(func() *config.Config { return cfgLong }, nil, nil, nil)
		gSort.now = func() time.Time { return fixedNow }
		gSort.pending["apr_b"] = &pendingEntry{
			view: control.PendingApprovalView{
				ID:        "apr_b",
				CreatedAt: fixedNow,
				ExpiresAt: fixedNow.Add(time.Minute),
			},
		}
		gSort.pending["apr_a"] = &pendingEntry{
			view: control.PendingApprovalView{
				ID:        "apr_a",
				CreatedAt: fixedNow,
				ExpiresAt: fixedNow.Add(time.Minute),
			},
		}
		gSort.pending["apr_expired"] = &pendingEntry{
			view: control.PendingApprovalView{
				ID:        "apr_expired",
				CreatedAt: fixedNow.Add(-2 * time.Minute),
				ExpiresAt: fixedNow.Add(-time.Second),
			},
		}
		gSort.pending["apr_done"] = &pendingEntry{
			view:     control.PendingApprovalView{ID: "apr_done", CreatedAt: fixedNow},
			resolved: true,
		}
		listed := gSort.List()
		if len(listed) != 2 || listed[0].ID != "apr_a" || listed[1].ID != "apr_b" {
			t.Fatalf("unexpected filtered/sorted List(): %+v", listed)
		}

		// SetVault reload supplies TOTP secret after startup.
		vault := openTestVault(t)
		sec, _ := GenerateTOTPSecret()
		_ = vault.Set(VaultTOTPKey, sec)
		cfgOTP := &config.Config{
			Security: config.SecurityConfig{
				HITL: config.HITLConfig{
					Timeout:                   "5s",
					RequireTOTPForDestructive: true,
				},
			},
		}
		gReload := NewGate(func() *config.Config { return cfgOTP }, nil, nil, nil)
		gReload.now = func() time.Time { return fixedNow }
		gReload.SetVault(vault)

		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gReload.WaitApproval(
				context.Background(),
				&core.CallContext{UpstreamName: "u", ToolName: "t"},
				"op",
				true,
			)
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

	t.Run("decide_expiry_wakes_waitapproval_without_deadlock", func(t *testing.T) {
		var clockUnix atomic.Int64
		clockUnix.Store(1_700_000_000)

		cfg := &config.Config{
			Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "5s"}},
		}
		gate := NewGate(func() *config.Config { return cfg }, nil, nil, nil)
		gate.now = func() time.Time { return time.Unix(clockUnix.Load(), 0).UTC() }

		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gate.WaitApproval(
				context.Background(),
				&core.CallContext{UpstreamName: "u", ToolName: "t"},
				"wait",
				false,
			)
		}()

		id := waitForPendingCount(t, gate, 1)[0].ID

		// Advance clock past ExpiresAt before the 5s real timer fires.
		clockUnix.Add(10)
		err := gate.Decide(id, true, "", "")
		if err == nil || !strings.Contains(err.Error(), "has expired") {
			t.Fatalf("expected expiry error from Decide, got %v", err)
		}

		select {
		case dec := <-resCh:
			if dec.Action != core.ActionDeny ||
				dec.Code != core.ErrCodeHITLRejected ||
				!strings.Contains(dec.Reason, "timed out") {
				t.Fatalf("unexpected WaitApproval decision on Decide expiry: %+v", dec)
			}
		case <-time.After(time.Second):
			t.Fatal("WaitApproval deadlocked when Decide expired entry")
		}
	})

	t.Run("pending_cap_validation_and_nil_zero_value_guards", func(t *testing.T) {
		var nilGate *Gate
		nilGate.SetVault(nil)
		if nilGate.List() != nil {
			t.Fatal("expected nil List on nil Gate")
		}
		if err := nilGate.Decide("apr_1", true, "", ""); err == nil {
			t.Fatal("expected error from nil Gate.Decide")
		}
		if dec := nilGate.WaitApproval(
			context.Background(),
			&core.CallContext{},
			"r",
			false,
		); dec.Action != core.ActionDeny {
			t.Fatalf("expected deny from nil Gate.WaitApproval, got %+v", dec)
		}

		zeroGate := &Gate{}
		if err := zeroGate.Decide("   ", true, "", ""); err == nil ||
			!strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("expected blank approval id rejected, got %v", err)
		}
		if dec := zeroGate.WaitApproval(nil, nil, "r", false); dec.Action != core.ActionDeny {
			t.Fatalf("expected deny for nil CallContext, got %+v", dec)
		}
		preCanceled, cancel := context.WithCancel(context.Background())
		cancel()
		if dec := zeroGate.WaitApproval(
			preCanceled,
			&core.CallContext{UpstreamName: "u", ToolName: "t"},
			"r",
			false,
		); dec.Action != core.ActionDeny {
			t.Fatalf("expected deny on zero Gate with cancelled ctx, got %+v", dec)
		}

		if got := truncateUTF8("abc", 0); got != "" {
			t.Fatalf("truncateUTF8(0) = %q, want empty", got)
		}
		emoji := "a🚀b"
		if got := truncateUTF8(emoji, 3); got != "a..." || !utf8.ValidString(got) {
			t.Fatalf("truncateUTF8 split multi-byte rune: %q", got)
		}

		// Cap pending approvals at maxPendingApprovals.
		capGate := NewGate(nil, nil, nil, nil)
		for i := 0; i < maxPendingApprovals; i++ {
			capGate.pending[fmt.Sprintf("apr_%03d", i)] = &pendingEntry{}
		}
		decCap := capGate.WaitApproval(
			context.Background(),
			&core.CallContext{UpstreamName: "u", ToolName: "t"},
			"r",
			false,
		)
		if decCap.Action != core.ActionDeny ||
			!strings.Contains(decCap.Reason, "too many pending") {
			t.Fatalf("expected cap deny, got %+v", decCap)
		}
	})
}

func TestGate_DecideTimeoutAndDoubleDecideRace(t *testing.T) {
	// Race Decide against WaitApproval timeout and assert zero split-brain:
	// nil Decide must yield ActionAllow; errored Decide must yield ActionDeny.
	cfg := &config.Config{
		Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "2ms"}},
	}
	gate := NewGate(func() *config.Config { return cfg }, nil, nil, nil)

	for i := 0; i < 40; i++ {
		resCh := make(chan core.Decision, 1)
		go func() {
			resCh <- gate.WaitApproval(
				context.Background(),
				&core.CallContext{UpstreamName: "u", ToolName: "t"},
				"race",
				false,
			)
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
			t.Fatalf(
				"iter %d split-brain: Decide ok but WaitApproval returned %+v",
				i,
				dec,
			)
		}
		if decideErr != nil && dec.Action != core.ActionDeny {
			t.Fatalf(
				"iter %d split-brain: Decide failed (%v) but WaitApproval got %+v",
				i,
				decideErr,
				dec,
			)
		}
	}

	// Double Decide on the same approval ID: exactly one succeeds.
	cfgLong := &config.Config{
		Security: config.SecurityConfig{HITL: config.HITLConfig{Timeout: "5s"}},
	}
	g2 := NewGate(func() *config.Config { return cfgLong }, nil, nil, nil)
	done := make(chan core.Decision, 1)
	go func() {
		done <- g2.WaitApproval(
			context.Background(),
			&core.CallContext{UpstreamName: "u", ToolName: "t"},
			"double",
			false,
		)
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
		t.Fatalf(
			"expected 1 success and 1 error on double Decide, ok=%d err=%d",
			okCount,
			errCount,
		)
	}
	if dec := <-done; dec.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow, got %+v", dec)
	}
}
