package hitl

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func TestHITLYieldResumeAndTOTPReplayProtection(t *testing.T) {
	dir := t.TempDir()
	kp := filepath.Join(dir, "master.key")
	vp := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(kp); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	vault, _ := secrets.OpenVault(kp, vp)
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

	var id string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		list := gate.List()
		if len(list) == 1 {
			id = list[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("pending approval did not appear")
	}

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
