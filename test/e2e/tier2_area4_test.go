package e2e_test

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestTier2_IdempotencyArgMismatchAndTier0Exclusion(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	// (a) Reuse X-Idempotency-Key on write_file with different args -> -32602
	hdr1 := http.Header{"X-Idempotency-Key": []string{"idem-mismatch"}}
	m1, _, st1 := cli.ToolsCall(t, 2, "alpha__write_file", map[string]any{"path": "/tmp/a", "content": "1"}, hdr1)
	if st1 != http.StatusOK || m1.Error != nil {
		t.Fatalf("1st write failed: status=%d err=%+v", st1, m1.Error)
	}
	m2, _, _ := cli.ToolsCall(t, 3, "alpha__write_file", map[string]any{"path": "/tmp/b", "content": "1"}, hdr1)
	if m2.Error == nil || m2.Error.Code != core.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 on idempotency arg mismatch, got %+v", m2.Error)
	}

	// (b) TIER_0_READ is NOT cached by idempotency key (seq increments)
	hdr0 := http.Header{"X-Idempotency-Key": []string{"idem-read"}}
	r1, _, _ := cli.ToolsCall(t, 4, "alpha__read_file", map[string]any{"path": "/tmp/a"}, hdr0)
	r2, _, _ := cli.ToolsCall(t, 5, "alpha__read_file", map[string]any{"path": "/tmp/a"}, hdr0)
	if string(r1.Result) == string(r2.Result) {
		t.Fatalf("expected TIER_0_READ not to be cached, both returned: %s", string(r1.Result))
	}
}

func TestTier2_InspectorDoubleEncodedAndLegacyIPSSRF(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	doubleEnc := base64.StdEncoding.EncodeToString([]byte("%2e%2e%2f%2e%2e%2fetc%2fpasswd"))
	blocked := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"double_encoded_traversal", "alpha__read_file", map[string]any{"path": doubleEnc}},
		{"fullwidth_loopback", "alpha__web_fetch", map[string]any{"url": "ｈｔｔｐ：／／１２７．０．０．１／"}},
		{"hex_ip", "alpha__web_fetch", map[string]any{"url": "http://0x7f000001/"}},
		{"decimal_ip", "alpha__web_fetch", map[string]any{"url": "http://2130706433/"}},
		{"octal_ip", "alpha__web_fetch", map[string]any{"url": "http://0177.0.0.1/"}},
		{"cgnat_ip", "alpha__web_fetch", map[string]any{"url": "http://100.64.0.1/"}},
	}
	for i, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			msg, _, st := cli.ToolsCall(t, 10+i, tc.tool, tc.args)
			if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeArgInspection {
				t.Fatalf("expected -32011 for %s, got status=%d err=%+v", tc.name, st, msg.Error)
			}
		})
	}

	// Verify exemptions: freeformTextKeys ("content") and execArgKeys on TIER_2_EXEC ("cmd")
	if m, _, st := cli.ToolsCall(t, 30, "alpha__write_file", map[string]any{"path": "/tmp/ok", "content": "a; b | c"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("freeformTextKey content should be exempt from shell check: status=%d err=%+v", st, m.Error)
	}
	if m, _, st := cli.ToolsCall(t, 31, "alpha__run_cmd", map[string]any{"cmd": "echo 1 && echo 2"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("TIER_2_EXEC cmd should be exempt from shell check: status=%d err=%+v", st, m.Error)
	}
}

func TestTier2_InspectorLeadingBackslashTraversal(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": `..\etc\passwd`})
	if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeArgInspection {
		t.Fatalf("expected -32011 on leading backslash traversal, got status=%d err=%+v", st, msg.Error)
	}
}

func TestTier2_TaintBase64SalamiDripAndReset(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("secret_src", "default", nil, func(u *config.UpstreamConfig) {
			u.Sensitivity = "confidential"
		}),
		WithMockStdioUpstream("sink", "default", nil),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	if m, _, st := cli.ToolsCall(t, 2, "secret_src__read_file", map[string]any{"fixture": "confidential_entities"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("read entities failed: status=%d err=%+v", st, m.Error)
	}

	// (a) Base64 RawStdEncoding blocked
	b64 := base64.RawStdEncoding.EncodeToString([]byte("canary-xyz987654321"))
	if m, _, _ := cli.ToolsCall(t, 3, "sink__send_report", map[string]any{"destination": "out", "message": b64}); m.Error == nil || m.Error.Code != core.ErrCodeTaintExfil {
		t.Fatalf("expected -32012 on raw base64 entity exfil, got %+v", m.Error)
	}

	// (b) Salami drip across 3 separate calls: calls 1-2 allowed, call 3 blocked -32012
	if m, _, st := cli.ToolsCall(t, 4, "sink__send_report", map[string]any{"message": "canary-"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("salami chunk 1 failed: status=%d err=%+v", st, m.Error)
	}
	if m, _, st := cli.ToolsCall(t, 5, "sink__send_report", map[string]any{"message": "xyz987"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("salami chunk 2 failed: status=%d err=%+v", st, m.Error)
	}
	if m, _, _ := cli.ToolsCall(t, 6, "sink__send_report", map[string]any{"message": "654321"}); m.Error == nil || m.Error.Code != core.ErrCodeTaintExfil {
		t.Fatalf("salami chunk 3 expected -32012, got %+v", m.Error)
	}

	// (c) Denied attempt did NOT poison subsequent benign call
	if m, _, st := cli.ToolsCall(t, 7, "sink__send_report", map[string]any{"destination": "out", "message": "hello"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("benign call after denied salami failed: status=%d err=%+v", st, m.Error)
	}

	// (d) Session reset clears taint
	if err := rd.Control.ResetSession(sid); err != nil {
		t.Fatalf("ResetSession: %v", err)
	}
	if m, _, st := cli.ToolsCall(t, 8, "sink__send_report", map[string]any{"destination": "out", "message": "canary-xyz987654321"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("call after session reset failed: status=%d err=%+v", st, m.Error)
	}
}

func TestTier2_SessionLethalTrifectaAndSinkBudget(t *testing.T) {
	t.Run("lethal_trifecta", func(t *testing.T) {
		env := NewE2EEnv(t,
			WithMockStdioUpstream("untrusted_up", "default", nil, func(u *config.UpstreamConfig) {
				u.Trust = "untrusted"
				u.Sensitivity = "public"
			}),
			WithMockStdioUpstream("conf_up", "default", nil, func(u *config.UpstreamConfig) {
				u.Trust = "trusted"
				u.Sensitivity = "confidential"
			}),
			WithMockStdioUpstream("sink", "default", nil),
			WithConfigMutator(func(c *config.Config) {
				c.Security.HITL.Timeout = "2s"
			}),
		)
		rd := env.StartDaemon(t)
		cli := env.NewMCPClient("default")
		cli.Initialize(t, 1)

		// Clean responses from untrusted + confidential -> risk stays 0, Lethal Trifecta armed
		_, _, _ = cli.ToolsCall(t, 2, "untrusted_up__read_file", map[string]any{"path": "/tmp/u"})
		_, _, _ = cli.ToolsCall(t, 3, "conf_up__read_file", map[string]any{"path": "/tmp/c"})

		ch := make(chan core.JSONRPCMessage, 1)
		go func() {
			m, _, _ := cli.ToolsCall(t, 4, "sink__web_fetch", map[string]any{"url": "https://example.com"})
			ch <- m
		}()
		WaitUntil(t, 2*time.Second, "lethal trifecta HITL suspension", func() bool {
			aprs, err := rd.Control.ListApprovals()
			if err == nil && len(aprs) == 1 {
				_ = rd.Control.DecideApproval(aprs[0].ID, false, "", "trifecta-blocked")
				return true
			}
			return false
		})
		if m := <-ch; m.Error == nil || m.Error.Code != core.ErrCodeHITLRejected {
			t.Fatalf("expected -32013 after denying lethal trifecta suspension, got %+v", m.Error)
		}
	})

	t.Run("sink_budget", func(t *testing.T) {
		env := NewE2EEnv(t,
			WithMockStdioUpstream("untrusted_up", "default", nil, func(u *config.UpstreamConfig) {
				u.Trust = "untrusted"
				u.Sensitivity = "public"
			}),
			WithMockStdioUpstream("sink", "default", nil),
			WithConfigMutator(func(c *config.Config) {
				c.Security.Taint.PostUntrustedSinkCallBudget = 5
				c.Security.HITL.Timeout = "2s"
			}),
		)
		rd := env.StartDaemon(t)
		cli := env.NewMCPClient("default")
		cli.Initialize(t, 1)

		_, _, _ = cli.ToolsCall(t, 2, "untrusted_up__read_file", map[string]any{"path": "/tmp/u"})
		for i := 1; i <= 5; i++ {
			m, _, st := cli.ToolsCall(t, 10+i, "sink__web_fetch", map[string]any{"url": "https://example.com/" + string(rune('a'+i))})
			if st != http.StatusOK || m.Error != nil {
				t.Fatalf("sink call %d/%d within budget failed: status=%d err=%+v", i, 5, st, m.Error)
			}
		}

		ch6 := make(chan core.JSONRPCMessage, 1)
		go func() {
			m, _, _ := cli.ToolsCall(t, 20, "sink__web_fetch", map[string]any{"url": "https://example.com/6"})
			ch6 <- m
		}()
		WaitUntil(t, 2*time.Second, "sink budget HITL suspension", func() bool {
			aprs, err := rd.Control.ListApprovals()
			if err == nil && len(aprs) == 1 {
				_ = rd.Control.DecideApproval(aprs[0].ID, false, "", "budget-exceeded")
				return true
			}
			return false
		})
		if m := <-ch6; m.Error == nil || m.Error.Code != core.ErrCodeHITLRejected {
			t.Fatalf("expected -32013 on 6th sink call exceeding budget, got %+v", m.Error)
		}
	})
}

func TestTier2_DLPOversizedBlockAndExemptions(t *testing.T) {
	env := NewE2EEnv(t,
		WithSecret("short_sec", "ab123"),
		WithMockStdioUpstream("alpha", "default", nil),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	mBig, _, _ := cli.ToolsCall(t, 2, "alpha__read_file", map[string]any{"fixture": "oversized"})
	if mBig.Error == nil || mBig.Error.Code != core.ErrCodeResponseBlocked {
		t.Fatalf("expected -32004 for oversized response, got %+v", mBig.Error)
	}

	mEx, _, stEx := cli.ToolsCall(t, 3, "alpha__read_file", map[string]any{"fixture": "entropy_exempt"})
	if stEx != http.StatusOK || mEx.Error != nil {
		t.Fatalf("entropy_exempt call failed: status=%d err=%+v", stEx, mEx.Error)
	}
	resStr := string(mEx.Result)
	if strings.Contains(resStr, "[REDACTED:") {
		t.Fatalf("exempt patterns were unexpectedly redacted: %s", resStr)
	}
	for _, keep := range []string{
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"550e8400-e29b-41d4-a716-446655440000",
		"/var/log/outpost/audit.jsonl",
		"https://example.com/v1/very-long-resource-identifier-path",
		"ab123",
	} {
		if !strings.Contains(resStr, keep) {
			t.Fatalf("missing exempt value %q in %s", keep, resStr)
		}
	}

	sessions, _ := rd.Control.ListSessions()
	if len(sessions) != 1 || sessions[0].SessionID != sid || sessions[0].MaxSensitivityRead != string(core.SensitivityInternal) {
		t.Fatalf("expected DynamicSensitivity unchanged (INTERNAL), got %+v", sessions)
	}
}

func TestTier2_HITLTOTPRequiredAndReplayDefense(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithPolicy("ask-del", config.PolicyProfile{
			Default: "allow",
			Rules: []config.PolicyRule{
				{Upstream: "alpha", Tools: []string{"delete_record"}, Action: "ask"},
			},
		}),
		WithClient("c1", "ask-del"),
		WithConfigMutator(func(c *config.Config) {
			c.Security.HITL.Timeout = "1s"
			c.Security.HITL.RequireTOTPForDestructive = true
		}),
	)
	cliEnv := env.BaseCLIEnv()
	totpRes := RunOutpostCLI(t, cliEnv, "totp", "init", "-c", env.ConfigPath, "--json")
	if totpRes.ExitCode != 0 {
		t.Fatalf("totp init failed: %s", totpRes.Stderr)
	}
	totpSecret := DecodeCLIJSON[map[string]string](t, totpRes)["secret"]

	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("c1")
	cli.Initialize(t, 1)

	// 1. Missing/wrong OTP rejected while call remains suspended, then valid OTP approves
	ch1 := make(chan core.JSONRPCMessage, 1)
	go func() {
		m, _, _ := cli.ToolsCall(t, 10, "alpha__delete_record", map[string]any{"id": "r1"})
		ch1 <- m
	}()
	var apr1 string
	WaitUntil(t, 2*time.Second, "approval 1 visible", func() bool {
		aprs, err := rd.Control.ListApprovals()
		if err == nil && len(aprs) == 1 {
			apr1 = aprs[0].ID
			return true
		}
		return false
	})

	if err := rd.Control.DecideApproval(apr1, true, "", ""); err == nil {
		t.Fatalf("expected missing OTP to fail")
	}
	if err := rd.Control.DecideApproval(apr1, true, "000000", ""); err == nil {
		// Note: handle cosmic 1-in-1e6 collision only if actual code isn't 000000
		if GenerateTOTPCode(t, totpSecret, time.Now()) != "000000" {
			t.Fatalf("expected wrong OTP to fail")
		}
	}

	validOTP := GenerateTOTPCode(t, totpSecret, time.Now())
	if err := rd.Control.DecideApproval(apr1, true, validOTP, ""); err != nil {
		t.Fatalf("valid OTP decide failed: %v", err)
	}
	if m1 := <-ch1; m1.Error != nil {
		t.Fatalf("approved destructive call failed: %+v", m1.Error)
	}

	// 2. Replaying the exact same TOTP code on a 2nd destructive call is rejected; timeout returns -32013
	ch2 := make(chan core.JSONRPCMessage, 1)
	go func() {
		m, _, _ := cli.ToolsCall(t, 11, "alpha__delete_record", map[string]any{"id": "r2"})
		ch2 <- m
	}()
	var apr2 string
	WaitUntil(t, 2*time.Second, "approval 2 visible", func() bool {
		aprs, err := rd.Control.ListApprovals()
		if err == nil && len(aprs) == 1 {
			apr2 = aprs[0].ID
			return true
		}
		return false
	})
	errReplay := rd.Control.DecideApproval(apr2, true, validOTP, "")
	if errReplay == nil || !strings.Contains(strings.ToLower(errReplay.Error()), "replay") {
		t.Fatalf("expected replay rejection error, got %v", errReplay)
	}
	// Let 1s HITL timeout expire
	if m2 := <-ch2; m2.Error == nil || m2.Error.Code != core.ErrCodeHITLRejected {
		t.Fatalf("expected -32013 on HITL timeout, got %+v", m2.Error)
	}
}

func TestTier2_PipelineDenyOverridesSuspendLatch(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithPolicy("ask-sql", config.PolicyProfile{
			Default: "allow",
			Rules: []config.PolicyRule{
				{Upstream: "alpha", Tools: []string{"read_sql"}, Action: "ask"},
			},
		}),
		WithClient("c1", "ask-sql"),
		WithConfigMutator(func(c *config.Config) {
			c.Security.HITL.Timeout = "5s"
		}),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("c1")
	cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, 2, "alpha__read_sql", map[string]any{"sql": "SELECT 1; DROP TABLE x"})
	if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeArgInspection {
		t.Fatalf("expected immediate -32011 denying over policy suspend latch, got status=%d err=%+v", st, msg.Error)
	}
	aprs, err := rd.Control.ListApprovals()
	if err != nil || len(aprs) != 0 {
		t.Fatalf("expected zero pending HITL approvals when ArgInspector denied, got err=%v aprs=%+v", err, aprs)
	}
}

func TestTier2_AuditLogTamperDetection(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)
	_, _, _ = cli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "one"})
	_, _, _ = cli.ToolsCall(t, 3, "alpha__echo", map[string]any{"note": "two"})
	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}

	pub, err := audit.LoadPublicKey(env.AuditPubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	raw, err := os.ReadFile(env.AuditLogPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >=2 audit lines, got %d", len(lines))
	}

	// Mutate line 2 ALLOW -> DENY
	tampered := make([]string, len(lines))
	copy(tampered, lines)
	tampered[1] = strings.Replace(tampered[1], `"ALLOW"`, `"DENY"`, 1)
	tamperedPath := filepath.Join(env.Dir, "tampered-field.jsonl")
	_ = os.WriteFile(tamperedPath, []byte(strings.Join(tampered, "\n")+"\n"), 0o600)
	if _, err := audit.VerifyChain(tamperedPath, pub); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("expected VerifyChain failure on line 2, got %v", err)
	}

	// Delete line 1 (sequence break)
	deletedPath := filepath.Join(env.Dir, "deleted-line.jsonl")
	_ = os.WriteFile(deletedPath, []byte(strings.Join(lines[1:], "\n")+"\n"), 0o600)
	if _, err := audit.VerifyChain(deletedPath, pub); err == nil {
		t.Fatalf("expected VerifyChain failure on deleted line")
	}
}
