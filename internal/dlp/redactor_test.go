package dlp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// === Redactor & Pipeline Tests ===============================================

func TestDLPRedactsVaultBase64RegexEntropyAndCapsSize(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	vault, err := secrets.OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	secretVal := "vault_prod_secret_987654"
	if err := vault.Set("prod_api", secretVal); err != nil {
		t.Fatalf("Set: %v", err)
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			DLP: config.DLPConfig{
				MaxResponseBytes: 4096,
				EntropyThreshold: 4.5,
			},
		},
	}
	redactor, err := NewRedactor(func() *config.Config { return cfg }, vault)
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}

	b64Secret := base64.StdEncoding.EncodeToString([]byte(secretVal))
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
		"abcDefGhiJklMnoPqrStuVwX"
	highEnt := "Xy9#Km2!Qp8$Zv4@Ln7&Rw5*Tc3^Gb6%"

	payload, _ := json.Marshal(map[string]any{
		"plain":   "token=" + secretVal,
		"encoded": b64Secret,
		"jwt":     jwt,
		"entropy": "key=" + highEnt,
		"benign":  "normal text /usr/local/bin/python3 550e8400-e29b-41d4-a716-446655440000",
	})

	call := &core.CallContext{Labels: map[string]string{}}
	resp := &core.JSONRPCMessage{JSONRPC: "2.0", Result: payload}
	dec := redactor.OnResponse(context.Background(), call, resp)
	if dec.Action != core.ActionMutate {
		t.Fatalf("expected ActionMutate, got %+v", dec)
	}
	if call.DynamicSensitivity != core.SensitivitySecret {
		t.Fatalf("expected DynamicSensitivity SECRET, got %s",
			call.DynamicSensitivity)
	}

	out := string(resp.Result)
	for _, leaked := range []string{secretVal, b64Secret, jwt, highEnt} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q leaked in redacted response: %s", leaked, out)
		}
	}
	if !strings.Contains(out, "[REDACTED:vault:prod_api]") {
		t.Fatalf("missing vault tag in %s", out)
	}
	if !strings.Contains(out, "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("benign UUID falsely redacted: %s", out)
	}

	// Bulk size cap check.
	huge := `{"data":"` + strings.Repeat("A", 5000) + `"}`
	decHuge := redactor.OnResponse(
		context.Background(),
		call,
		&core.JSONRPCMessage{Result: json.RawMessage(huge)},
	)
	if decHuge.Action != core.ActionDeny ||
		decHuge.Code != core.ErrCodeResponseBlocked {
		t.Fatalf("expected -32004 on bulk size cap, got %+v", decHuge)
	}
}

func TestOnResponseRedactsJSONRPCErrorAndCapsSize(t *testing.T) {
	m := BuildMatcher(map[string]string{"err_secret": "vault_error_secret_999"})
	cfg := &config.Config{
		Security: config.SecurityConfig{
			DLP: config.DLPConfig{MaxResponseBytes: 512},
		},
	}
	r := &Redactor{
		getConfig: func() *config.Config { return cfg },
		matcher:   m,
	}

	call := &core.CallContext{Labels: map[string]string{}}
	resp := &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Error: &core.JSONRPCError{
			Code:    -32000,
			Message: "failed auth with vault_error_secret_999",
			Data:    json.RawMessage(`{"token":"AKIAIOSFODNN7EXAMPLE"}`),
		},
	}
	dec := r.OnResponse(context.Background(), call, resp)
	if dec.Action != core.ActionMutate {
		t.Fatalf("expected ActionMutate for resp.Error, got %+v", dec)
	}
	if call.DynamicSensitivity != core.SensitivitySecret {
		t.Fatalf("expected DynamicSensitivity SECRET, got %s",
			call.DynamicSensitivity)
	}
	if resp.Error.Message != "failed auth with [REDACTED:vault:err_secret]" {
		t.Fatalf("unexpected error message: %q", resp.Error.Message)
	}
	if string(resp.Error.Data) != `{"token":"[REDACTED:aws_key]"}` {
		t.Fatalf("unexpected error data: %s", resp.Error.Data)
	}
	if call.Labels["dlp_redacted"] != "regex:aws_key,vault:err_secret" {
		t.Fatalf("unexpected dlp_redacted label: %q", call.Labels["dlp_redacted"])
	}

	// Oversized error payload is denied.
	hugeErr := &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Error: &core.JSONRPCError{
			Code:    -32000,
			Message: strings.Repeat("x", 600),
		},
	}
	decDeny := r.OnResponse(context.Background(), call, hugeErr)
	if decDeny.Action != core.ActionDeny ||
		decDeny.Code != core.ErrCodeResponseBlocked {
		t.Fatalf("expected ActionDeny -32004 for oversized error, got %+v", decDeny)
	}
}

func TestOnResponseEdgeCasesAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	vault, err := secrets.OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := vault.Set("initial", "initial_secret_value_1"); err != nil {
		t.Fatalf("Set: %v", err)
	}

	enabled := true
	cfg := &config.Config{
		Security: config.SecurityConfig{
			DLP: config.DLPConfig{Enabled: &enabled},
		},
	}
	r, err := NewRedactor(func() *config.Config { return cfg }, vault)
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}

	if r.Name() != "dlp" {
		t.Fatalf("expected Name() == dlp, got %q", r.Name())
	}

	// Nil receiver, nil getConfig, nil resp, and empty result fail open.
	var nilRedactor *Redactor
	if dec := nilRedactor.OnResponse(
		context.Background(),
		nil,
		&core.JSONRPCMessage{Result: json.RawMessage(`"AKIAIOSFODNN7EXAMPLE"`)},
	); dec.Action != core.ActionAllow {
		t.Fatalf("nil receiver should return ActionAllow, got %+v", dec)
	}
	if err := nilRedactor.ReloadFromVault(vault); err != nil {
		t.Fatalf("nil receiver ReloadFromVault should return nil, got %v", err)
	}
	if err := r.ReloadFromVault(nil); err != nil {
		t.Fatalf("nil vault ReloadFromVault should return nil, got %v", err)
	}
	noCfgRedactor := &Redactor{
		matcher: BuildMatcher(map[string]string{"k": "secret_without_cfg"}),
	}
	noCfgMsg := &core.JSONRPCMessage{
		Result: json.RawMessage(`{"s":"secret_without_cfg"}`),
	}
	if dec := noCfgRedactor.OnResponse(
		context.Background(), nil, noCfgMsg,
	); dec.Action != core.ActionMutate {
		t.Fatalf("nil getConfig should use defaults and mutate, got %+v", dec)
	}

	for _, msg := range []*core.JSONRPCMessage{
		nil,
		{JSONRPC: "2.0"},
	} {
		if dec := r.OnResponse(
			context.Background(), nil, msg,
		); dec.Action != core.ActionAllow {
			t.Fatalf("expected fail-open ActionAllow for %+v, got %+v", msg, dec)
		}
	}

	// JSON object keys containing secrets collide cleanly via suffixing.
	colMsg := &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result: json.RawMessage(
			`{"[REDACTED:vault:initial]":1,"initial_secret_value_1":2}`,
		),
	}
	if dec := r.OnResponse(
		context.Background(), nil, colMsg,
	); dec.Action != core.ActionMutate {
		t.Fatalf("expected key collision redaction to mutate, got %+v", dec)
	}
	if !strings.Contains(string(colMsg.Result), `"[REDACTED:vault:initial]_1":2`) {
		t.Fatalf("expected collision suffix _1, got %s", string(colMsg.Result))
	}

	// Malformed JSON containing secret patterns is scrubbed as plain text.
	for _, msg := range []*core.JSONRPCMessage{
		{JSONRPC: "2.0", Result: json.RawMessage(`not valid json AKIAIOSFODNN7EXAMPLE`)},
		{JSONRPC: "2.0", Result: json.RawMessage(`{"a":"AKIAIOSFODNN7EXAMPLE"}{"b":1}`)},
	} {
		if dec := r.OnResponse(
			context.Background(), nil, msg,
		); dec.Action != core.ActionMutate ||
			strings.Contains(string(msg.Result), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("expected malformed JSON scrubbed, dec=%+v res=%s",
				dec, string(msg.Result))
		}
	}

	// Disabled DLP passes through on OnResponse and RedactText.
	disabled := false
	cfg.Security.DLP.Enabled = &disabled
	disabledMsg := &core.JSONRPCMessage{
		Result: json.RawMessage(`{"k":"initial_secret_value_1"}`),
	}
	if dec := r.OnResponse(
		context.Background(), nil, disabledMsg,
	); dec.Action != core.ActionAllow {
		t.Fatalf("expected disabled DLP ActionAllow, got %+v", dec)
	}
	if got := r.RedactText("AKIAIOSFODNN7EXAMPLE"); got != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("expected disabled RedactText pass-through, got %q", got)
	}
	cfg.Security.DLP.Enabled = &enabled

	// ReloadFromVault picks up newly added secrets.
	if err := vault.Set("rotated", "rotated_secret_value_2"); err != nil {
		t.Fatalf("Set rotated: %v", err)
	}
	if err := r.ReloadFromVault(vault); err != nil {
		t.Fatalf("ReloadFromVault: %v", err)
	}
	rotatedMsg := &core.JSONRPCMessage{
		Result: json.RawMessage(`{"k":"rotated_secret_value_2"}`),
	}
	if dec := r.OnResponse(
		context.Background(), &core.CallContext{}, rotatedMsg,
	); dec.Action != core.ActionMutate ||
		!strings.Contains(string(rotatedMsg.Result), "[REDACTED:vault:rotated]") {
		t.Fatalf("expected rotated secret redacted, got dec=%+v res=%s",
			dec, rotatedMsg.Result)
	}
}

func TestOnRequestBlocksHighConfidenceSecretsToUntrustedAndSinks(t *testing.T) {
	m := BuildMatcher(map[string]string{
		"github_pat": "vault_pat_secret_987654",
	})
	enabled := true
	cfg := &config.Config{
		Security: config.SecurityConfig{
			DLP: config.DLPConfig{Enabled: &enabled},
		},
	}
	r := &Redactor{
		getConfig: func() *config.Config { return cfg },
		matcher:   m,
	}

	b64Vault := base64.StdEncoding.EncodeToString([]byte("vault_pat_secret_987654"))
	outpostTok := "op_live_" + strings.Repeat("ab", 16)
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"

	// Untrusted upstreams and ExfilSinks block high-confidence secrets.
	blockCases := []struct {
		name  string
		trust core.TrustLevel
		sink  bool
		args  string
		want  string
	}{
		{
			name:  "untrusted raw vault",
			trust: core.TrustUntrusted,
			args:  `{"body":"Bearer vault_pat_secret_987654"}`,
			want:  "vault:github_pat",
		},
		{
			name:  "sink nested base64 vault",
			trust: core.TrustTrusted,
			sink:  true,
			args:  `{"payload":"` + b64Vault + `"}`,
			want:  "vault:github_pat",
		},
		{
			name:  "untrusted outpost token",
			trust: core.TrustUntrusted,
			args:  `{"token":"` + outpostTok + `"}`,
			want:  "outpost_token",
		},
		{
			name:  "untrusted pem key",
			trust: core.TrustUntrusted,
			args:  `{"key":` + mustJSONString(t, pemKey) + `}`,
			want:  "pem_key",
		},
		{
			name:  "malformed json raw fallback",
			trust: core.TrustUntrusted,
			args:  `not-json-vault_pat_secret_987654`,
			want:  "vault:github_pat",
		},
	}
	for _, tc := range blockCases {
		t.Run(tc.name, func(t *testing.T) {
			dec := r.OnRequest(context.Background(), &core.CallContext{
				Method:        "tools/call",
				UpstreamTrust: tc.trust,
				ExfilSink:     tc.sink,
				Arguments:     json.RawMessage(tc.args),
			})
			if dec.Action != core.ActionDeny ||
				dec.Code != core.ErrCodeTaintExfil ||
				!strings.Contains(dec.Reason, tc.want) {
				t.Fatalf("got %+v, want ActionDeny(-32012, %q)", dec, tc.want)
			}
		})
	}

	// Trusted non-sinks, benign high-entropy, non-calls, and disabled pass.
	allowCases := []struct {
		name string
		call *core.CallContext
	}{
		{
			name: "trusted non-sink",
			call: &core.CallContext{
				Method:        "tools/call",
				UpstreamTrust: core.TrustTrusted,
				Arguments:     json.RawMessage(`{"body":"vault_pat_secret_987654"}`),
			},
		},
		{
			name: "untrusted benign high entropy allowed",
			call: &core.CallContext{
				Method:        "tools/call",
				UpstreamTrust: core.TrustUntrusted,
				Arguments:     json.RawMessage(`{"hash":"Xy9#Km2!Qp8$Zv4@Ln7&Rw5*Tc3^Gb6%"}`),
			},
		},
		{
			name: "non tools/call",
			call: &core.CallContext{
				Method:        "tools/list",
				UpstreamTrust: core.TrustUntrusted,
				Arguments:     json.RawMessage(`{"body":"vault_pat_secret_987654"}`),
			},
		},
		{
			name: "nil call",
			call: nil,
		},
	}
	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			if dec := r.OnRequest(
				context.Background(), tc.call,
			); dec.Action != core.ActionAllow {
				t.Fatalf("expected ActionAllow, got %+v", dec)
			}
		})
	}

	disabled := false
	cfg.Security.DLP.Enabled = &disabled
	if dec := r.OnRequest(context.Background(), &core.CallContext{
		Method:        "tools/call",
		UpstreamTrust: core.TrustUntrusted,
		Arguments:     json.RawMessage(`{"body":"vault_pat_secret_987654"}`),
	}); dec.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow when disabled, got %+v", dec)
	}
}

func TestRedactorConcurrentReloadAndTraffic(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	vault, err := secrets.OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := vault.Set("k1", "concurrent_secret_val_1"); err != nil {
		t.Fatalf("Set: %v", err)
	}

	r, err := NewRedactor(func() *config.Config { return &config.Config{} }, vault)
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if id == 0 && i%5 == 0 {
					_ = r.ReloadFromVault(vault)
				}
				_ = r.RedactText("text concurrent_secret_val_1 end")
				_ = r.OnRequest(context.Background(), &core.CallContext{
					Method:        "tools/call",
					UpstreamTrust: core.TrustUntrusted,
					Arguments:     json.RawMessage(`{"q":"concurrent_secret_val_1"}`),
				})
				_ = r.OnResponse(
					context.Background(),
					&core.CallContext{Labels: map[string]string{}},
					&core.JSONRPCMessage{
						Result: json.RawMessage(`{"out":"concurrent_secret_val_1"}`),
					},
				)
			}
		}(g)
	}
	wg.Wait()
}

func TestRedactText(t *testing.T) {
	var nilRedactor *Redactor
	if got := nilRedactor.RedactText("AKIAIOSFODNN7EXAMPLE"); got != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("nil receiver should return input unchanged, got %q", got)
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			// High threshold suppresses high-entropy redaction.
			DLP: config.DLPConfig{EntropyThreshold: 10.0},
		},
	}
	m := BuildMatcher(map[string]string{"tok": "vault_text_secret_123"})
	r := &Redactor{
		getConfig: func() *config.Config { return cfg },
		matcher:   m,
	}

	if got := r.RedactText(""); got != "" {
		t.Fatalf("empty string should remain empty, got %q", got)
	}

	highEnt := "Xy9#Km2!Qp8$Zv4@Ln7&Rw5*Tc3^Gb6%"
	in := "vault_text_secret_123 AKIAIOSFODNN7EXAMPLE " + highEnt
	got := r.RedactText(in)
	want := "[REDACTED:vault:tok] [REDACTED:aws_key] " + highEnt
	if got != want {
		t.Fatalf("custom EntropyThreshold mismatch: got %q, want %q", got, want)
	}

	// Default threshold (4.5) catches the high-entropy token.
	cfg.Security.DLP.EntropyThreshold = 0
	gotDefault := r.RedactText(in)
	wantDefault := "[REDACTED:vault:tok] [REDACTED:aws_key] [REDACTED:high_entropy]"
	if gotDefault != wantDefault {
		t.Fatalf("default threshold mismatch: got %q, want %q", gotDefault, wantDefault)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func BenchmarkDLPVaultRedact(b *testing.B) {
	m := BuildMatcher(map[string]string{
		"github_pat": "ghp_benchmark_secret_value_123456",
		"aws_key":    "AKIAIOSFODNN7EXAMPLE",
	})
	cfg := &config.Config{}
	r := &Redactor{
		getConfig: func() *config.Config { return cfg },
		matcher:   m,
	}
	payload := json.RawMessage(
		`{"content":[{"type":"text","text":"Routine developer output without secrets."}]}`,
	)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		msg := core.JSONRPCMessage{JSONRPC: "2.0", Result: payload}
		_ = r.OnResponse(
			context.Background(),
			&core.CallContext{Labels: map[string]string{}},
			&msg,
		)
	}
}
