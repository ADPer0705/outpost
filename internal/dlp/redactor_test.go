package dlp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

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
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDefGhiJklMnoPqrStuVwX"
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
		t.Fatalf("expected DynamicSensitivity SECRET, got %s", call.DynamicSensitivity)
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

	// Bulk size cap check
	huge := `{"data":"` + strings.Repeat("A", 5000) + `"}`
	decHuge := redactor.OnResponse(context.Background(), call, &core.JSONRPCMessage{Result: json.RawMessage(huge)})
	if decHuge.Action != core.ActionDeny || decHuge.Code != core.ErrCodeResponseBlocked {
		t.Fatalf("expected -32004 on bulk size cap, got %+v", decHuge)
	}
}

func TestMatcherEncodingsOverlapsAndShortSecrets(t *testing.T) {
	// Nil/empty matcher and short inputs are no-ops.
	var nilMatcher *Matcher
	if got, keys := nilMatcher.Redact("secret_value"); got != "secret_value" || keys != nil {
		t.Fatalf("nil matcher: got (%q, %v)", got, keys)
	}
	emptyMatcher := BuildMatcher(map[string]string{"short": "12345"})
	if got, keys := emptyMatcher.Redact("12345"); got != "12345" || keys != nil {
		t.Fatalf("short secret should be skipped: got (%q, %v)", got, keys)
	}

	secret := "p@ss/w0rd+secret!"
	m := BuildMatcher(map[string]string{
		"api_pw":     secret,
		"prefix_key": "abcdef",
		"longer_key": "abcdefghi",
		"dup_b":      "identical_secret_val",
		"dup_a":      "identical_secret_val",
	})

	// Base64URL and URL-escaped variants are matched.
	b64URL := base64.RawURLEncoding.EncodeToString([]byte(secret))
	urlEsc := url.QueryEscape(secret)
	out, keys := m.Redact("b64url=" + b64URL + " esc=" + urlEsc)
	if strings.Contains(out, b64URL) || strings.Contains(out, urlEsc) {
		t.Fatalf("encoded secret leaked: %s", out)
	}
	if !reflect.DeepEqual(keys, []string{"api_pw"}) {
		t.Fatalf("expected [api_pw], got %v", keys)
	}

	// Overlapping spans: earliest start, longest span wins.
	outOverlap, keysOverlap := m.Redact("xxabcdefghiyy")
	if outOverlap != "xx[REDACTED:vault:longer_key]yy" {
		t.Fatalf("expected longest overlap win, got %q", outOverlap)
	}
	if !reflect.DeepEqual(keysOverlap, []string{"longer_key"}) {
		t.Fatalf("expected [longer_key], got %v", keysOverlap)
	}

	// Identical spans under different keys resolve deterministically to lexicographically smallest key.
	outDup, keysDup := m.Redact("val=identical_secret_val")
	if outDup != "val=[REDACTED:vault:dup_a]" {
		t.Fatalf("expected deterministic dup_a tie-breaker, got %q", outDup)
	}
	if !reflect.DeepEqual(keysDup, []string{"dup_a"}) {
		t.Fatalf("expected [dup_a], got %v", keysDup)
	}
}

func TestURISecretPreservesVaultTagAndIdempotence(t *testing.T) {
	m := BuildMatcher(map[string]string{
		"db_pass": "VaultDbSecret_12345",
	})
	r := &Redactor{getConfig: func() *config.Config { return &config.Config{} }, matcher: m}

	// Vault secret inside URI should keep [REDACTED:vault:db_pass] rather than being overwritten by uri_secret.
	// Non-vault password in a second URI in the same string should become [REDACTED:uri_secret].
	in := "primary=postgres://admin:VaultDbSecret_12345@db.internal:5432/app replica=https://svc:OtherPass99@api.internal/v1"
	got := r.RedactText(in)
	want := "primary=postgres://admin:[REDACTED:vault:db_pass]@db.internal:5432/app replica=https://svc:[REDACTED:uri_secret]@api.internal/v1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Running OnResponse again on an already-redacted payload must be idempotent (ActionAllow).
	payload, _ := json.Marshal(map[string]string{"dsn": got})
	dec := r.OnResponse(context.Background(), &core.CallContext{Labels: map[string]string{}}, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  payload,
	})
	if dec.Action != core.ActionAllow {
		t.Fatalf("expected idempotent ActionAllow, got %+v", dec)
	}
}

func TestHighEntropyPreservesWhitespaceAndSkipsRedactedTags(t *testing.T) {
	vaultKey := "ProdApiKey_9xK2mQ8zR4vL7wN"
	m := BuildMatcher(map[string]string{
		vaultKey: "actual_vault_secret_value",
	})
	r := &Redactor{getConfig: func() *config.Config { return &config.Config{} }, matcher: m}

	highEnt := "Xy9#Km2!Qp8$Zv4@Ln7&Rw5*Tc3^Gb6%"
	// Multi-line text with tabs, multiple spaces, quotes inside parens, a vault secret whose key itself
	// looks high-entropy, and benign UUID/path/URL/hex tokens.
	in := "line1:\tactual_vault_secret_value\n  line2: (\"" + highEnt + "\"),\n  uuid=550e8400-e29b-41d4-a716-446655440000\n  path=/var/log/outpost/service.log\n  url=https://example.com/v1/items/abcdef123456\n  hex=0123456789abcdef0123456789abcdef"

	got := r.RedactText(in)
	want := "line1:\t[REDACTED:vault:" + vaultKey + "]\n  line2: (\"[REDACTED:high_entropy]\"),\n  uuid=550e8400-e29b-41d4-a716-446655440000\n  path=/var/log/outpost/service.log\n  url=https://example.com/v1/items/abcdef123456\n  hex=0123456789abcdef0123456789abcdef"
	if got != want {
		t.Fatalf("whitespace or redaction mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestOnResponseRedactsJSONRPCErrorAndCapsSize(t *testing.T) {
	m := BuildMatcher(map[string]string{"err_secret": "vault_error_secret_999"})
	cfg := &config.Config{
		Security: config.SecurityConfig{
			DLP: config.DLPConfig{MaxResponseBytes: 512},
		},
	}
	r := &Redactor{getConfig: func() *config.Config { return cfg }, matcher: m}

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
		t.Fatalf("expected DynamicSensitivity SECRET, got %s", call.DynamicSensitivity)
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
	if decDeny.Action != core.ActionDeny || decDeny.Code != core.ErrCodeResponseBlocked {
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
	if dec := r.OnRequest(context.Background(), &core.CallContext{}); dec.Action != core.ActionAllow {
		t.Fatalf("expected OnRequest ActionAllow, got %+v", dec)
	}

	// Nil receiver, nil getConfig, nil resp, empty result, non-JSON, and multi-value JSON fail open.
	var nilRedactor *Redactor
	if dec := nilRedactor.OnResponse(context.Background(), nil, &core.JSONRPCMessage{Result: json.RawMessage(`"AKIAIOSFODNN7EXAMPLE"`)}); dec.Action != core.ActionAllow {
		t.Fatalf("nil receiver should return ActionAllow, got %+v", dec)
	}
	if err := nilRedactor.ReloadFromVault(vault); err != nil {
		t.Fatalf("nil receiver ReloadFromVault should return nil, got %v", err)
	}
	if err := r.ReloadFromVault(nil); err != nil {
		t.Fatalf("nil vault ReloadFromVault should return nil, got %v", err)
	}
	noCfgRedactor := &Redactor{matcher: BuildMatcher(map[string]string{"k": "secret_without_cfg"})}
	noCfgMsg := &core.JSONRPCMessage{Result: json.RawMessage(`{"s":"secret_without_cfg"}`)}
	if dec := noCfgRedactor.OnResponse(context.Background(), nil, noCfgMsg); dec.Action != core.ActionMutate {
		t.Fatalf("nil getConfig should use defaults and mutate, got %+v", dec)
	}

	for _, msg := range []*core.JSONRPCMessage{
		nil,
		{JSONRPC: "2.0"},
	} {
		if dec := r.OnResponse(context.Background(), nil, msg); dec.Action != core.ActionAllow {
			t.Fatalf("expected fail-open ActionAllow for %+v, got %+v", msg, dec)
		}
	}

	// Malformed JSON containing secret patterns is scrubbed as plain text.
	for _, msg := range []*core.JSONRPCMessage{
		{JSONRPC: "2.0", Result: json.RawMessage(`not valid json AKIAIOSFODNN7EXAMPLE`)},
		{JSONRPC: "2.0", Result: json.RawMessage(`{"a":"AKIAIOSFODNN7EXAMPLE"}{"b":1}`)},
	} {
		if dec := r.OnResponse(context.Background(), nil, msg); dec.Action != core.ActionMutate || strings.Contains(string(msg.Result), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("expected ActionMutate redacting secret in malformed JSON %+v, got dec=%+v res=%s", msg, dec, string(msg.Result))
		}
	}

	// Disabled DLP passes through.
	disabled := false
	cfg.Security.DLP.Enabled = &disabled
	disabledMsg := &core.JSONRPCMessage{Result: json.RawMessage(`{"k":"initial_secret_value_1"}`)}
	if dec := r.OnResponse(context.Background(), nil, disabledMsg); dec.Action != core.ActionAllow {
		t.Fatalf("expected disabled DLP ActionAllow, got %+v", dec)
	}
	cfg.Security.DLP.Enabled = &enabled

	// ReloadFromVault picks up newly added secrets.
	if err := vault.Set("rotated", "rotated_secret_value_2"); err != nil {
		t.Fatalf("Set rotated: %v", err)
	}
	if err := r.ReloadFromVault(vault); err != nil {
		t.Fatalf("ReloadFromVault: %v", err)
	}
	rotatedMsg := &core.JSONRPCMessage{Result: json.RawMessage(`{"k":"rotated_secret_value_2"}`)}
	if dec := r.OnResponse(context.Background(), &core.CallContext{}, rotatedMsg); dec.Action != core.ActionMutate || !strings.Contains(string(rotatedMsg.Result), "[REDACTED:vault:rotated]") {
		t.Fatalf("expected rotated secret redacted, got dec=%+v result=%s", dec, rotatedMsg.Result)
	}
}

func TestRedactText(t *testing.T) {
	var nilRedactor *Redactor
	if got := nilRedactor.RedactText("AKIAIOSFODNN7EXAMPLE"); got != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("nil receiver should return input unchanged, got %q", got)
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			DLP: config.DLPConfig{EntropyThreshold: 10.0}, // High threshold suppresses high-entropy redaction.
		},
	}
	m := BuildMatcher(map[string]string{"tok": "vault_text_secret_123"})
	r := &Redactor{getConfig: func() *config.Config { return cfg }, matcher: m}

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

func BenchmarkDLPVaultRedact(b *testing.B) {
	m := BuildMatcher(map[string]string{
		"github_pat": "ghp_benchmark_secret_value_123456",
		"aws_key":    "AKIAIOSFODNN7EXAMPLE",
	})
	cfg := &config.Config{}
	r := &Redactor{getConfig: func() *config.Config { return cfg }, matcher: m}
	payload := json.RawMessage(`{"content":[{"type":"text","text":"Routine developer output without secrets in normal response."}]}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		msg := core.JSONRPCMessage{JSONRPC: "2.0", Result: payload}
		_ = r.OnResponse(context.Background(), &core.CallContext{Labels: map[string]string{}}, &msg)
	}
}
