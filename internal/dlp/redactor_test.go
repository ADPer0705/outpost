package dlp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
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
