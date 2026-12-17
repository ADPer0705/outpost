package dlp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// === Token & Pattern Tests ===================================================

func TestURISecretPreservesVaultTagAndIdempotence(t *testing.T) {
	m := BuildMatcher(map[string]string{
		"db_pass": "VaultDbSecret_12345",
	})
	r := &Redactor{
		getConfig: func() *config.Config { return &config.Config{} },
		matcher:   m,
	}

	// Vault secret inside URI keeps [REDACTED:vault:db_pass] while second
	// non-vault password becomes [REDACTED:uri_secret].
	in := "primary=postgres://admin:VaultDbSecret_12345@db.internal:5432/app " +
		"replica=https://svc:OtherPass99@api.internal/v1"
	got := r.RedactText(in)
	want := "primary=postgres://admin:[REDACTED:vault:db_pass]@db.internal:5432/app " +
		"replica=https://svc:[REDACTED:uri_secret]@api.internal/v1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Running OnResponse again on already-redacted output is idempotent.
	payload, _ := json.Marshal(map[string]string{"dsn": got})
	dec := r.OnResponse(
		context.Background(),
		&core.CallContext{Labels: map[string]string{}},
		&core.JSONRPCMessage{JSONRPC: "2.0", Result: payload},
	)
	if dec.Action != core.ActionAllow {
		t.Fatalf("expected idempotent ActionAllow, got %+v", dec)
	}
}

func TestHighEntropyPreservesWhitespaceAndSkipsRedactedTags(t *testing.T) {
	vaultKey := "ProdApiKey_9xK2mQ8zR4vL7wN"
	m := BuildMatcher(map[string]string{
		vaultKey: "actual_vault_secret_value",
	})
	r := &Redactor{
		getConfig: func() *config.Config { return &config.Config{} },
		matcher:   m,
	}

	highEnt := "Xy9#Km2!Qp8$Zv4@Ln7&Rw5*Tc3^Gb6%"
	in := "line1:\tactual_vault_secret_value\n" +
		"  line2: (\"" + highEnt + "\"),\n" +
		"  uuid=550e8400-e29b-41d4-a716-446655440000\n" +
		"  path=/var/log/outpost/service.log\n" +
		"  url=https://example.com/v1/items/abcdef123456\n" +
		"  hex=0123456789abcdef0123456789abcdef"

	got := r.RedactText(in)
	want := "line1:\t[REDACTED:vault:" + vaultKey + "]\n" +
		"  line2: (\"[REDACTED:high_entropy]\"),\n" +
		"  uuid=550e8400-e29b-41d4-a716-446655440000\n" +
		"  path=/var/log/outpost/service.log\n" +
		"  url=https://example.com/v1/items/abcdef123456\n" +
		"  hex=0123456789abcdef0123456789abcdef"
	if got != want {
		t.Fatalf("whitespace/redaction mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestStructuredURLAndPathEntropyRedaction(t *testing.T) {
	hits := make(map[string]struct{})
	secretSeg := "Xy9Km2Qp8Zv4Ln7Rw5Tc3Gb6Hp1Nd8Ws"
	in := "https://api.example.com/v1/" + secretSeg + "?sig=" + secretSeg
	got, changed := redactString(in, nil, defaultEntropyThreshold, hits)
	if !changed {
		t.Fatalf("expected structured URL high-entropy segments redacted")
	}
	want := "https://api.example.com/v1/[REDACTED:high_entropy]?sig=[REDACTED:high_entropy]"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, ok := hits["high_entropy"]; !ok {
		t.Fatalf("expected high_entropy hit recorded, got %v", hits)
	}
}

func TestBase64LeafRedactionAndOffsetAlignment(t *testing.T) {
	m := BuildMatcher(map[string]string{
		"api_tok": "vault_prod_secret_987654",
	})

	// Test byte offsets 0, 1, and 2 (mod 3). Offset 0 triggers aligned vault
	// replacement directly; offsets 1 and 2 test misaligned Base64 decoding.
	for _, prefix := range []string{"", "a", "ab"} {
		plain := prefix + " header key=vault_prod_secret_987654 tail"
		encoded := base64.StdEncoding.EncodeToString([]byte(plain))
		hits := make(map[string]struct{})
		got, changed := redactString(
			"blob="+encoded,
			m,
			defaultEntropyThreshold,
			hits,
		)
		if !changed || strings.Contains(got, "[REDACTED:high_entropy]") {
			t.Fatalf("offset %d: bad redaction (%q, %v)", len(prefix), got, changed)
		}
		if len(prefix) == 0 {
			if !strings.Contains(got, "[REDACTED:vault:api_tok]") {
				t.Fatalf("offset 0: expected aligned vault tag in %q", got)
			}
			continue
		}
		reEncoded := strings.TrimPrefix(got, "blob=")
		decoded, err := base64.StdEncoding.DecodeString(reEncoded)
		if err != nil {
			t.Fatalf("offset %d: invalid re-encoded Base64 %q: %v",
				len(prefix), reEncoded, err)
		}
		if strings.Contains(string(decoded), "vault_prod_secret_987654") ||
			!strings.Contains(string(decoded), "[REDACTED:vault:api_tok]") {
			t.Fatalf("offset %d: unexpected decoded payload %q", len(prefix), string(decoded))
		}
		// Also verify standalone misaligned token without `blob=` prefix.
		gotBare, changedBare := redactString(
			encoded, m, defaultEntropyThreshold, make(map[string]struct{}),
		)
		if !changedBare || strings.Contains(gotBare, "[REDACTED:high_entropy]") {
			t.Fatalf("offset %d bare: got (%q, %v)", len(prefix), gotBare, changedBare)
		}
	}

	// Non-vault credential inside Base64 is scrubbed and re-encoded too.
	awsPlain := "key=AKIAIOSFODNN7EXAMPLE end"
	awsB64 := base64.StdEncoding.EncodeToString([]byte(awsPlain))
	gotAWS, changedAWS := redactString(
		"blob="+awsB64, m, defaultEntropyThreshold, make(map[string]struct{}),
	)
	decAWS, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(gotAWS, "blob="))
	if !changedAWS || err != nil ||
		string(decAWS) != "key=[REDACTED:aws_key] end" {
		t.Fatalf("Base64 regex scrub failed: got=%q dec=%q err=%v",
			gotAWS, string(decAWS), err)
	}

	// Benign printable Base64 text without secrets stays readable.
	benignB64 := base64.RawURLEncoding.EncodeToString(
		[]byte("Routine build status report: all tests passed."),
	)
	hits := make(map[string]struct{})
	if got, changed := redactString(
		benignB64, m, defaultEntropyThreshold, hits,
	); changed || got != benignB64 {
		t.Fatalf("benign printable Base64 falsely modified: (%q, %v)", got, changed)
	}

	// Non-printable opaque Base64 high-entropy token is still redacted.
	opaqueBytes := make([]byte, 30)
	for i := range opaqueBytes {
		opaqueBytes[i] = byte(0x80 + i*7)
	}
	opaqueTok := base64.StdEncoding.EncodeToString(opaqueBytes)
	gotOpaque, changedOpaque := redactString(
		opaqueTok, m, defaultEntropyThreshold, make(map[string]struct{}),
	)
	if !changedOpaque || gotOpaque != "[REDACTED:high_entropy]" {
		t.Fatalf("expected opaque high-entropy token redacted, got (%q, %v)",
			gotOpaque, changedOpaque)
	}
}

func TestDetectHighConfidenceSecret(t *testing.T) {
	m := BuildMatcher(map[string]string{
		"vault_api": "my_vault_secret_12345",
	})
	pemBlock := "-----BEGIN PRIVATE KEY-----\nMIIBVw==\n-----END PRIVATE KEY-----"
	outpostTok := "op_live_" + strings.Repeat("a1", 16)

	cases := []struct {
		name     string
		in       string
		wantKind string
		wantHit  bool
	}{
		{name: "empty", in: "", wantHit: false},
		{
			name:     "vault secret",
			in:       "Bearer my_vault_secret_12345",
			wantKind: "vault:vault_api",
			wantHit:  true,
		},
		{name: "outpost token", in: "auth " + outpostTok, wantKind: "outpost_token", wantHit: true},
		{name: "pem block", in: pemBlock, wantKind: "pem_key", wantHit: true},
		{name: "high entropy benign", in: "Xy9#Km2!Qp8$Zv4@Ln7&Rw5*Tc3^Gb6%", wantHit: false},
		{name: "normal string", in: "just a regular command argument", wantHit: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, ok := detectHighConfidenceSecret(tc.in, m)
			if ok != tc.wantHit || kind != tc.wantKind {
				t.Fatalf("got (%q, %v), want (%q, %v)",
					kind, ok, tc.wantKind, tc.wantHit)
			}
		})
	}
}
