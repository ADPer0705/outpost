package dlp

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// === Matcher Tests ===========================================================

func TestMatcherEncodingsOverlapsAndShortSecrets(t *testing.T) {
	// Nil/empty matcher and short inputs are no-ops.
	var nilMatcher *Matcher
	if got, keys := nilMatcher.Redact("secret_value"); got != "secret_value" ||
		keys != nil {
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

	// Identical spans resolve deterministically to lexicographically first key.
	outDup, keysDup := m.Redact("val=identical_secret_val")
	if outDup != "val=[REDACTED:vault:dup_a]" {
		t.Fatalf("expected deterministic dup_a tie-breaker, got %q", outDup)
	}
	if !reflect.DeepEqual(keysDup, []string{"dup_a"}) {
		t.Fatalf("expected [dup_a], got %v", keysDup)
	}
}

func TestMatcherHexAndFindFirst(t *testing.T) {
	shortSecret := "short_9char"
	longSecret := "long_secret_12" // >= 12 bytes enables hex variants.
	entries := map[string]string{
		"short_hex": shortSecret,
		"long_hex":  longSecret,
	}
	// Shared-prefix branching keys exercise binary-search edge insertion.
	for _, ch := range "zyxwvu0987654321" {
		entries["branch_"+string(ch)] = "shared_pref_" + string(ch) + "_tok"
	}
	m := BuildMatcher(entries)

	hexShort := hex.EncodeToString([]byte(shortSecret))
	if key, ok := m.FindFirst(hexShort); ok {
		t.Fatalf("expected <12 byte hex skipped, matched %q", key)
	}

	hexLower := hex.EncodeToString([]byte(longSecret))
	hexUpper := strings.ToUpper(hexLower)
	out, keys := m.Redact("a=" + hexLower + " b=" + hexUpper)
	if out != "a=[REDACTED:vault:long_hex] b=[REDACTED:vault:long_hex]" {
		t.Fatalf("hex redaction mismatch: %q", out)
	}
	if !reflect.DeepEqual(keys, []string{"long_hex"}) {
		t.Fatalf("expected [long_hex], got %v", keys)
	}

	if k, ok := m.FindFirst("payload shared_pref_5_tok end"); !ok || k != "branch_5" {
		t.Fatalf("FindFirst branch_5 got (%q, %v)", k, ok)
	}
	if k, ok := m.FindFirst("short"); ok || k != "" {
		t.Fatalf("FindFirst short got (%q, %v)", k, ok)
	}
	var nilMatcher *Matcher
	if k, ok := nilMatcher.FindFirst(longSecret); ok || k != "" {
		t.Fatalf("nil FindFirst got (%q, %v)", k, ok)
	}
}
