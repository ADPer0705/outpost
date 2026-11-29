package sanitizer

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/core"
)

func TestSanitizeTextStripsHiddenUnicodeAndANSI(t *testing.T) {
	// Embed Unicode Tags ("evil"), bidi override U+202E, zero-width U+200B, variation selector U+FE0E, and ANSI CSI/OSC.
	tagPayload := string([]rune{0xE0065, 0xE0076, 0xE0069, 0xE006C})
	input := "safe\u200b text\u202e " + tagPayload + "\ufe0e \x1b[31mred\x1b[0m \x1b]0;spoof\x07done\nline2"

	cleaned, stripped, kinds := SanitizeText(input)
	if stripped == 0 {
		t.Fatal("expected hidden chars and ANSI escapes to be stripped")
	}
	want := "safe text  red done\nline2"
	if cleaned != want {
		t.Fatalf("cleaned = %q, want %q (kinds=%v)", cleaned, want, kinds)
	}
	for _, r := range cleaned {
		if r >= 0xE0000 && r <= 0xE007F {
			t.Fatalf("surviving unicode tag rune %U", r)
		}
	}
	if strings.Contains(cleaned, "\x1b") {
		t.Fatalf("surviving ESC byte in %q", cleaned)
	}
}

func TestSanitizeJSONInterceptor(t *testing.T) {
	ic := NewInterceptor()
	call := &core.CallContext{Labels: map[string]string{}}
	resp := &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Result:  json.RawMessage(`{"content":[{"type":"text","text":"ok\u200B\u202E\u001b[2Jignored"}]}`),
	}

	dec := ic.OnResponse(context.Background(), call, resp)
	if dec.Action != core.ActionMutate {
		t.Fatalf("expected ActionMutate, got %+v", dec)
	}
	if !json.Valid(resp.Result) {
		t.Fatalf("sanitized JSON invalid: %s", resp.Result)
	}
	if !strings.Contains(string(resp.Result), `"okignored"`) {
		t.Fatalf("unexpected sanitized result: %s", resp.Result)
	}
}

func TestSanitizeTextCleanUTF8ZeroAllocsAndExtraClasses(t *testing.T) {
	// Clean non-ASCII UTF-8 (accented, CJK, punctuation) takes zero heap allocations.
	cleanUTF8 := "café 日本語 — ok\nline2\tindent"
	allocs := testing.AllocsPerRun(100, func() {
		out, n, kinds := SanitizeText(cleanUTF8)
		if out != cleanUTF8 || n != 0 || kinds != nil {
			t.Fatalf("unexpected mutation on clean UTF-8: (%q, %d, %v)", out, n, kinds)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on clean UTF-8, got %.1f", allocs)
	}

	// DCS, OSC-ST, C0/C1 controls, invisible math operators (U+2061..U+2064), and invalid UTF-8 are stripped.
	dirty := "a\x1bPignored\x1b\\b\x1b]2;title\x1b\\c\x00\x7f\u0085\u009b\u2061\u2062\u2063\u2064d\xff"
	cleaned, stripped, kinds := SanitizeText(dirty)
	if cleaned != "abcd" {
		t.Fatalf("cleaned = %q, want %q", cleaned, "abcd")
	}
	if stripped == 0 {
		t.Fatal("expected stripped > 0")
	}
	for _, wantKind := range []string{"ansi_escape", "control_char", "invalid_utf8", "zero_width"} {
		found := false
		for _, k := range kinds {
			if k == wantKind {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing kind %q in %v", wantKind, kinds)
		}
	}
}

func TestSanitizeJSONKeyCollisionAndFailOpen(t *testing.T) {
	// Dirty key "role\u200b" must NOT overwrite existing clean key "role".
	raw := json.RawMessage(`{"role":"user","role\u200b":"admin","count":9007199254740993,"html":"<b>ok</b>"}`)
	out, n, kinds := SanitizeJSON(raw)
	if n == 0 || len(kinds) == 0 {
		t.Fatalf("expected dirty key stripped, got n=%d kinds=%v", n, kinds)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal sanitized output: %v", err)
	}
	if parsed["role"] != "user" {
		t.Fatalf("dirty key overwrote clean key: got %v", parsed["role"])
	}
	if !strings.Contains(string(out), "9007199254740993") {
		t.Fatalf("large integer precision lost: %s", out)
	}
	if !strings.Contains(string(out), "<b>ok</b>") {
		t.Fatalf("HTML escaping should be disabled: %s", out)
	}

	// Empty, invalid, and multi-value JSON fail open unchanged.
	for _, bad := range []json.RawMessage{
		nil,
		json.RawMessage(`   `),
		json.RawMessage(`not json \u200b`),
		json.RawMessage(`{"a":"x\u200b"}{"b":1}`),
	} {
		got, stripped, _ := SanitizeJSON(bad)
		if stripped != 0 || string(got) != string(bad) {
			t.Fatalf("expected fail-open for %q, got (%q, %d)", bad, got, stripped)
		}
	}
}

func TestInterceptorSanitizesJSONRPCErrorAndLifecycle(t *testing.T) {
	ic := NewInterceptor()
	if ic.Name() != "sanitizer" {
		t.Fatalf("unexpected Name(): %q", ic.Name())
	}
	if dec := ic.OnRequest(context.Background(), &core.CallContext{}); dec.Action != core.ActionAllow {
		t.Fatalf("expected OnRequest ActionAllow, got %+v", dec)
	}
	if dec := ic.OnResponse(context.Background(), nil, nil); dec.Action != core.ActionAllow {
		t.Fatalf("expected nil resp ActionAllow, got %+v", dec)
	}
	if dec := ic.OnResponse(context.Background(), nil, &core.JSONRPCMessage{JSONRPC: "2.0"}); dec.Action != core.ActionAllow {
		t.Fatalf("expected empty resp ActionAllow, got %+v", dec)
	}

	call := &core.CallContext{Labels: map[string]string{}}
	resp := &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Error: &core.JSONRPCError{
			Code:    -32000,
			Message: "bad\u200b input\x1b[31m!",
			Data:    json.RawMessage(`{"detail":"err\u202e"}`),
		},
	}
	dec := ic.OnResponse(context.Background(), call, resp)
	if dec.Action != core.ActionMutate {
		t.Fatalf("expected ActionMutate on dirty Error, got %+v", dec)
	}
	if resp.Error.Message != "bad input!" {
		t.Fatalf("unexpected sanitized error message: %q", resp.Error.Message)
	}
	if string(resp.Error.Data) != `{"detail":"err"}` {
		t.Fatalf("unexpected sanitized error data: %s", resp.Error.Data)
	}
	if call.Labels["sanitized_count"] == "" || call.Labels["sanitized_kinds"] == "" {
		t.Fatalf("expected sanitizer labels set, got %+v", call.Labels)
	}
}

func BenchmarkSanitizeCleanText(b *testing.B) {
	txt := "func main() { fmt.Println(\"hello world\") } // normal source file contents without control characters"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = SanitizeText(txt)
	}
}

func BenchmarkSanitizeDirtyJSON(b *testing.B) {
	raw := json.RawMessage(`{"content":[{"type":"text","text":"hello\u200B\u202E\u001b[31mworld\u001b[0m"}]}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = SanitizeJSON(raw)
	}
}
