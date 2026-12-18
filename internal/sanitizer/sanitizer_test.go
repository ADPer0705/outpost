package sanitizer

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/core"
)

// === Sanitizer Tests =========================================================

func TestSanitizeTextStripsHiddenUnicodeAndANSI(t *testing.T) {
	// Embed Tags ("evil"), bidi U+202E, zero-width U+200B, variation selector
	// U+FE0E, and ANSI CSI/OSC sequences.
	tagPayload := string([]rune{0xE0065, 0xE0076, 0xE0069, 0xE006C})
	input := "safe\u200b text\u202e " + tagPayload +
		"\ufe0e \x1b[31mred\x1b[0m \x1b]0;spoof\x07done\nline2"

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
		Result: json.RawMessage(
			`{"content":[{"type":"text","text":"ok\u200B\u202E\u001b[2Jignored"}]}`,
		),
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
	// Clean non-ASCII UTF-8 takes zero heap allocations.
	cleanUTF8 := "café 日本語 — ok\nline2\tindent"
	allocs := testing.AllocsPerRun(100, func() {
		out, n, kinds := SanitizeText(cleanUTF8)
		if out != cleanUTF8 || n != 0 || kinds != nil {
			t.Fatalf("unexpected mutation on clean UTF-8: (%q, %d, %v)",
				out, n, kinds)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on clean UTF-8, got %.1f", allocs)
	}

	// DCS, OSC-ST, 8-bit ST, truncated CSI, Fe/bare ESC, C0/C1, deprecated
	// format controls, interlinear controls, and invalid UTF-8 are stripped.
	dirty := "a\x1bPignored\x1b\\b\x1b]2;title\x1b\\c" +
		"\x1b]0;st8\xc2\x9cd\x1b[31\ne\x1bM\x00\x7f\u0085\u009b" +
		"\u2061\u206a\u206f\ufff9\ufffbf\xff\x1b"
	cleaned, stripped, kinds := SanitizeText(dirty)
	if cleaned != "abcd\nef" {
		t.Fatalf("cleaned = %q, want %q", cleaned, "abcd\nef")
	}
	if stripped == 0 {
		t.Fatal("expected stripped > 0")
	}
	for _, wantKind := range []string{
		"ansi_escape", "control_char", "invalid_utf8", "zero_width",
	} {
		if !slices.Contains(kinds, wantKind) {
			t.Fatalf("missing kind %q in %v", wantKind, kinds)
		}
	}
}

func TestSanitizeJSONFastPathCollisionAndFailOpen(t *testing.T) {
	// Clean printable ASCII JSON with safe escapes takes zero heap allocs.
	cleanASCII := json.RawMessage(
		"{\"content\":[{\"text\":\"ok\\n\\t\\\\\\\"/line\"}],\"n\":1}",
	)
	allocs := testing.AllocsPerRun(100, func() {
		out, n, kinds := SanitizeJSON(cleanASCII)
		if n != 0 || kinds != nil || string(out) != string(cleanASCII) {
			t.Fatalf("unexpected change on clean ASCII JSON: (%q, %d, %v)",
				out, n, kinds)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on clean ASCII JSON, got %.1f", allocs)
	}

	// JSON containing \b or \f control escapes falls back to slow path.
	ctrlRaw := json.RawMessage(`{"msg":"a\bb\fc"}`)
	ctrlOut, ctrlN, ctrlKinds := SanitizeJSON(ctrlRaw)
	if ctrlN != 2 || !slices.Equal(ctrlKinds, []string{"control_char"}) ||
		string(ctrlOut) != `{"msg":"abc"}` {
		t.Fatalf("expected \\b/\\f stripped, got (%q, %d, %v)",
			ctrlOut, ctrlN, ctrlKinds)
	}

	// Dirty key "role\u200b" must NOT overwrite existing clean key "role";
	// multiple dirty keys targeting the same clean name resolve sortedly.
	raw := json.RawMessage(
		`{"role":"user","role\u200b":"admin","x\u200c":"first",` +
			`"x\u200b":"second","count":9007199254740993,"html":"<b>ok</b>"}`,
	)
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
	if parsed["x"] != "second" {
		t.Fatalf("expected lexicographically first dirty key x\\u200b to win, got %v",
			parsed["x"])
	}
	if !strings.Contains(string(out), "9007199254740993") {
		t.Fatalf("large integer precision lost: %s", out)
	}
	if !strings.Contains(string(out), "<b>ok</b>") {
		t.Fatalf("HTML escaping should be disabled: %s", out)
	}

	// Empty, invalid, trailing-backslash, and multi-value JSON fail open.
	for _, bad := range []json.RawMessage{
		nil,
		json.RawMessage(`   `),
		json.RawMessage(`not json \u200b`),
		json.RawMessage(`{"a":"bad\`),
		json.RawMessage(`{"a":"x\u200b"}{"b":1}`),
	} {
		got, stripped, _ := SanitizeJSON(bad)
		if stripped != 0 || string(got) != string(bad) {
			t.Fatalf("expected fail-open for %q, got (%q, %d)",
				bad, got, stripped)
		}
	}
}

func TestInterceptorSanitizesJSONRPCErrorAndLifecycle(t *testing.T) {
	var nilIC *Interceptor
	if nilIC.Name() != "sanitizer" {
		t.Fatalf("unexpected nil Name(): %q", nilIC.Name())
	}
	if dec := nilIC.OnRequest(
		context.Background(),
		&core.CallContext{},
	); dec.Action != core.ActionAllow {
		t.Fatalf("expected nil OnRequest ActionAllow, got %+v", dec)
	}
	if dec := nilIC.OnResponse(
		context.Background(), nil, nil,
	); dec.Action != core.ActionAllow {
		t.Fatalf("expected nil resp ActionAllow, got %+v", dec)
	}

	ic := NewInterceptor()
	if dec := ic.OnResponse(
		context.Background(),
		nil,
		&core.JSONRPCMessage{JSONRPC: "2.0"},
	); dec.Action != core.ActionAllow {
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
	if call.Labels["sanitized_count"] == "" ||
		call.Labels["sanitized_kinds"] == "" {
		t.Fatalf("expected sanitizer labels set, got %+v", call.Labels)
	}
}

func BenchmarkSanitizeCleanText(b *testing.B) {
	txt := "func main() { fmt.Println(\"hello world\") } " +
		"// normal source file contents without control characters"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = SanitizeText(txt)
	}
}

func BenchmarkSanitizeCleanJSON(b *testing.B) {
	raw := json.RawMessage(
		`{"content":[{"type":"text","text":"normal tool output line\nnext"}]}`,
	)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = SanitizeJSON(raw)
	}
}

func BenchmarkSanitizeDirtyJSON(b *testing.B) {
	raw := json.RawMessage(
		`{"content":[{"type":"text","text":` +
			`"hello\u200B\u202E\u001b[31mworld\u001b[0m"}]}`,
	)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = SanitizeJSON(raw)
	}
}
