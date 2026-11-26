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
