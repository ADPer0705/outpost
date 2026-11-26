package sanitizer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/core"
)

// SanitizeText removes invisible Unicode smuggling characters (Tags, Bidi
// overrides, zero-width joiners, variation selectors) and ANSI/C0 control
// escape sequences in a single linear pass.
func SanitizeText(s string) (cleaned string, stripped int, kinds []string) {
	if s == "" {
		return s, 0, nil
	}

	// Zero-allocation ASCII fast path.
	fastOK := true
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x80 || b == 0x1b || b == 0x7f || (b < 0x20 && b != '\n' && b != '\r' && b != '\t') {
			fastOK = false
			break
		}
	}
	if fastOK {
		return s, 0, nil
	}

	var (
		buf  strings.Builder
		seen = make(map[string]struct{})
		i    = 0
	)
	buf.Grow(len(s))

	record := func(kind string, count int) {
		stripped += count
		seen[kind] = struct{}{}
	}

	for i < len(s) {
		if s[i] == 0x1b {
			end := skipANSISequence(s, i)
			record("ansi_escape", end-i)
			i = end
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			record("invalid_utf8", 1)
			i++
			continue
		}

		if kind, drop := classifyDangerousRune(r); drop {
			record(kind, 1)
			i += size
			continue
		}

		buf.WriteRune(r)
		i += size
	}

	if stripped == 0 {
		return s, 0, nil
	}
	for k := range seen {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return buf.String(), stripped, kinds
}

func skipANSISequence(s string, start int) int {
	n := len(s)
	if start+1 >= n {
		return n
	}
	next := s[start+1]
	switch next {
	case '[': // CSI: ESC [ params final-byte(0x40..0x7E)
		for j := start + 2; j < n; j++ {
			if s[j] >= 0x40 && s[j] <= 0x7E {
				return j + 1
			}
		}
		return n
	case ']': // OSC: ESC ] ... (BEL or ESC \)
		for j := start + 2; j < n; j++ {
			if s[j] == 0x07 {
				return j + 1
			}
			if s[j] == 0x1b && j+1 < n && s[j+1] == '\\' {
				return j + 2
			}
		}
		return n
	case 'P', '^', '_', 'X': // DCS, PM, APC, SOS: ESC X ... ESC \
		for j := start + 2; j < n; j++ {
			if s[j] == 0x1b && j+1 < n && s[j+1] == '\\' {
				return j + 2
			}
		}
		return n
	default:
		if next >= 0x40 && next <= 0x5F {
			return start + 2
		}
		return start + 1
	}
}

func classifyDangerousRune(r rune) (string, bool) {
	switch {
	case r >= 0xE0000 && r <= 0xE007F:
		return "unicode_tag", true
	case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF):
		return "variation_selector", true
	case r == 0x061C || r == 0x200E || r == 0x200F || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
		return "bidi_control", true
	case r == 0x00AD || r == 0x034F || r == 0x180E || (r >= 0x200B && r <= 0x200D) || r == 0x2060 || r == 0xFEFF:
		return "zero_width", true
	case r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r < 0x20 && r != '\n' && r != '\r' && r != '\t'):
		return "control_char", true
	default:
		return "", false
	}
}

// SanitizeJSON recursively strips hidden Unicode and ANSI sequences from every
// JSON string literal while keeping JSON structure and numbers intact.
func SanitizeJSON(raw json.RawMessage) (out json.RawMessage, stripped int, kinds []string) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw, 0, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return raw, 0, nil
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return raw, 0, nil
	}

	seen := make(map[string]struct{})
	sanitizedVal, count := sanitizeValue(val, seen)
	if count == 0 {
		return raw, 0, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(sanitizedVal); err != nil {
		return raw, 0, nil
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})

	for k := range seen {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return json.RawMessage(b), count, kinds
}

func sanitizeValue(v any, seen map[string]struct{}) (any, int) {
	switch x := v.(type) {
	case string:
		cleaned, n, kinds := SanitizeText(x)
		for _, k := range kinds {
			seen[k] = struct{}{}
		}
		return cleaned, n
	case []any:
		total := 0
		for i := range x {
			nv, n := sanitizeValue(x[i], seen)
			x[i] = nv
			total += n
		}
		return x, total
	case map[string]any:
		total := 0
		updated := make(map[string]any, len(x))
		for k, val := range x {
			ck, nk, kinds := SanitizeText(k)
			for _, kind := range kinds {
				seen[kind] = struct{}{}
			}
			nv, nvCount := sanitizeValue(val, seen)
			updated[ck] = nv
			total += nk + nvCount
		}
		return updated, total
	default:
		return v, 0
	}
}

// Interceptor sanitizes outbound tool responses before LLM ingestion.
type Interceptor struct{}

func NewInterceptor() *Interceptor { return &Interceptor{} }

func (i *Interceptor) Name() string { return "sanitizer" }

func (i *Interceptor) OnRequest(_ context.Context, _ *core.CallContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

func (i *Interceptor) OnResponse(_ context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if resp == nil || len(resp.Result) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	cleaned, stripped, kinds := SanitizeJSON(resp.Result)
	if stripped == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	resp.Result = cleaned
	if call != nil && call.Labels != nil {
		call.Labels["sanitized_count"] = fmt.Sprintf("%d", stripped)
		call.Labels["sanitized_kinds"] = strings.Join(kinds, ",")
	}
	return core.Decision{
		Action: core.ActionMutate,
		Reason: fmt.Sprintf("stripped %d hidden chars (%s)", stripped, strings.Join(kinds, ",")),
	}
}
