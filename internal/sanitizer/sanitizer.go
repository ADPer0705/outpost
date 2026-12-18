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

// === Text sanitization =======================================================

// SanitizeText removes invisible Unicode smuggling characters (Tags, Bidi
// overrides, zero-width/invisible/interlinear operators, variation selectors)
// and ANSI/C0/C1 control escape sequences in a single linear pass.
//
// In the proxy, `SanitizeJSON` calls SanitizeText on every JSON string and
// key, [Interceptor.OnResponse] calls it on `resp.Error.Message`,
// `internal/discovery` calls it on tool metadata, and `internal/hitl` calls it
// on operator notifications.
//
// Clean ASCII and clean UTF-8 inputs return `(s, 0, nil)` with zero heap
// allocations; `kinds` is deduplicated and sorted lexicographically when
// `stripped > 0`.
func SanitizeText(s string) (cleaned string, stripped int, kinds []string) {
	if s == "" {
		return s, 0, nil
	}

	// Zero-allocation ASCII fast path.
	fastOK := true
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x80 || b == 0x1b || b == 0x7f ||
			(b < 0x20 && b != '\n' && b != '\r' && b != '\t') {
			fastOK = false
			break
		}
	}
	if fastOK {
		return s, 0, nil
	}

	var (
		buf     strings.Builder
		seen    map[string]struct{}
		started bool
		i       = 0
	)

	record := func(kind string, count int, at int) {
		if !started {
			started = true
			buf.Grow(len(s))
			buf.WriteString(s[:at])
			seen = make(map[string]struct{})
		}
		stripped += count
		seen[kind] = struct{}{}
	}

	for i < len(s) {
		if s[i] == 0x1b {
			end := skipANSISequence(s, i)
			record("ansi_escape", end-i, i)
			i = end
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			record("invalid_utf8", 1, i)
			i++
			continue
		}

		if kind, drop := classifyDangerousRune(r); drop {
			record(kind, 1, i)
			i += size
			continue
		}

		if started {
			buf.WriteRune(r)
		}
		i += size
	}

	if stripped == 0 {
		return s, 0, nil
	}
	kinds = make([]string, 0, len(seen))
	for k := range seen {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return buf.String(), stripped, kinds
}

// === JSON sanitization =======================================================

// dirtyKeyEntry captures a JSON object key whose raw text contained stripped
// sequences alongside its cleaned key name and sanitized value.
type dirtyKeyEntry struct {
	origKey string
	clean   string
	val     any
}

// SanitizeJSON recursively strips hidden Unicode and ANSI sequences from every
// JSON string value and object key while preserving JSON structure and
// numbers.
//
// In the proxy, [Interceptor.OnResponse] runs SanitizeJSON on `resp.Result`
// and `resp.Error.Data`, and `internal/discovery` runs it on tool `InputSchema`
// and `Annotations` before compilation and TOFU pinning.
//
// Clean printable ASCII JSON inputs take a zero-allocation fast path. Empty,
// invalid, or multi-value JSON inputs fail open and return `(raw, 0, nil)`.
// Numbers are preserved via `UseNumber`, HTML escaping is disabled, and dirty
// object keys never overwrite existing clean keys.
func SanitizeJSON(raw json.RawMessage) (out json.RawMessage, stripped int, kinds []string) {
	if len(bytes.TrimSpace(raw)) == 0 || isCleanASCIIJSON(raw) {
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

	kinds = make([]string, 0, len(seen))
	for k := range seen {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return json.RawMessage(b), count, kinds
}

// === Interceptor =============================================================

// Interceptor sanitizes outbound tool responses before DLP, session risk,
// taint extraction, and LLM ingestion.
//
// In the proxy, Interceptor implements `interceptor.Interceptor` as the
// innermost response handler of `interceptor.Pipeline` (`internal/daemon`),
// running before `internal/dlp`, `internal/session`, `internal/taint`, and
// `internal/ratelimit`.
//
// Interceptor is stateless, zero-sized, and safe for concurrent use (including
// on nil receivers).
type Interceptor struct{}

// NewInterceptor constructs a stateless [Interceptor].
//
// In the proxy, `internal/daemon` registers NewInterceptor at the end of
// `interceptor.Pipeline` so it runs first on outbound responses.
func NewInterceptor() *Interceptor { return &Interceptor{} }

// Name returns the interceptor identifier `"sanitizer"`.
//
// In the proxy, `interceptor.Pipeline` uses Name for logging, audit
// attribution, and diagnostics. This value is constant and does not allocate.
func (i *Interceptor) Name() string { return "sanitizer" }

// OnRequest is a pass-through that always returns [core.ActionAllow].
//
// In the proxy, inbound request arguments are unwrapped and validated by
// `internal/inspector`, `internal/dlp`, and `internal/taint` rather than
// sanitized here.
func (i *Interceptor) OnRequest(_ context.Context, _ *core.CallContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

// OnResponse recursively strips hidden Unicode and ANSI control sequences from
// `resp.Result` and `resp.Error` (`Message` and `Data`).
//
// In the proxy, OnResponse runs first on the reverse pass of
// `interceptor.Pipeline` so downstream interceptors (`internal/dlp`,
// `internal/session`, `internal/taint`) and the MCP client see clean text.
//
// When characters are stripped, it updates `resp` in place, records totals and
// sorted kinds in `call.Labels["sanitized_count"]` and
// `call.Labels["sanitized_kinds"]`, and returns [core.ActionMutate]. Nil or
// empty payloads and non-JSON results pass through with [core.ActionAllow].
func (i *Interceptor) OnResponse(
	_ context.Context,
	call *core.CallContext,
	resp *core.JSONRPCMessage,
) core.Decision {
	if resp == nil || (len(resp.Result) == 0 && resp.Error == nil) {
		return core.Decision{Action: core.ActionAllow}
	}

	totalStripped := 0
	var kindSet map[string]struct{}
	addKinds := func(ks []string) {
		if len(ks) == 0 {
			return
		}
		if kindSet == nil {
			kindSet = make(map[string]struct{}, len(ks))
		}
		for _, k := range ks {
			kindSet[k] = struct{}{}
		}
	}

	if len(resp.Result) > 0 {
		cleaned, n, kinds := SanitizeJSON(resp.Result)
		if n > 0 {
			resp.Result = cleaned
			totalStripped += n
			addKinds(kinds)
		}
	}
	if resp.Error != nil {
		if resp.Error.Message != "" {
			cleaned, n, kinds := SanitizeText(resp.Error.Message)
			if n > 0 {
				resp.Error.Message = cleaned
				totalStripped += n
				addKinds(kinds)
			}
		}
		if len(resp.Error.Data) > 0 {
			cleaned, n, kinds := SanitizeJSON(resp.Error.Data)
			if n > 0 {
				resp.Error.Data = cleaned
				totalStripped += n
				addKinds(kinds)
			}
		}
	}

	if totalStripped == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	kinds := make([]string, 0, len(kindSet))
	for k := range kindSet {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)

	if call != nil && call.Labels != nil {
		call.Labels["sanitized_count"] = fmt.Sprintf("%d", totalStripped)
		call.Labels["sanitized_kinds"] = strings.Join(kinds, ",")
	}
	return core.Decision{
		Action: core.ActionMutate,
		Reason: fmt.Sprintf(
			"stripped %d hidden chars (%s)",
			totalStripped,
			strings.Join(kinds, ","),
		),
	}
}

// === Helpers =================================================================

// skipANSISequence returns the byte index immediately after an ANSI escape
// sequence starting at start, supporting CSI, OSC, DCS/PM/APC/SOS, 8-bit ST
// (`\xC2\x9C`), and 7-bit Fe escapes while bounding truncated CSI sequences.
func skipANSISequence(s string, start int) int {
	n := len(s)
	if start+1 >= n {
		return n
	}
	next := s[start+1]
	switch next {
	case '[': // CSI: ESC [ params (0x20..0x3F) final-byte (0x40..0x7E)
		for j := start + 2; j < n; j++ {
			b := s[j]
			if b < 0x20 || b >= 0x7f {
				return j
			}
			if b >= 0x40 && b <= 0x7e {
				return j + 1
			}
		}
		return n
	case ']': // OSC: ESC ] ... (BEL, ESC \, or 8-bit ST)
		for j := start + 2; j < n; j++ {
			if s[j] == 0x07 {
				return j + 1
			}
			if (s[j] == 0x1b && j+1 < n && s[j+1] == '\\') ||
				(s[j] == 0xc2 && j+1 < n && s[j+1] == 0x9c) {
				return j + 2
			}
		}
		return n
	case 'P', '^', '_', 'X': // DCS, PM, APC, SOS: ESC X ... (ESC \ or 8-bit ST)
		for j := start + 2; j < n; j++ {
			if (s[j] == 0x1b && j+1 < n && s[j+1] == '\\') ||
				(s[j] == 0xc2 && j+1 < n && s[j+1] == 0x9c) {
				return j + 2
			}
		}
		return n
	default:
		if next >= 0x40 && next <= 0x5f {
			return start + 2
		}
		return start + 1
	}
}

// classifyDangerousRune maps invisible Unicode smuggling and control runes to
// their sanitizer category name.
func classifyDangerousRune(r rune) (string, bool) {
	switch {
	case r >= 0xE0000 && r <= 0xE007F:
		return "unicode_tag", true
	case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF):
		return "variation_selector", true
	case r == 0x061C || r == 0x200E || r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
		return "bidi_control", true
	case r == 0x00AD || r == 0x034F || r == 0x180E ||
		(r >= 0x200B && r <= 0x200D) || (r >= 0x2060 && r <= 0x2064) ||
		(r >= 0x206A && r <= 0x206F) || r == 0xFEFF ||
		(r >= 0xFFF9 && r <= 0xFFFB):
		return "zero_width", true
	case r == 0x7F || (r >= 0x80 && r <= 0x9F) ||
		(r < 0x20 && r != '\n' && r != '\r' && r != '\t'):
		return "control_char", true
	default:
		return "", false
	}
}

// isCleanASCIIJSON reports whether raw contains only printable ASCII (plus
// `\n`, `\r`, `\t`) and safe escapes (`\"`, `\\`, `\/`, `\n`, `\r`, `\t`),
// allowing [SanitizeJSON] to skip decoding cleanly.
func isCleanASCIIJSON(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b >= 0x80 || b == 0x1b || b == 0x7f ||
			(b < 0x20 && b != '\n' && b != '\r' && b != '\t') {
			return false
		}
		if b == '\\' {
			if i+1 >= len(raw) {
				return false
			}
			switch raw[i+1] {
			case '"', '\\', '/', 'n', 'r', 't':
				i++
			default:
				return false
			}
		}
	}
	return true
}

// sanitizeValue recursively strips hidden sequences inside parsed JSON nodes,
// preserving existing clean object keys against spoofed dirty-key collisions.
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
		var dirty []dirtyKeyEntry
		var dirtySet map[string]struct{}
		for k, val := range x {
			ck, nk, kinds := SanitizeText(k)
			for _, kind := range kinds {
				seen[kind] = struct{}{}
			}
			nv, nvCount := sanitizeValue(val, seen)
			total += nk + nvCount
			if nk > 0 {
				dirty = append(dirty, dirtyKeyEntry{origKey: k, clean: ck, val: nv})
				if dirtySet == nil {
					dirtySet = make(map[string]struct{})
				}
				dirtySet[k] = struct{}{}
			} else if nvCount > 0 {
				x[k] = nv
			}
		}
		if len(dirty) == 0 {
			return x, total
		}
		// Copy clean keys first so dirty keys cannot overwrite them.
		updated := make(map[string]any, len(x))
		for k, val := range x {
			if _, isDirty := dirtySet[k]; !isDirty {
				updated[k] = val
			}
		}
		sort.Slice(dirty, func(i, j int) bool {
			return dirty[i].origKey < dirty[j].origKey
		})
		for _, d := range dirty {
			if _, exists := updated[d.clean]; !exists {
				updated[d.clean] = d.val
			}
		}
		return updated, total
	default:
		return v, 0
	}
}
