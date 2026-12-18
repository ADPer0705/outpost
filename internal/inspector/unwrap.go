package inspector

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// =============================================================================
// Constants & tables
// =============================================================================

// Unwrapping traversal and decode safety bounds enforced by [UnwrapArguments]
// and [expandStringVariants].
const (
	maxUnwrapDepth    = 16
	maxUnwrapLeaves   = 1024
	maxDecodePasses   = 2
	maxDecodedVariant = 64 * 1024
)

// base64Encodings lists the Base64 alphabets and padding modes attempted by
// [tryDecodeBase64].
var base64Encodings = []*base64.Encoding{
	base64.StdEncoding,
	base64.RawStdEncoding,
	base64.URLEncoding,
	base64.RawURLEncoding,
}

// =============================================================================
// Types & unwrapping
// =============================================================================

// LeafValue holds one string parameter extracted from JSON tool arguments along
// with all recursively unwrapped encoding variants.
//
// In the proxy, [ArgInspector.OnRequest] iterates each LeafValue's Variants to
// catch obfuscated attacks, and `internal/taint` (`Store.OnRequest`) and
// `internal/dlp` (`Redactor.OnRequest`) inspect them for secret/taint checks.
//
// Raw preserves the original JSON string, JSONPath records its location (with
// `.<json>` markers for nested JSON-in-string values), and Variants always
// includes Raw as its first element followed by up to two BFS decode passes.
type LeafValue struct {
	Key      string
	JSONPath string
	Raw      string
	Variants []string
}

// UnwrapArguments extracts all string leaves from raw JSON tool arguments and
// expands up to two nested encoding layers per leaf.
//
// In the proxy, [ArgInspector.OnRequest] calls UnwrapArguments on `tools/call`
// requests, and `internal/taint` / `internal/dlp` call it to inspect decoded
// argument values before execution.
//
// Empty or invalid JSON inputs return nil. Traversal stops at `maxUnwrapDepth`
// (16) or `maxUnwrapLeaves` (1024) with sorted map keys for deterministic
// ordering, and decoded variants are deduplicated and capped at
// `maxDecodedVariant` (64 KiB) per candidate.
func UnwrapArguments(raw json.RawMessage) []LeafValue {
	if len(raw) == 0 {
		return nil
	}
	var root any
	if json.Unmarshal(raw, &root) != nil {
		return nil
	}
	var leaves []LeafValue
	walkArgs(root, "", "$", 0, &leaves)
	return leaves
}

// walkArgs recursively walks a decoded JSON node in deterministic sorted-key
// order, expanding each string leaf and any nested JSON embedded within it up
// to [maxUnwrapDepth] and [maxUnwrapLeaves].
func walkArgs(node any, key, path string, depth int, out *[]LeafValue) {
	if depth > maxUnwrapDepth || node == nil || len(*out) >= maxUnwrapLeaves {
		return
	}
	switch x := node.(type) {
	case string:
		variants := expandStringVariants(x)
		*out = append(*out, LeafValue{
			Key:      key,
			JSONPath: path,
			Raw:      x,
			Variants: variants,
		})
		// If the raw string or any decoded variant embeds JSON, unwrap it too.
		var seenJSON map[string]struct{}
		for _, v := range variants {
			trimmed := strings.TrimSpace(v)
			if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
				continue
			}
			if seenJSON == nil {
				seenJSON = make(map[string]struct{})
			}
			if _, ok := seenJSON[trimmed]; ok {
				continue
			}
			seenJSON[trimmed] = struct{}{}
			var nested any
			if json.Unmarshal([]byte(trimmed), &nested) == nil {
				walkArgs(nested, key, path+".<json>", depth+1, out)
			}
		}
	case []any:
		for _, item := range x {
			if len(*out) >= maxUnwrapLeaves {
				return
			}
			walkArgs(item, key, path+"[]", depth+1, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if len(*out) >= maxUnwrapLeaves {
				return
			}
			walkArgs(x[k], k, path+"."+k, depth+1, out)
		}
	}
}

// =============================================================================
// Decoding passes
// =============================================================================

// expandStringVariants runs up to [maxDecodePasses] breadth-first decoding
// passes over s, returning deduplicated candidates capped at
// [maxDecodedVariant] bytes.
func expandStringVariants(s string) []string {
	seen := map[string]struct{}{s: {}}
	variants := []string{s}

	queue := []string{s}
	for pass := 0; pass < maxDecodePasses && len(queue) > 0; pass++ {
		var next []string
		for _, cur := range queue {
			for _, cand := range decodeOnePass(cur) {
				if len(cand) == 0 || len(cand) > maxDecodedVariant {
					continue
				}
				if _, exists := seen[cand]; !exists {
					seen[cand] = struct{}{}
					variants = append(variants, cand)
					next = append(next, cand)
				}
			}
		}
		queue = next
	}
	return variants
}

// decodeOnePass applies one round of fullwidth folding, URL unescaping, HTML
// entity unescaping, Base64 decoding, and hex decoding to s.
func decodeOnePass(s string) []string {
	var out []string

	if fw := foldFullwidthASCII(s); fw != s {
		out = append(out, fw)
	}
	if strings.ContainsRune(s, '%') {
		if u, err := url.QueryUnescape(s); err == nil && u != s {
			out = append(out, u)
		}
		if p, err := url.PathUnescape(s); err == nil && p != s {
			out = append(out, p)
		}
	}
	if strings.ContainsRune(s, '&') {
		if h := html.UnescapeString(s); h != s {
			out = append(out, h)
		}
	}
	if dec, ok := tryDecodeBase64(s); ok {
		out = append(out, dec)
	}
	if dec, ok := tryDecodeHex(s); ok {
		out = append(out, dec)
	}
	return out
}

// foldFullwidthASCII converts fullwidth ASCII runes (`U+FF01..U+FF5E`) to
// standard ASCII bytes, returning s unchanged when none are present.
func foldFullwidthASCII(s string) string {
	changed := false
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteByte(byte(r - 0xFEE0))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// tryDecodeBase64 decodes s using standard or URL-safe Base64 encodings when
// the input length, whitespace absence, output size bound, and printable UTF-8
// ratio match plausible obfuscated text.
func tryDecodeBase64(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 12 || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", false
	}
	if base64.StdEncoding.DecodedLen(len(trimmed)) > maxDecodedVariant {
		return "", false
	}
	for _, enc := range base64Encodings {
		raw, err := enc.DecodeString(trimmed)
		if err == nil && len(raw) >= 4 && isMostlyPrintableUTF8(raw) {
			return string(raw), true
		}
	}
	return "", false
}

// tryDecodeHex decodes hexadecimal payloads (with optional `0x`/`0X` prefix)
// when at least 16 hex digits decode into bounded, mostly printable UTF-8.
func tryDecodeHex(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X") {
		trimmed = trimmed[2:]
	}
	if len(trimmed) < 16 || len(trimmed)%2 != 0 || len(trimmed)/2 > maxDecodedVariant {
		return "", false
	}
	raw, err := hex.DecodeString(trimmed)
	if err == nil && len(raw) >= 8 && isMostlyPrintableUTF8(raw) {
		return string(raw), true
	}
	return "", false
}

// isMostlyPrintableUTF8 reports whether b is valid non-empty UTF-8 where at
// least 85% of runes are printable ASCII/Unicode or tab/newline whitespace.
func isMostlyPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			printable++
		}
	}
	return total > 0 && printable*100 >= total*85
}
