package inspector

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	maxUnwrapDepth    = 16
	maxDecodePasses   = 2
	maxDecodedVariant = 64 * 1024
)

// LeafValue holds one string parameter extracted from JSON tool arguments along
// with all recursively unwrapped encoding variants.
//
// In the proxy, [ArgInspector.OnRequest] iterates each LeafValue's Variants to
// catch obfuscated attacks, and `internal/taint` (`Store.OnRequest`) inspects
// them for cross-turn data exfiltration.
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
// requests and `internal/taint` (`Store.OnRequest`) calls it to inspect decoded
// argument values before execution.
//
// Empty or invalid JSON inputs return nil. Traversal stops at `maxUnwrapDepth`
// (16), and decoded variants are deduplicated and capped at `maxDecodedVariant`
// (64 KiB) per candidate.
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

func walkArgs(node any, key, path string, depth int, out *[]LeafValue) {
	if depth > maxUnwrapDepth || node == nil {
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
		// If a string leaf embeds JSON, unwrap nested fields too.
		trimmed := strings.TrimSpace(x)
		if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
			var nested any
			if json.Unmarshal([]byte(trimmed), &nested) == nil {
				walkArgs(nested, key, path+".<json>", depth+1, out)
			}
		}
	case []any:
		for _, item := range x {
			walkArgs(item, key, path+"[]", depth+1, out)
		}
	case map[string]any:
		for k, v := range x {
			walkArgs(v, k, path+"."+k, depth+1, out)
		}
	}
}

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

func decodeOnePass(s string) []string {
	var out []string

	if fw := foldFullwidthASCII(s); fw != s {
		out = append(out, fw)
	}
	if strings.ContainsRune(s, '%') {
		if u, err := url.QueryUnescape(s); err == nil && u != s {
			out = append(out, u)
		} else if p, err := url.PathUnescape(s); err == nil && p != s {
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

func tryDecodeBase64(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 12 || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		raw, err := enc.DecodeString(trimmed)
		if err == nil && len(raw) >= 4 && isMostlyPrintableUTF8(raw) {
			return string(raw), true
		}
	}
	return "", false
}

func tryDecodeHex(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, "0x")
	if len(trimmed) < 16 || len(trimmed)%2 != 0 {
		return "", false
	}
	raw, err := hex.DecodeString(trimmed)
	if err == nil && len(raw) >= 8 && isMostlyPrintableUTF8(raw) {
		return string(raw), true
	}
	return "", false
}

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
