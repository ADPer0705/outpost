package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// =============================================================================
// Entrypoint
// =============================================================================

// CanonicalizeJSON transforms raw JSON bytes into deterministic RFC 8785 (JCS)
// canonical form with UTF-16-sorted object keys, normalized numbers, and
// unescaped compact UTF-8.
//
// Used by internal/tofu (tool-schema rug-pull hashing), internal/audit, and
// other components that require deterministic JSON digests.
//
// Important details:
//   - Empty/whitespace-only input canonicalizes to "null".
//   - Trailing data after the first JSON value returns an error.
//   - Integers outside IEEE-754 float64 safe-integer precision (±2^53-1) are
//     preserved as exact 64-bit integers.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte("null"), nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("canonicalize json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("canonicalize json: trailing data")
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// =============================================================================
// Value & primitive encoders
// =============================================================================

// writeCanonicalValue recursively serializes a decoded JSON value into buf
// in RFC 8785 (JCS) canonical form.
//
// It handles nil ("null"), bool, string, json.Number, []any, and
// map[string]any (sorting object keys in UTF-16 code-unit order via
// [compareUTF16]). Returns an error if an unsupported Go type is encountered.
func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeCanonicalString(buf, x)
	case json.Number:
		return writeCanonicalNumber(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		buf.WriteByte('{')
		for i, k := range slices.SortedFunc(maps.Keys(x), compareUTF16) {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported json value type %T", v)
	}
	return nil
}

// writeCanonicalString writes s to buf per RFC 8785 §3.2.2.2: escaping only
// quotation marks, reverse solidus, named control characters (\b, \t, \n, \f,
// \r), and \u00xx for remaining control characters < 0x20, while emitting all
// other code points (including <, >, &, U+2028, U+2029) as raw UTF-8.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\t':
				buf.WriteString(`\t`)
			case '\n':
				buf.WriteString(`\n`)
			case '\f':
				buf.WriteString(`\f`)
			case '\r':
				buf.WriteString(`\r`)
			default:
				if b < 0x20 {
					fmt.Fprintf(buf, `\u%04x`, b)
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			buf.WriteRune(utf8.RuneError)
		} else {
			buf.WriteString(s[i : i+size])
		}
		i += size
	}
	buf.WriteByte('"')
}

// writeCanonicalNumber writes num to buf in RFC 8785 / ECMAScript canonical
// number format.
//
// Important details:
//   - Integers outside IEEE-754 float64 safe-integer precision
//     (±9007199254740991) are emitted as exact 64-bit decimal integers.
//   - Negative zero (-0.0) normalizes to "0".
//   - Finite numbers with |f| in [1e-6, 1e21) use fixed-point notation;
//     others use exponential notation with leading exponent zeros stripped
//     (e.g., "e+05" becomes "e+5").
//   - NaN and +/-Inf return an error.
func writeCanonicalNumber(buf *bytes.Buffer, num json.Number) error {
	raw := num.String()
	// Preserve exact 64-bit integers outside float64 safe-integer precision.
	if !strings.ContainsAny(raw, ".eE") {
		if iv, err := strconv.ParseInt(raw, 10, 64); err == nil {
			if iv == 0 {
				buf.WriteByte('0')
				return nil
			}
			if iv > 9007199254740991 || iv < -9007199254740991 {
				buf.WriteString(strconv.FormatInt(iv, 10))
				return nil
			}
		}
	}

	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fmt.Errorf("invalid json number %q: %w", raw, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("non-finite json number %q", raw)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}

	abs := math.Abs(f)
	var out string
	if abs >= 1e-6 && abs < 1e21 {
		out = strconv.FormatFloat(f, 'f', -1, 64)
	} else {
		out = strconv.FormatFloat(f, 'e', -1, 64)
		// Normalize exponent format to ES/JCS without leading zeros
		// (e+05 -> e+5).
		if idx := strings.IndexByte(out, 'e'); idx != -1 {
			mantissa := out[:idx]
			expStr := out[idx+1:]
			sign := ""
			if strings.HasPrefix(expStr, "+") || strings.HasPrefix(expStr, "-") {
				sign = expStr[:1]
				expStr = expStr[1:]
			}
			expStr = strings.TrimLeft(expStr, "0")
			if expStr == "" {
				expStr = "0"
			}
			out = mantissa + "e" + sign + expStr
		}
	}
	buf.WriteString(out)
	return nil
}

// =============================================================================
// UTF-16 key ordering
// =============================================================================

// nextUTF16Unit yields the next UTF-16 code unit from s without heap
// allocation, buffering low surrogates in pending across calls.
func nextUTF16Unit(s string, i *int, pending *uint16) (uint16, bool) {
	if *pending != 0 {
		u := *pending
		*pending = 0
		return u, true
	}
	if *i >= len(s) {
		return 0, false
	}
	r, size := utf8.DecodeRuneInString(s[*i:])
	*i += size
	if r >= 0x10000 {
		r1, r2 := utf16.EncodeRune(r)
		*pending = uint16(r2)
		return uint16(r1), true
	}
	return uint16(r), true
}

// compareUTF16 compares two strings in UTF-16 code-unit lexicographical order
// as required by RFC 8785 (JCS) for sorting JSON object keys.
//
// RFC 8785 mandates UTF-16 code-unit order (matching JavaScript/ECMAScript
// string comparison) rather than UTF-8 byte order, which differs for characters
// above U+FFFF (surrogate pairs vs. 4-byte UTF-8). Returns -1, 0, or 1.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	var ia, ib int
	var pendA, pendB uint16
	for {
		ua, oka := nextUTF16Unit(a, &ia, &pendA)
		ub, okb := nextUTF16Unit(b, &ib, &pendB)
		if !oka && !okb {
			return 0
		}
		if !oka {
			return -1
		}
		if !okb {
			return 1
		}
		if ua < ub {
			return -1
		}
		if ua > ub {
			return 1
		}
	}
}
