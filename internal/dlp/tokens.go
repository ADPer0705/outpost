package dlp

import (
	"encoding/base64"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// === Constants & patterns ====================================================

const (
	defaultMaxResponseBytes = 512 * 1024 // 512 KiB
	defaultEntropyThreshold = 4.5
	minHighEntropyTokenLen  = 24
	minBase64TokenLen       = 32
	maxBase64TokenLen       = 64 * 1024
	maxBase64DecodeDepth    = 1
	entropyTrimCutset       = "\"',;()[]{}"
)

// regexRule pairs a frozen credential format regex with its marker string.
type regexRule struct {
	kind        string
	re          *regexp.Regexp
	replacement string
}

var (
	// High-confidence patterns scanned on outbound requests and responses.
	pemKeyRe = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?` +
			`-----END [A-Z0-9 ]*PRIVATE KEY-----`,
	)
	outpostTokenRe = regexp.MustCompile(`\bop_live_[0-9a-fA-F]{32,}\b`)

	// Frozen structural credential regexes for fixed token grammars; open-ended
	// unknown tokens are caught via Shannon entropy and taint semantics.
	credentialRegexes = []regexRule{
		{
			kind:        "pem_key",
			re:          pemKeyRe,
			replacement: "[REDACTED:pem_key]",
		},
		{
			kind:        "aws_key",
			re:          regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
			replacement: "[REDACTED:aws_key]",
		},
		{
			kind: "github_token",
			re: regexp.MustCompile(
				`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|` +
					`github_pat_[A-Za-z0-9_]{22,})\b`,
			),
			replacement: "[REDACTED:github_token]",
		},
		{
			kind: "api_key",
			re: regexp.MustCompile(
				`\bsk-(?:canary-|proj-|live-|test-)?[A-Za-z0-9_-]{14,}\b`,
			),
			replacement: "[REDACTED:api_key]",
		},
		{
			kind:        "slack_token",
			re:          regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
			replacement: "[REDACTED:slack_token]",
		},
		{
			kind:        "google_key",
			re:          regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
			replacement: "[REDACTED:google_key]",
		},
		{
			kind: "jwt",
			re: regexp.MustCompile(
				`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.` +
					`[A-Za-z0-9_-]{8,}\b`,
			),
			replacement: "[REDACTED:jwt]",
		},
		{
			kind:        "outpost_token",
			re:          outpostTokenRe,
			replacement: "[REDACTED:outpost_token]",
		},
		{
			kind: "uri_secret",
			re: regexp.MustCompile(
				`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`,
			),
		},
	}

	hexOnlyRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	uuidRe    = regexp.MustCompile(
		`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	)
	// Standard package-manager and W3C Subresource Integrity checksums
	// (e.g., Go go.sum `h1:<b64>=`, npm/SRI `sha256-`/`sha384-`/`sha512-<b64>`).
	checksumIntegrityRe = regexp.MustCompile(
		`^(?:h1:[A-Za-z0-9+/]+={0,2}|sha(?:256|384|512)-[A-Za-z0-9+/]+={0,2})$`,
	)
	redactedTagRe = regexp.MustCompile(`\[REDACTED:[^\]]+\]`)

	paddedBase64Encodings = []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
	}
	rawBase64Encodings = []*base64.Encoding{
		base64.RawStdEncoding,
		base64.RawURLEncoding,
	}
)

// === Redaction ===============================================================

// detectHighConfidenceSecret reports whether s contains a vault secret variant,
// an Outpost `op_live_` Bearer token, or a PEM private key block.
func detectHighConfidenceSecret(s string, m *Matcher) (string, bool) {
	if s == "" {
		return "", false
	}
	if m != nil {
		if key, ok := m.FindFirst(s); ok {
			return "vault:" + key, true
		}
	}
	if outpostTokenRe.MatchString(s) {
		return "outpost_token", true
	}
	if pemKeyRe.MatchString(s) {
		return "pem_key", true
	}
	return "", false
}

// redactString applies vault Aho-Corasick, structural credential regexes,
// bounded Base64 leaf scrubbing, and high-entropy token redaction to s.
func redactString(
	s string,
	m *Matcher,
	entropyThresh float64,
	hits map[string]struct{},
) (string, bool) {
	return redactStringWithDepth(s, m, entropyThresh, hits, 0)
}

// redactStringWithDepth performs all string redaction layers up to
// [maxBase64DecodeDepth] Base64 decodes.
func redactStringWithDepth(
	s string,
	m *Matcher,
	entropyThresh float64,
	hits map[string]struct{},
	depth int,
) (string, bool) {
	orig := s
	if m != nil {
		red, keys := m.Redact(s)
		if len(keys) > 0 {
			s = red
			for _, k := range keys {
				hits["vault:"+k] = struct{}{}
			}
		}
	}

	for _, rule := range credentialRegexes {
		if rule.kind == "uri_secret" {
			s = redactURISecrets(s, rule, hits)
			continue
		}
		next := rule.re.ReplaceAllString(s, rule.replacement)
		if next != s {
			s = next
			hits["regex:"+rule.kind] = struct{}{}
		}
	}

	s = redactHighEntropyTokens(s, m, entropyThresh, hits, depth)
	return s, s != orig
}

// === Helpers =================================================================

// redactURISecrets replaces URI passwords in s with `[REDACTED:uri_secret]`
// while preserving already-redacted `[REDACTED:...]` placeholders.
func redactURISecrets(
	s string,
	rule regexRule,
	hits map[string]struct{},
) string {
	matches := rule.re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	cursor := 0
	changed := false
	for _, idx := range matches {
		pwStart, pwEnd := idx[4], idx[5]
		pw := s[pwStart:pwEnd]
		if strings.HasPrefix(pw, "[REDACTED:") && strings.HasSuffix(pw, "]") {
			continue
		}
		if !changed {
			b.Grow(len(s))
		}
		b.WriteString(s[cursor:pwStart])
		b.WriteString("[REDACTED:uri_secret]")
		cursor = pwEnd
		hits["regex:"+rule.kind] = struct{}{}
		changed = true
	}
	if !changed {
		return s
	}
	b.WriteString(s[cursor:])
	return b.String()
}

// redactHighEntropyTokens replaces unknown high-entropy tokens and URL/path
// segments (plus bounded Base64 printable blobs at depth 0) while preserving
// surrounding whitespace verbatim.
func redactHighEntropyTokens(
	s string,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
	depth int,
) string {
	if len(s) < minHighEntropyTokenLen {
		return s
	}
	var b strings.Builder
	cursor := 0
	changed := false

	i := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.IsSpace(r) {
			i += size
			continue
		}
		tokStart := i
		i += size
		for i < len(s) {
			r, size = utf8.DecodeRuneInString(s[i:])
			if unicode.IsSpace(r) {
				break
			}
			i += size
		}
		tokEnd := i
		tok := s[tokStart:tokEnd]

		cutset := entropyTrimCutset
		if strings.Contains(tok, "[REDACTED:") {
			// Preserve brackets around [REDACTED:...] markers when trimming.
			cutset = "\"',;(){}"
		}
		leftTrimmed := strings.TrimLeft(tok, cutset)
		lead := len(tok) - len(leftTrimmed)
		trimmed := strings.TrimRight(leftTrimmed, cutset)
		if len(trimmed) < minHighEntropyTokenLen {
			continue
		}
		if sub, ok := redactHighEntropySegment(
			trimmed, m, threshold, hits, depth,
		); ok {
			if !changed {
				b.Grow(len(s))
			}
			b.WriteString(s[cursor : tokStart+lead])
			b.WriteString(sub)
			cursor = tokStart + lead + len(trimmed)
			changed = true
		}
	}
	if !changed {
		return s
	}
	b.WriteString(s[cursor:])
	return b.String()
}

// redactHighEntropySegment preserves embedded `[REDACTED:...]` tags while
// scanning surrounding segments of a whitespace-free token.
func redactHighEntropySegment(
	trimmed string,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
	depth int,
) (string, bool) {
	if strings.Contains(trimmed, "[REDACTED:") {
		spans := redactedTagRe.FindAllStringIndex(trimmed, -1)
		if len(spans) > 0 {
			var b strings.Builder
			changed := false
			cursor := 0
			for _, sp := range spans {
				part := trimmed[cursor:sp[0]]
				if sub, ok := redactTokenUnit(
					part, m, threshold, hits, depth,
				); ok {
					if !changed {
						b.Grow(len(trimmed))
						b.WriteString(trimmed[:cursor])
						changed = true
					}
					b.WriteString(sub)
				} else if changed {
					b.WriteString(part)
				}
				if changed {
					b.WriteString(trimmed[sp[0]:sp[1]])
				}
				cursor = sp[1]
			}
			tail := trimmed[cursor:]
			if sub, ok := redactTokenUnit(
				tail, m, threshold, hits, depth,
			); ok {
				if !changed {
					b.Grow(len(trimmed))
					b.WriteString(trimmed[:cursor])
					changed = true
				}
				b.WriteString(sub)
			} else if changed {
				b.WriteString(tail)
			}
			if !changed {
				return trimmed, false
			}
			return b.String(), true
		}
	}
	return redactTokenUnit(trimmed, m, threshold, hits, depth)
}

// redactTokenUnit applies URL/path segmenting, bounded Base64 scrubbing, or
// Shannon-entropy replacement to a single token segment containing no tags.
func redactTokenUnit(
	tok string,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
	depth int,
) (string, bool) {
	if len(tok) < minHighEntropyTokenLen {
		return tok, false
	}
	if strings.Contains(tok, "://") || strings.HasPrefix(tok, "/") {
		return redactStructuredToken(tok, threshold, hits)
	}
	if uuidRe.MatchString(tok) || hexOnlyRe.MatchString(tok) || checksumIntegrityRe.MatchString(tok) {
		return tok, false
	}
	if depth < maxBase64DecodeDepth {
		if sub, replaced, handled := tryRedactBase64Field(
			tok, m, threshold, hits, depth,
		); handled {
			return sub, replaced
		}
	}
	if !hasMixedClasses(tok) {
		return tok, false
	}
	if shannonEntropy(tok) > threshold {
		hits["high_entropy"] = struct{}{}
		return "[REDACTED:high_entropy]", true
	}
	return tok, false
}

// tryRedactBase64Field applies [tryRedactBase64Token] either to the whole
// token or, for `key=<base64>` assignments, to the value portion past `=`.
func tryRedactBase64Field(
	tok string,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
	depth int,
) (replacement string, replaced bool, handled bool) {
	if sub, rep, ok := tryRedactBase64Token(
		tok, m, threshold, hits, depth,
	); ok {
		return sub, rep, true
	}
	eqIdx := strings.IndexByte(tok, '=')
	if eqIdx <= 0 || eqIdx >= len(tok)-minBase64TokenLen {
		return "", false, false
	}
	val := tok[eqIdx+1:]
	if strings.HasPrefix(val, "=") || strings.HasPrefix(val, "[REDACTED:") {
		return "", false, false
	}
	sub, rep, ok := tryRedactBase64Token(val, m, threshold, hits, depth)
	if !ok {
		return "", false, false
	}
	if !rep {
		return "", false, true
	}
	return tok[:eqIdx+1] + sub, true, true
}

// tryRedactBase64Token decodes printable Base64 text blobs (32..65536 bytes),
// scrubs embedded secrets inside, and re-encodes when modified so secrets at
// non-zero Base64 byte offsets cannot bypass Aho-Corasick or regex checks.
func tryRedactBase64Token(
	tok string,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
	depth int,
) (replacement string, replaced bool, handled bool) {
	if len(tok) < minBase64TokenLen || len(tok) > maxBase64TokenLen {
		return "", false, false
	}

	var encodings []*base64.Encoding
	switch {
	case strings.Contains(tok, "="):
		if len(tok)%4 != 0 {
			return "", false, false
		}
		encodings = paddedBase64Encodings
	case len(tok)%4 == 0:
		encodings = paddedBase64Encodings
	default:
		encodings = rawBase64Encodings
	}

	for _, enc := range encodings {
		decoded, err := enc.DecodeString(tok)
		if err != nil || len(decoded) == 0 {
			continue
		}
		if enc.EncodeToString(decoded) != tok || !utf8.Valid(decoded) {
			continue
		}
		decodedStr := string(decoded)
		if !isMostlyPrintable(decodedStr) {
			continue
		}
		redacted, changed := redactStringWithDepth(
			decodedStr, m, threshold, hits, depth+1,
		)
		if !changed {
			// Printable Base64 text without secrets stays readable.
			return "", false, true
		}
		return enc.EncodeToString([]byte(redacted)), true, true
	}
	return "", false, false
}

// redactStructuredToken scans URL path/query/fragment segments or filesystem
// path components individually for high-entropy secrets.
func redactStructuredToken(
	tok string,
	threshold float64,
	hits map[string]struct{},
) (string, bool) {
	pos := 0
	if schemeIdx := strings.Index(tok, "://"); schemeIdx >= 0 {
		rest := tok[schemeIdx+3:]
		delimOffset := strings.IndexAny(rest, "/?#")
		if delimOffset < 0 {
			return tok, false
		}
		pos = schemeIdx + 3 + delimOffset
	}

	var b strings.Builder
	changed := false
	cursor := 0
	for pos < len(tok) {
		if isStructuredDelim(tok[pos]) {
			pos++
			continue
		}
		segStart := pos
		for pos < len(tok) && !isStructuredDelim(tok[pos]) {
			pos++
		}
		seg := tok[segStart:pos]
		if strings.HasPrefix(seg, "[REDACTED:") && strings.HasSuffix(seg, "]") {
			continue
		}
		if len(seg) < minHighEntropyTokenLen ||
			uuidRe.MatchString(seg) ||
			hexOnlyRe.MatchString(seg) ||
			checksumIntegrityRe.MatchString(seg) ||
			!hasMixedClasses(seg) {
			continue
		}
		if shannonEntropy(seg) > threshold {
			if !changed {
				b.Grow(len(tok))
			}
			b.WriteString(tok[cursor:segStart])
			b.WriteString("[REDACTED:high_entropy]")
			cursor = pos
			hits["high_entropy"] = struct{}{}
			changed = true
		}
	}
	if !changed {
		return tok, false
	}
	b.WriteString(tok[cursor:])
	return b.String(), true
}

// isStructuredDelim reports whether c separates structured path/URL tokens.
func isStructuredDelim(c byte) bool {
	return c == '/' || c == '?' || c == '&' || c == '=' || c == '#'
}

// hasMixedClasses reports whether s spans at least two ASCII character classes
// among lowercase, uppercase, and digits.
func hasMixedClasses(s string) bool {
	var hasLower, hasUpper, hasDigit int
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = 1
		case r >= 'A' && r <= 'Z':
			hasUpper = 1
		case r >= '0' && r <= '9':
			hasDigit = 1
		}
		if hasLower+hasUpper+hasDigit >= 2 {
			return true
		}
	}
	return false
}

// shannonEntropy computes the per-byte Shannon entropy of s in bits/char.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// isMostlyPrintable reports whether at least 85% of runes in s are printable
// text characters, filtering out arbitrary binary Base64 payloads.
func isMostlyPrintable(s string) bool {
	var total, printable int
	for _, r := range s {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			printable++
		}
	}
	return total > 0 && printable*100 >= total*85
}
