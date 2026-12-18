package taint

import (
	"regexp"
	"strings"
	"unicode"
)

// =============================================================================
// Constants & patterns
// =============================================================================

// FNV-1a 64-bit basis and prime parameters used by [fnv64a].
const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// Placeholder stripping and sensitive entity matching patterns consulted by
// [StripRedactedPlaceholders] and [ExtractEntities].
var (
	redactedPlaceholderRe = regexp.MustCompile(`\[REDACTED:[^\]]+\]`)
	emailRe               = regexp.MustCompile(
		`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`,
	)
	keyValRe = regexp.MustCompile(
		`(?i)\b(?:password|passwd|secret|token|api[_-]?key|canary|ssn|` +
			`credential|private[_-]?key|deal[_-]?code)\s*[:=]\s*` +
			`["']?([A-Za-z0-9_./:@+-]{8,})`,
	)
	tokenPrefRe = regexp.MustCompile(
		`\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{10,}|` +
			`github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|` +
			`canary[_-][A-Za-z0-9_-]{6,})\b`,
	)
	privateIPRe = regexp.MustCompile(
		`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|` +
			`192\.168\.\d{1,3}\.\d{1,3}|` +
			`172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`,
	)
)

// =============================================================================
// Text normalization
// =============================================================================

// StripRedactedPlaceholders replaces DLP redaction markers (`[REDACTED:...]`)
// with spaces before taint extraction so literal placeholder strings do not
// trigger false-positive taint matches.
//
// Used by [ExtractShingles], [ExtractEntities], and [Store.OnResponse].
func StripRedactedPlaceholders(s string) string {
	return redactedPlaceholderRe.ReplaceAllString(s, " ")
}

// NormalizeText lowercases text, folds fullwidth ASCII characters (`U+FF01`..
// `U+FF5E`), and collapses whitespace runs to single ASCII spaces.
//
// Used across [Store], [ExtractShingles], and [ExtractQueryShingles] so case,
// spacing, or fullwidth obfuscation does not bypass Tier-1 matching.
func NormalizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := true
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			r = r - 0xFEE0
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		lastSpace = false
	}
	return strings.TrimSpace(b.String())
}

// CompactStream removes all whitespace, hyphens, underscores, dots, and
// slashes after fullwidth folding and lowercasing so separator-split Salami
// exfiltration attempts collapse back to match tracked entity literals.
//
// Used by [Store.OnRequest], [Store.CommitRequest], [Store.OnResponse], and
// [ExtractEntities].
func CompactStream(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			r = r - 0xFEE0
		}
		if unicode.IsSpace(r) || r == '-' || r == '_' || r == '.' || r == '/' {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// =============================================================================
// Winnowing shingles
// =============================================================================

// ExtractShingles strips DLP placeholders, normalizes s, and generates
// Winnowing-selected (`w=4`) FNV-1a 64-bit fingerprints over 5-word windows and
// stride-4 24-byte character windows.
//
// Called by [Store.OnResponse] when ingesting `SensitivityConfidential`+
// responses.
func ExtractShingles(s string) []uint64 {
	norm := NormalizeText(StripRedactedPlaceholders(s))
	if norm == "" {
		return nil
	}

	var hashes []uint64

	// 1. Sliding 5-word shingles
	words := strings.Fields(norm)
	if len(words) >= 5 {
		win := make([]uint64, 0, len(words)-4)
		for i := 0; i <= len(words)-5; i++ {
			joined := strings.Join(words[i:i+5], " ")
			win = append(win, fnv64a(joined))
		}
		hashes = append(hashes, winnow(win, 4)...)
	}

	// 2. Sliding 24-char shingles (step 4 for compact memory while guaranteeing
	//    containment hit on any >=39-char verbatim excerpt).
	if len(norm) >= 24 {
		charHashes := make([]uint64, 0, (len(norm)-24)/4+1)
		for i := 0; i <= len(norm)-24; i += 4 {
			charHashes = append(charHashes, fnv64a(norm[i:i+24]))
		}
		hashes = append(hashes, winnow(charHashes, 4)...)
	}

	return hashes
}

// ExtractQueryShingles emits all normalized 5-word and stride-1 24-byte
// FNV-1a 64-bit hashes from an outbound argument string so any fingerprint
// selected by Winnowing during [ExtractShingles] will match.
//
// Called by [Store.OnRequest] on each outbound argument variant.
func ExtractQueryShingles(s string) []uint64 {
	norm := NormalizeText(s)
	if norm == "" {
		return nil
	}
	var out []uint64
	words := strings.Fields(norm)
	if len(words) >= 5 {
		for i := 0; i <= len(words)-5; i++ {
			out = append(out, fnv64a(strings.Join(words[i:i+5], " ")))
		}
	}
	if len(norm) >= 24 {
		for i := 0; i <= len(norm)-24; i++ {
			out = append(out, fnv64a(norm[i:i+24]))
		}
	}
	return out
}

// winnow picks the rightmost minimum hash from each sliding window of size w
// (standard Schleimer/Wilkerson/Aiken Winnowing selection).
func winnow(hashes []uint64, w int) []uint64 {
	if w <= 0 || len(hashes) <= w {
		return hashes
	}
	selected := make([]uint64, 0, len(hashes)/w+4)
	lastIdx := -1
	for i := 0; i <= len(hashes)-w; i++ {
		minIdx := i
		minVal := hashes[i]
		for j := i + 1; j < i+w; j++ {
			if hashes[j] <= minVal {
				minVal = hashes[j]
				minIdx = j
			}
		}
		if minIdx != lastIdx {
			selected = append(selected, minVal)
			lastIdx = minIdx
		}
	}
	return selected
}

// fnv64a computes the unallocated FNV-1a 64-bit digest of s's raw UTF-8 bytes.
func fnv64a(s string) uint64 {
	h := uint64(fnvOffset64)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return h
}

// =============================================================================
// Entity extraction
// =============================================================================

// ExtractEntities pulls unique sensitive structured literals (prefixed API
// tokens, `key=value` secret assignments with trailing sentence punctuation
// trimmed, emails, and RFC 1918 private IPv4 addresses with compact length
// >= 10) from s after stripping DLP placeholders.
//
// Called by [Store.OnResponse] to seed Tier-1 exact, Base64, and Salami
// entity tracking.
func ExtractEntities(s string) []string {
	clean := StripRedactedPlaceholders(s)
	seen := make(map[string]struct{})
	var out []string

	add := func(val string) {
		val = strings.TrimSpace(val)
		if len(CompactStream(val)) < 10 {
			return
		}
		if _, ok := seen[val]; !ok {
			seen[val] = struct{}{}
			out = append(out, val)
		}
	}

	for _, m := range tokenPrefRe.FindAllString(clean, -1) {
		add(m)
	}
	for _, sub := range keyValRe.FindAllStringSubmatch(clean, -1) {
		if len(sub) > 1 {
			add(strings.TrimRight(sub[1], ".,;:"))
		}
	}
	for _, m := range emailRe.FindAllString(clean, -1) {
		add(m)
	}
	for _, m := range privateIPRe.FindAllString(clean, -1) {
		add(m)
	}
	return out
}
