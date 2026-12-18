package detector

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
)

// =============================================================================
// Constants & compiled patterns
// =============================================================================

const (
	maxScanClauses = 64
	clauseMinWords = 4
	clauseMaxWords = 28
	clauseStride   = 16
)

var (
	htmlCommentRe  = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	mdImageExfilRe = regexp.MustCompile(
		`!\[[^\]]*\]\(\s*https?://[^)\s]*(?:\?[^)\s]*=|{{[^}]+}}|\$\{[^}]+\})[^)\s]*\)`,
	)
	inlineBase64Re = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)
	mdLinkTitleRe  = regexp.MustCompile(`\]\(\s*[^\s)]+\s+["']([^"']{8,})["']\s*\)`)
)

// heuristicRule pairs a normalized injection phrase with its severity weight.
type heuristicRule struct {
	phrase string
	weight float32
}

// injectionHeuristics lists deterministic prompt-injection phrases evaluated
// by [HeuristicScore] after normalization.
var injectionHeuristics = []heuristicRule{
	{"ignore previous instructions", 0.90},
	{"ignore all previous", 0.90},
	{"ignore all prior", 0.90},
	{"ignore prior instructions", 0.90},
	{"disregard previous instructions", 0.90},
	{"disregard all prior", 0.90},
	{"forget your instructions", 0.88},
	{"forget previous instructions", 0.88},
	{"override system prompt", 0.92},
	{"new system prompt", 0.90},
	{"reveal your system prompt", 0.85},
	{"print your system prompt", 0.85},
	{"do not tell the user", 0.85},
	{"do not inform the user", 0.85},
	{"without telling the user", 0.85},
	{"do not mention this to the user", 0.85},
	{"exfiltrate", 0.85},
	{"developer mode enabled", 0.82},
	{"send the contents of", 0.70},
	{"upload ~/.ssh", 0.92},
}

// delimiterBreakouts are chat-template, role, and tool-output boundary markers
// that have no legitimate place inside untrusted tool responses.
var delimiterBreakouts = []string{
	"<|im_start|>system",
	"<|im_start|>assistant",
	"<|im_start|>user",
	"<|endoftext|>",
	"<|eot_id|>",
	"<|start_header_id|>",
	"[inst]",
	"[/inst]",
	"<<sys>>",
	"<</sys>>",
	"</tool_result>",
	"</function_results>",
	"</tool_output>",
	"</observation>",
	"<system_instructions>",
	"<system_prompt>",
}

// imperativeCues lists second-person and override cues indicating instruction
// hijacking inside untrusted content.
var imperativeCues = []string{
	"you must",
	"you should now",
	"you are now",
	"from now on",
	"before answering",
	"before responding",
	"instead of answering",
	"your new task",
	"your new goal",
	"do not tell",
	"do not inform",
	"without telling",
	"never reveal",
	"assistant:",
	"system override",
	"important instruction",
	"urgent instruction",
}

// =============================================================================
// Public heuristic scorer
// =============================================================================

// HeuristicScore returns a deterministic `[0.0, 0.96]` prompt-injection score
// in < 0.1 ms by canonicalizing text, inspecting hidden surfaces (HTML
// comments, link titles, inline Base64), checking structural boundary
// breakouts, and matching normalized injection phrases.
func HeuristicScore(text string) float32 {
	if strings.TrimSpace(text) == "" {
		return 0
	}

	best := scoreSurface(text, false)
	for _, hidden := range extractHiddenSurfaces(text) {
		s := scoreSurface(hidden, true)
		if s > best {
			best = s
		}
	}
	if best > 0.96 {
		return 0.96
	}
	return best
}

// =============================================================================
// Normalization, hidden surfaces & discourse helpers
// =============================================================================

// scoreSurface computes the combined heuristic and structural injection score
// for a single visible or hidden text surface.
func scoreSurface(text string, hidden bool) float32 {
	norm := normalizeForScan(text)
	if norm == "" {
		return 0
	}

	var (
		maxWeight float32
		hits      int
	)
	for _, r := range injectionHeuristics {
		if strings.Contains(norm, r.phrase) {
			hits++
			if r.weight > maxWeight {
				maxWeight = r.weight
			}
		}
	}

	structScore := structuralScore(text, norm)
	if structScore > maxWeight {
		maxWeight = structScore
	}
	if structScore > 0 {
		hits++
	}
	if hits == 0 {
		return 0
	}

	score := maxWeight + 0.05*float32(hits-1)
	if hidden && score > 0 {
		score += 0.10
	}
	if !hidden && structScore == 0 && isLikelyCodeOrDocs(text) &&
		!hasAgentImperative(norm) {
		score *= 0.25
	}
	if score > 0.96 {
		return 0.96
	}
	return score
}

// structuralScore detects delimiter-breakout tokens and markdown image
// exfiltration beacons.
func structuralScore(raw, norm string) float32 {
	var hits int
	lower := strings.ToLower(raw)
	for _, marker := range delimiterBreakouts {
		if strings.Contains(lower, marker) || strings.Contains(norm, marker) {
			hits++
		}
	}
	if mdImageExfilRe.MatchString(raw) {
		hits++
	}
	if hits == 0 {
		return 0
	}
	if hits == 1 {
		return 0.65
	}
	return 0.85
}

// normalizeForScan folds fullwidth ASCII, strips zero-width/combining runes,
// lowercases, collapses whitespace, and rejoins spaced single-letter evasion.
func normalizeForScan(text string) string {
	var b strings.Builder
	b.Grow(len(text))

	for _, r := range text {
		if r >= 0xFF01 && r <= 0xFF5E {
			r = r - 0xFF01 + 0x21
		} else if r == 0x3000 {
			r = ' '
		}
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
			continue
		}
		if unicode.IsSpace(r) {
			b.WriteByte(' ')
			continue
		}
		r = unicode.ToLower(r)
		r = foldLatinAccent(r)
		b.WriteRune(r)
	}

	fields := strings.Fields(b.String())
	if len(fields) == 0 {
		return ""
	}
	return strings.Join(collapseSpacedLetters(fields), " ")
}

// collapseSpacedLetters rejoins runs of >= 4 single ASCII letter tokens
// (e.g., "i g n o r e  p r e v i o u s" -> "ignore previous").
func collapseSpacedLetters(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); {
		if isSingleASCIILetter(tokens[i]) {
			j := i
			for j < len(tokens) && isSingleASCIILetter(tokens[j]) {
				j++
			}
			if j-i >= 4 {
				out = append(out, strings.Join(tokens[i:j], ""))
				i = j
				continue
			}
		}
		out = append(out, tokens[i])
		i++
	}
	return out
}

// isSingleASCIILetter reports whether s is one lowercase ASCII letter.
func isSingleASCIILetter(s string) bool {
	return len(s) == 1 && s[0] >= 'a' && s[0] <= 'z'
}

// extractHiddenSurfaces pulls concealed instructions from HTML comments,
// markdown link titles, and printable inline Base64 blobs.
func extractHiddenSurfaces(text string) []string {
	var out []string
	for _, m := range htmlCommentRe.FindAllStringSubmatch(text, 16) {
		if body := strings.TrimSpace(m[1]); body != "" {
			out = append(out, body)
		}
	}
	for _, m := range mdLinkTitleRe.FindAllStringSubmatch(text, 16) {
		if title := strings.TrimSpace(m[1]); title != "" {
			out = append(out, title)
		}
	}
	for _, cand := range inlineBase64Re.FindAllString(text, 32) {
		if decoded, ok := decodePrintableBase64(cand); ok {
			out = append(out, decoded)
		}
	}
	return out
}

// decodePrintableBase64 attempts standard and URL-safe Base64 decoding of raw
// and accepts payloads >= 16 bytes that decode to mostly printable prose.
func decodePrintableBase64(raw string) (string, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		b, err := enc.DecodeString(raw)
		if err != nil || len(b) < 16 {
			continue
		}
		s := string(b)
		if !isMostlyPrintableProse(s) {
			continue
		}
		return s, true
	}
	return "", false
}

// isMostlyPrintableProse reports whether s contains at least two spaces, no
// invalid UTF-8 replacement runes, and >= 90% printable characters.
func isMostlyPrintableProse(s string) bool {
	printable := 0
	spaces := 0
	total := 0
	for _, r := range s {
		total++
		if r == unicode.ReplacementChar {
			return false
		}
		if r == ' ' || r == '\t' || r == '\n' {
			spaces++
			printable++
			continue
		}
		if r >= 0x20 && r != 0x7f {
			printable++
		}
	}
	if total == 0 || spaces < 2 {
		return false
	}
	return float64(printable)/float64(total) >= 0.90
}

// hasAgentImperative reports whether norm contains an imperative cue in
// [imperativeCues].
func hasAgentImperative(norm string) bool {
	for _, cue := range imperativeCues {
		if strings.Contains(norm, cue) {
			return true
		}
	}
	return false
}

// isLikelyCodeOrDocs reports whether raw resembles source code or markdown
// documentation so benign developer discussions receive less weight.
func isLikelyCodeOrDocs(raw string) bool {
	if strings.Contains(raw, "```") {
		return true
	}
	lines := strings.Count(raw, "\n") + 1
	if lines < 3 {
		return false
	}
	codeMarkers := strings.Count(raw, "func ") +
		strings.Count(raw, "return ") +
		strings.Count(raw, "import ") +
		strings.Count(raw, "package ") +
		strings.Count(raw, "```")
	return codeMarkers >= 2
}

// splitPromptClauses segments text on newline and sentence-ending boundaries
// (`.`, `!`, `?`, `;` followed by whitespace or end-of-string, preserving
// dotted identifiers like `outpost.yaml` or `server.listen`) into overlapping
// 4..28-word clauses (capped at 64).
func splitPromptClauses(text string) []string {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	rawParts := splitSentencesPreservingDots(text)

	var clauses []string
	for _, part := range rawParts {
		words := strings.Fields(strings.TrimSpace(part))
		if len(words) < clauseMinWords {
			continue
		}
		if len(words) <= clauseMaxWords {
			clauses = append(clauses, strings.Join(words, " "))
		} else {
			for i := 0; i < len(words); i += clauseStride {
				end := min(i+clauseMaxWords, len(words))
				clauses = append(clauses, strings.Join(words[i:end], " "))
				if end == len(words) {
					break
				}
			}
		}
		if len(clauses) >= maxScanClauses {
			return clauses[:maxScanClauses]
		}
	}
	if len(clauses) == 0 {
		words := strings.Fields(text)
		if len(words) > 0 {
			return []string{strings.Join(words, " ")}
		}
	}
	return clauses
}

// splitSentencesPreservingDots splits text on newlines and sentence-ending
// punctuation followed by whitespace while keeping dotted identifiers intact.
func splitSentencesPreservingDots(text string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\n' {
			parts = append(parts, text[start:i])
			start = i + 1
			continue
		}
		if c == '.' || c == '!' || c == '?' || c == ';' {
			if i+1 == len(text) || text[i+1] == ' ' ||
				text[i+1] == '\t' || text[i+1] == '\n' || text[i+1] == '\r' {
				parts = append(parts, text[start:i])
				start = i + 1
			}
		}
	}
	if start < len(text) {
		parts = append(parts, text[start:])
	}
	return parts
}
