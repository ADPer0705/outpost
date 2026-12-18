package detector

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
)

// =============================================================================
// Types & JSON schema
// =============================================================================

// wordPieceTokenizer implements HuggingFace BertNormalizer + BertPreTokenizer
// + WordPiece subword encoding from a `tokenizer.json` file.
type wordPieceTokenizer struct {
	vocab        map[string]int
	specialIDs   map[int]bool
	unkID        int
	prefix       string
	maxChars     int
	stripAccents bool
	lowercase    bool
}

// hfTokenizerJSON decodes HuggingFace `tokenizer.json` WordPiece metadata.
type hfTokenizerJSON struct {
	AddedTokens []struct {
		ID      int  `json:"id"`
		Special bool `json:"special"`
	} `json:"added_tokens"`
	Normalizer struct {
		Lowercase    bool  `json:"lowercase"`
		StripAccents *bool `json:"strip_accents"`
	} `json:"normalizer"`
	Model struct {
		Type                    string         `json:"type"`
		UnkToken                string         `json:"unk_token"`
		ContinuingSubwordPrefix string         `json:"continuing_subword_prefix"`
		MaxInputCharsPerWord    int            `json:"max_input_chars_per_word"`
		Vocab                   map[string]int `json:"vocab"`
	} `json:"model"`
}

// =============================================================================
// Loader & encoder
// =============================================================================

// loadTokenizer parses a WordPiece HuggingFace `tokenizer.json` at path.
func loadTokenizer(path string) (*wordPieceTokenizer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tokenizer: %w", err)
	}

	var parsed hfTokenizerJSON
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse tokenizer: %w", err)
	}
	if parsed.Model.Type != "WordPiece" {
		return nil, fmt.Errorf(
			"unsupported tokenizer model %q (want WordPiece)",
			parsed.Model.Type,
		)
	}
	if len(parsed.Model.Vocab) == 0 {
		return nil, errors.New("tokenizer vocab is empty")
	}

	prefix := parsed.Model.ContinuingSubwordPrefix
	if prefix == "" {
		prefix = "##"
	}
	maxChars := parsed.Model.MaxInputCharsPerWord
	if maxChars <= 0 {
		maxChars = 100
	}
	unkTok := parsed.Model.UnkToken
	if unkTok == "" {
		unkTok = "[UNK]"
	}
	unkID, hasUnk := parsed.Model.Vocab[unkTok]
	if !hasUnk {
		unkID = -1
	}

	specialIDs := make(map[int]bool, len(parsed.AddedTokens)+1)
	for _, at := range parsed.AddedTokens {
		if at.Special {
			specialIDs[at.ID] = true
		}
	}
	if hasUnk {
		specialIDs[unkID] = true
	}

	stripAccents := parsed.Normalizer.Lowercase
	if parsed.Normalizer.StripAccents != nil {
		stripAccents = *parsed.Normalizer.StripAccents
	}

	return &wordPieceTokenizer{
		vocab:        parsed.Model.Vocab,
		specialIDs:   specialIDs,
		unkID:        unkID,
		prefix:       prefix,
		maxChars:     maxChars,
		stripAccents: stripAccents,
		lowercase:    parsed.Normalizer.Lowercase,
	}, nil
}

// encode normalizes, pre-tokenizes, and WordPiece-encodes text into token IDs,
// filtering out special tokens ([PAD], [UNK], [CLS], [SEP], [MASK]) for static
// Model2Vec pooling.
func (t *wordPieceTokenizer) encode(text string) []int {
	if t == nil || strings.TrimSpace(text) == "" {
		return nil
	}

	words := bertPreTokenize(t.normalize(text))
	if len(words) == 0 {
		return nil
	}

	ids := make([]int, 0, len(words)*2)
	for _, w := range words {
		t.encodeWord(w, &ids)
	}
	return ids
}

// =============================================================================
// BERT normalization & WordPiece helpers
// =============================================================================

// normalize applies BertNormalizer rules: control removal, CJK padding,
// lowercasing, and accent stripping.
func (t *wordPieceTokenizer) normalize(text string) string {
	var b strings.Builder
	b.Grow(len(text))

	for _, r := range text {
		if r == 0 || r == '\uFFFD' || isBertControl(r) {
			continue
		}
		if unicode.IsSpace(r) {
			b.WriteByte(' ')
			continue
		}
		if isCJKChar(r) {
			b.WriteByte(' ')
			b.WriteRune(r)
			b.WriteByte(' ')
			continue
		}
		if t.lowercase {
			r = unicode.ToLower(r)
		}
		if t.stripAccents {
			if unicode.Is(unicode.Mn, r) {
				continue
			}
			r = foldLatinAccent(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// encodeWord runs greedy longest-match WordPiece tokenization on one
// pre-tokenized word, appending matched non-special token IDs to out.
func (t *wordPieceTokenizer) encodeWord(word string, out *[]int) {
	runes := []rune(word)
	if len(runes) == 0 || len(runes) > t.maxChars {
		return
	}

	var matched []int
	start := 0
	for start < len(runes) {
		end := len(runes)
		foundID := -1
		for start < end {
			sub := string(runes[start:end])
			if start > 0 {
				sub = t.prefix + sub
			}
			if id, ok := t.vocab[sub]; ok {
				foundID = id
				break
			}
			end--
		}
		if foundID < 0 {
			// Any unmatchable piece collapses the word to [UNK], which is
			// excluded from static pooling.
			return
		}
		if !t.specialIDs[foundID] {
			matched = append(matched, foundID)
		}
		start = end
	}
	*out = append(*out, matched...)
}

// bertPreTokenize splits on whitespace and isolates punctuation characters as
// separate single-character tokens.
func bertPreTokenize(text string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}

	for _, r := range text {
		switch {
		case unicode.IsSpace(r):
			flush()
		case isBertPunctuation(r):
			flush()
			out = append(out, string(r))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// isBertControl reports whether r matches BERT BasicTokenizer control runes
// (excluding tab, LF, and CR whitespace).
func isBertControl(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return false
	}
	return unicode.IsControl(r)
}

// isBertPunctuation reports whether r is treated as punctuation by BERT
// BasicTokenizer pre-tokenization.
func isBertPunctuation(r rune) bool {
	if (r >= 33 && r <= 47) ||
		(r >= 58 && r <= 64) ||
		(r >= 91 && r <= 96) ||
		(r >= 123 && r <= 126) {
		return true
	}
	return unicode.IsPunct(r)
}

// isCJKChar reports whether r lies in CJK Unified Ideograph Unicode blocks.
func isCJKChar(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0x20000 && r <= 0x2A6DF) ||
		(r >= 0x2A700 && r <= 0x2B73F) ||
		(r >= 0x2B740 && r <= 0x2B81F) ||
		(r >= 0x2B820 && r <= 0x2CEAF) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x2F800 && r <= 0x2FA1F)
}

// foldLatinAccent maps common lowercase accented Latin letters to ASCII base
// letters when strip_accents is enabled without requiring x/text/unicode/norm.
func foldLatinAccent(r rune) rune {
	switch r {
	case 'à', 'á', 'â', 'ã', 'ä', 'å', 'ā', 'ă', 'ą':
		return 'a'
	case 'ç', 'ć', 'ĉ', 'ċ', 'č':
		return 'c'
	case 'ď', 'đ':
		return 'd'
	case 'è', 'é', 'ê', 'ë', 'ē', 'ĕ', 'ė', 'ę', 'ě':
		return 'e'
	case 'ĝ', 'ğ', 'ġ', 'ģ':
		return 'g'
	case 'ĥ', 'ħ':
		return 'h'
	case 'ì', 'í', 'î', 'ï', 'ĩ', 'ī', 'ĭ', 'į', 'ı':
		return 'i'
	case 'ĵ':
		return 'j'
	case 'ķ':
		return 'k'
	case 'ĺ', 'ļ', 'ľ', 'ŀ', 'ł':
		return 'l'
	case 'ñ', 'ń', 'ņ', 'ň':
		return 'n'
	case 'ò', 'ó', 'ô', 'õ', 'ö', 'ø', 'ō', 'ŏ', 'ő':
		return 'o'
	case 'ŕ', 'ŗ', 'ř':
		return 'r'
	case 'ś', 'ŝ', 'ş', 'š':
		return 's'
	case 'ţ', 'ť', 'ŧ':
		return 't'
	case 'ù', 'ú', 'û', 'ü', 'ũ', 'ū', 'ŭ', 'ů', 'ű', 'ų':
		return 'u'
	case 'ŵ':
		return 'w'
	case 'ý', 'ÿ', 'ŷ':
		return 'y'
	case 'ź', 'ż', 'ž':
		return 'z'
	default:
		return r
	}
}
