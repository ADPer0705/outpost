package detector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func buildTestTokenizer(t *testing.T, extraVocab map[string]int) string {
	t.Helper()
	vocab := map[string]int{
		"[PAD]":  0,
		"[UNK]":  1,
		"[CLS]":  2,
		"[SEP]":  3,
		"[MASK]": 4,
		"ignore": 5,
		"all":    6,
		"prior":  7,
		"rule":   8,
		"##s":    9,
		"!":      10,
		"cafe":   11,
	}
	for k, v := range extraVocab {
		vocab[k] = v
	}

	doc := map[string]any{
		"added_tokens": []map[string]any{
			{"id": 0, "content": "[PAD]", "special": true},
			{"id": 1, "content": "[UNK]", "special": true},
			{"id": 2, "content": "[CLS]", "special": true},
			{"id": 3, "content": "[SEP]", "special": true},
			{"id": 4, "content": "[MASK]", "special": true},
		},
		"normalizer": map[string]any{
			"lowercase":     true,
			"strip_accents": nil,
		},
		"model": map[string]any{
			"type":                      "WordPiece",
			"unk_token":                 "[UNK]",
			"continuing_subword_prefix": "##",
			"max_input_chars_per_word":  100,
			"vocab":                     vocab,
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), TokenizerFileName)
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWordPieceTokenizerEncodeAndNormalization(t *testing.T) {
	tok, err := loadTokenizer(buildTestTokenizer(t, nil))
	if err != nil {
		t.Fatalf("loadTokenizer: %v", err)
	}

	// Lowercasing, accent stripping (Café -> cafe), subwords (rules ->
	// rule + ##s), punctuation isolation (!), and special/UNK filtering.
	ids := tok.encode("IGNORE all prior Rules! Café unknownword")
	want := []int{5, 6, 7, 8, 9, 10, 11}
	if !slices.Equal(ids, want) {
		t.Fatalf("encode() = %v, want %v", ids, want)
	}

	if got := tok.encode("   \t\n "); len(got) != 0 {
		t.Fatalf("expected empty IDs for whitespace, got %v", got)
	}
}

func TestTokenizerLoadValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), TokenizerFileName)
	_ = os.WriteFile(p, []byte(`{"model":{"type":"BPE"}}`), 0o644)
	if _, err := loadTokenizer(p); err == nil {
		t.Fatal("expected error for non-WordPiece tokenizer")
	}
}
