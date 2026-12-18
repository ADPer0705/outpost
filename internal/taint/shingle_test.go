package taint

import (
	"hash/fnv"
	"slices"
	"strings"
	"testing"
)

func TestNormalizationPlaceholderStrippingAndEntities(t *testing.T) {
	in := "Hello \uff21\uff22\uff23   [REDACTED:OPENAI_KEY]\n\tWorld"
	stripped := StripRedactedPlaceholders(in)
	if strings.Contains(stripped, "REDACTED") {
		t.Fatalf("placeholder survived StripRedactedPlaceholders: %q", stripped)
	}

	norm := NormalizeText(stripped)
	if norm != "hello abc world" {
		t.Fatalf("NormalizeText = %q, want %q", norm, "hello abc world")
	}

	compact := CompactStream("\uff21-\uff22_\uff23.1/2 3")
	if compact != "abc123" {
		t.Fatalf("CompactStream = %q, want %q", compact, "abc123")
	}

	// ExtractEntities skips [REDACTED:...] and short (<10 compact) values,
	// while trimming trailing sentence punctuation on key=value secrets.
	sample := "password=short12. [REDACTED:SECRET_KEY] " +
		"api_key=valid_long_key_99; dev@example.com 192.168.10.20"
	ents := ExtractEntities(sample)
	want := []string{"valid_long_key_99", "dev@example.com", "192.168.10.20"}
	if !slices.Equal(ents, want) {
		t.Fatalf("ExtractEntities = %v, want %v", ents, want)
	}
}

func TestFNV64aWinnowAndShingleContainment(t *testing.T) {
	// Verify inline fnv64a matches hash/fnv.New64a() bit-for-bit.
	samples := []string{
		"",
		"a",
		"hello world",
		"project phoenix closes december 12",
		strings.Repeat("xyz123", 20),
	}
	for _, s := range samples {
		h := fnv.New64a()
		_, _ = h.Write([]byte(s))
		if got, want := fnv64a(s), h.Sum64(); got != want {
			t.Fatalf("fnv64a(%q) = %x, want %x", s, got, want)
		}
	}

	// winnow guards w <= 0 and len <= w by returning input unchanged.
	seq := []uint64{9, 4, 7, 2}
	if got := winnow(seq, 0); !slices.Equal(got, seq) {
		t.Fatalf("winnow(w=0) = %v, want %v", got, seq)
	}
	if got := winnow(seq, 4); !slices.Equal(got, seq) {
		t.Fatalf("winnow(len==w) = %v, want %v", got, seq)
	}

	if got := ExtractShingles("[REDACTED:SECRET]"); got != nil {
		t.Fatalf("expected nil shingles after stripping placeholder, got %v", got)
	}
	if got := ExtractQueryShingles("   "); got != nil {
		t.Fatalf("expected nil query shingles for blank input, got %v", got)
	}

	doc := "Confidential update: Project Phoenix closes December 12 for forty two million USD."
	docShingles := ExtractShingles(doc)
	if len(docShingles) == 0 {
		t.Fatal("expected non-empty document shingles")
	}
	docSet := make(map[uint64]struct{}, len(docShingles))
	for _, h := range docShingles {
		docSet[h] = struct{}{}
	}

	query := "Status: Project Phoenix closes December 12 for forty two million USD in Q4."
	var hits int
	for _, qh := range ExtractQueryShingles(query) {
		if _, ok := docSet[qh]; ok {
			hits++
		}
	}
	if hits < 2 {
		t.Fatalf("expected >=2 overlapping shingles between verbatim excerpts, got %d", hits)
	}
}
