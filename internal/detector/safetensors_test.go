package detector

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestSafetensors(t *testing.T, rows [][]float32) string {
	t.Helper()
	if len(rows) == 0 || len(rows[0]) == 0 {
		t.Fatal("empty test rows")
	}
	cols := len(rows[0])
	payload := make([]byte, len(rows)*cols*4)
	for i, r := range rows {
		for j, v := range r {
			off := (i*cols + j) * 4
			binary.LittleEndian.PutUint32(payload[off:off+4], math.Float32bits(v))
		}
	}

	headerObj := map[string]any{
		"embeddings": safetensorMeta{
			DType:       "F32",
			Shape:       []int{len(rows), cols},
			DataOffsets: [2]int64{0, int64(len(payload))},
		},
	}
	headerBytes, err := json.Marshal(headerObj)
	if err != nil {
		t.Fatal(err)
	}

	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(headerBytes)))

	out := make([]byte, 0, 8+len(headerBytes)+len(payload))
	out = append(out, lenBuf[:]...)
	out = append(out, headerBytes...)
	out = append(out, payload...)

	p := filepath.Join(t.TempDir(), WeightsFileName)
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSafetensorsLoadPoolAndCosine(t *testing.T) {
	p := buildTestSafetensors(t, [][]float32{
		{0, 0, 0, 0},
		{1, 0, 0, 0},
		{0, 3, 0, 0},
	})
	tbl, err := loadEmbeddingTable(p)
	if err != nil {
		t.Fatalf("loadEmbeddingTable: %v", err)
	}
	if tbl.rows != 3 || tbl.cols != 4 {
		t.Fatalf("got shape (%d,%d), want (3,4)", tbl.rows, tbl.cols)
	}

	// Mean of row 1 (1,0,0,0) and row 2 (0,3,0,0) = (0.5, 1.5, 0, 0).
	vec := tbl.poolAndNormalize([]int{1, 2, 999, -1})
	sim1 := cosineSimilarity(vec, []float32{1, 0, 0, 0})
	sim2 := cosineSimilarity(vec, []float32{0, 1, 0, 0})
	if sim1 <= 0 || sim2 <= sim1 {
		t.Fatalf("unexpected similarities sim1=%v sim2=%v", sim1, sim2)
	}
	self := cosineSimilarity(vec, vec)
	if math.Abs(self-1.0) > 1e-5 {
		t.Fatalf("self cosine = %v, want ~1.0", self)
	}

	// Empty or all-zero vectors return zero vector cleanly.
	zeroVec := tbl.poolAndNormalize([]int{0})
	for i, v := range zeroVec {
		if v != 0 {
			t.Fatalf("zeroVec[%d] = %v, want 0", i, v)
		}
	}
	if got := cosineSimilarity(zeroVec, vec); got != 0 {
		t.Fatalf("cosine with zero vector = %v, want 0", got)
	}
}

func TestSafetensorsValidationErrors(t *testing.T) {
	dir := t.TempDir()

	// Too small.
	small := filepath.Join(dir, "small.safetensors")
	_ = os.WriteFile(small, []byte("abc"), 0o644)
	if _, err := loadEmbeddingTable(small); err == nil {
		t.Fatal("expected error for truncated file")
	}

	// Oversized header length rejected before allocation.
	huge := filepath.Join(dir, "huge.safetensors")
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], maxSafetensorsHeader+1)
	_ = os.WriteFile(huge, append(lenBuf[:], []byte("{}")...), 0o644)
	if _, err := loadEmbeddingTable(huge); err == nil ||
		!strings.Contains(err.Error(), "header length") {
		t.Fatalf("expected invalid header length error, got: %v", err)
	}

	// Unsupported dtype.
	badDtype := filepath.Join(dir, "f16.safetensors")
	hdr, _ := json.Marshal(map[string]any{
		"embeddings": safetensorMeta{
			DType:       "F16",
			Shape:       []int{1, 2},
			DataOffsets: [2]int64{0, 4},
		},
	})
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(hdr)))
	blob := append(append([]byte{}, lenBuf[:]...), hdr...)
	blob = append(blob, 0, 0, 0, 0)
	_ = os.WriteFile(badDtype, blob, 0o644)
	if _, err := loadEmbeddingTable(badDtype); err == nil ||
		!strings.Contains(err.Error(), "unsupported embeddings dtype") {
		t.Fatalf("expected unsupported dtype error, got: %v", err)
	}
}
