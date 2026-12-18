package detector

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// =============================================================================
// Constants & types
// =============================================================================

const (
	maxSafetensorsHeader = 10 << 20 // 10 MiB upper bound on JSON header
	maxSafetensorsRows   = 1_000_000
	maxSafetensorsCols   = 8192
)

// embeddingTable stores a row-major float32 token embedding matrix loaded from
// a SafeTensors file.
type embeddingTable struct {
	rows int
	cols int
	data []float32
}

// safetensorMeta describes one tensor entry decoded from a SafeTensors header.
type safetensorMeta struct {
	DType       string   `json:"dtype"`
	Shape       []int    `json:"shape"`
	DataOffsets [2]int64 `json:"data_offsets"`
}

// =============================================================================
// SafeTensors loader & pooling
// =============================================================================

// loadEmbeddingTable parses the `"embeddings"` F32 2-D tensor from a
// SafeTensors file at path, strictly validating header size, tensor shape,
// and byte offsets before allocating or reading tensor data.
func loadEmbeddingTable(path string) (*embeddingTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open safetensors: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat safetensors: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("safetensors %s is not a regular file", path)
	}
	fileSize := info.Size()
	if fileSize < 8 {
		return nil, errors.New("safetensors file too small for header length")
	}

	// read 8-byte little-endian header length and JSON header
	var lenBuf [8]byte
	if _, err := io.ReadFull(f, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read safetensors header length: %w", err)
	}
	headerLen := binary.LittleEndian.Uint64(lenBuf[:])
	if headerLen == 0 || headerLen > maxSafetensorsHeader {
		return nil, fmt.Errorf("invalid safetensors header length %d", headerLen)
	}
	if int64(headerLen) > fileSize-8 {
		return nil, errors.New("safetensors header exceeds file size")
	}

	headerBytes := make([]byte, int(headerLen))
	if _, err := io.ReadFull(f, headerBytes); err != nil {
		return nil, fmt.Errorf("read safetensors header: %w", err)
	}

	var rawHeader map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &rawHeader); err != nil {
		return nil, fmt.Errorf("parse safetensors header: %w", err)
	}
	metaRaw, ok := rawHeader["embeddings"]
	if !ok {
		return nil, errors.New("safetensors missing \"embeddings\" tensor")
	}
	var meta safetensorMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, fmt.Errorf("parse embeddings tensor metadata: %w", err)
	}

	// validate dtype, shape, and data offsets before allocation
	if meta.DType != "F32" {
		return nil, fmt.Errorf("unsupported embeddings dtype %q (want F32)", meta.DType)
	}
	if len(meta.Shape) != 2 || meta.Shape[0] <= 0 || meta.Shape[1] <= 0 {
		return nil, fmt.Errorf("invalid embeddings shape %v", meta.Shape)
	}
	rows, cols := meta.Shape[0], meta.Shape[1]
	if rows > maxSafetensorsRows || cols > maxSafetensorsCols {
		return nil, fmt.Errorf("embeddings shape %v exceeds safety bounds", meta.Shape)
	}
	startOff, endOff := meta.DataOffsets[0], meta.DataOffsets[1]
	dataBase := int64(8) + int64(headerLen)
	expectedBytes := int64(rows) * int64(cols) * 4
	if startOff < 0 || endOff <= startOff ||
		endOff-startOff != expectedBytes ||
		endOff > fileSize-dataBase {
		return nil, fmt.Errorf(
			"invalid embeddings data_offsets %v for file size %d",
			meta.DataOffsets,
			fileSize,
		)
	}

	// seek to tensor payload and decode little-endian float32 elements
	if _, err := f.Seek(dataBase+startOff, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek embeddings data: %w", err)
	}
	rawBytes := make([]byte, int(expectedBytes))
	if _, err := io.ReadFull(f, rawBytes); err != nil {
		return nil, fmt.Errorf("read embeddings data: %w", err)
	}

	data := make([]float32, rows*cols)
	for i := range data {
		bits := binary.LittleEndian.Uint32(rawBytes[i*4 : i*4+4])
		data[i] = math.Float32frombits(bits)
	}

	return &embeddingTable{
		rows: rows,
		cols: cols,
		data: data,
	}, nil
}

// poolAndNormalize computes the L2-normalized mean of the embedding rows for
// ids, returning a zero vector of length cols when no valid IDs match.
func (t *embeddingTable) poolAndNormalize(ids []int) []float32 {
	out := make([]float32, t.cols)
	if t == nil || t.cols == 0 || len(ids) == 0 {
		return out
	}

	acc := make([]float64, t.cols)
	count := 0
	for _, id := range ids {
		if id < 0 || id >= t.rows {
			continue
		}
		row := t.data[id*t.cols : (id+1)*t.cols]
		for j, v := range row {
			acc[j] += float64(v)
		}
		count++
	}
	if count == 0 {
		return out
	}

	inv := 1.0 / float64(count)
	var sqNorm float64
	for j := range acc {
		acc[j] *= inv
		sqNorm += acc[j] * acc[j]
	}
	if sqNorm <= 0 || math.IsNaN(sqNorm) || math.IsInf(sqNorm, 0) {
		return out
	}

	norm := math.Sqrt(sqNorm)
	for j, v := range acc {
		out[j] = float32(v / norm)
	}
	return out
}

// cosineSimilarity computes the dot-product cosine similarity between two
// L2-normalized vectors of equal non-zero length.
func cosineSimilarity(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		fa := float64(a[i])
		fb := float64(b[i])
		dot += fa * fb
		na += fa * fa
		nb += fb * fb
	}
	if na <= 0 || nb <= 0 {
		return 0
	}
	sim := dot / (math.Sqrt(na) * math.Sqrt(nb))
	if math.IsNaN(sim) || math.IsInf(sim, 0) {
		return 0
	}
	return sim
}
