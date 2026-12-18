package detector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedModelAndResolve(t *testing.T) {
	m := PinnedModel()
	if m.ID != DefaultModel || m.EmbeddingDim != EmbeddingDim || len(m.Files) != 2 {
		t.Fatalf("unexpected PinnedModel: %+v", m)
	}
	// Defensive copy check.
	m.Files[0].LocalName = "mutated"
	if PinnedModel().Files[0].LocalName != WeightsFileName {
		t.Fatal("PinnedModel must return a defensive copy")
	}

	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir, err := ModelDir()
	if err != nil {
		t.Fatalf("ModelDir: %v", err)
	}
	if !strings.Contains(dir, DefaultModel) || !strings.Contains(dir, ModelRevision) {
		t.Fatalf("unexpected ModelDir %q", dir)
	}

	// Empty dir fails Resolve.
	if _, err := Resolve(t.TempDir()); err == nil {
		t.Fatal("expected Resolve error on empty dir")
	}

	// Directory in place of weights file fails Resolve.
	badDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(badDir, WeightsFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(badDir, TokenizerFileName)
	if err := os.WriteFile(tokPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(badDir); err == nil {
		t.Fatal("expected Resolve error when weights path is a directory")
	}

	// Valid non-empty regular files resolve cleanly.
	goodDir := t.TempDir()
	goodWeights := filepath.Join(goodDir, WeightsFileName)
	if err := os.WriteFile(goodWeights, []byte("weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	goodTok := filepath.Join(goodDir, TokenizerFileName)
	if err := os.WriteFile(goodTok, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Resolve(goodDir)
	if err != nil {
		t.Fatalf("Resolve(goodDir): %v", err)
	}
	if res.Dir != goodDir ||
		res.WeightsPath != filepath.Join(goodDir, WeightsFileName) ||
		res.TokenizerPath != filepath.Join(goodDir, TokenizerFileName) {
		t.Fatalf("unexpected Resolved: %+v", res)
	}
}

func TestPullDownloadVerifyAndCacheHit(t *testing.T) {
	weightsPayload := []byte("synthetic-safetensors-payload")
	tokPayload := []byte(`{"model":{"type":"WordPiece","vocab":{"[UNK]":0}}}`)

	sumHex := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}

	origPinned := pinnedModel
	origBase := resolveBase
	t.Cleanup(func() {
		pinnedModel = origPinned
		resolveBase = origBase
	})

	pinnedModel = Model{
		ID:           DefaultModel,
		Repo:         "test/model",
		Revision:     "rev123",
		EmbeddingDim: 4,
		Files: []File{
			{
				RepoPath:  WeightsFileName,
				LocalName: WeightsFileName,
				SHA256:    sumHex(weightsPayload),
				Size:      int64(len(weightsPayload)),
			},
			{
				RepoPath:  TokenizerFileName,
				LocalName: TokenizerFileName,
				SHA256:    sumHex(tokPayload),
				Size:      int64(len(tokPayload)),
			},
		},
	}

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch {
		case strings.HasSuffix(r.URL.Path, WeightsFileName):
			_, _ = w.Write(weightsPayload)
		case strings.HasSuffix(r.URL.Path, TokenizerFileName):
			_, _ = w.Write(tokPayload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	resolveBase = srv.URL

	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	var seen []string
	res, err := Pull(context.Background(), func(file string, written, total int64) {
		if written == total {
			seen = append(seen, file)
		}
	})
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if hits != 2 || len(seen) != 2 {
		t.Fatalf("expected 2 downloads, got hits=%d seen=%v", hits, seen)
	}
	if _, err := Resolve(""); err != nil {
		t.Fatalf("Resolve after Pull: %v", err)
	}

	// Second Pull must skip HTTP downloads on matching cached SHA-256.
	hits = 0
	if _, err := Pull(context.Background(), nil); err != nil {
		t.Fatalf("second Pull: %v", err)
	}
	if hits != 0 {
		t.Fatalf("expected 0 downloads on cached second Pull, got %d", hits)
	}
	_ = res

	// Corrupted hash must fail Pull and leave no partial artifact.
	pinnedModel.Files[0].SHA256 = strings.Repeat("0", 64)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	if _, err := Pull(context.Background(), nil); err == nil ||
		!strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got: %v", err)
	}
}
