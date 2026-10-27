package models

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

func sum(b []byte) string {
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}

// isolatedCache points the user cache directory at a test directory.
func isolatedCache(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	for _, env := range []string{"XDG_CACHE_HOME", "HOME", "LOCALAPPDATA", "AppData"} {
		t.Setenv(env, tmp)
	}
	root, err := CacheRoot()
	if err != nil {
		t.Fatalf("CacheRoot: %v", err)
	}
	if !strings.HasPrefix(root, tmp) {
		t.Fatalf("CacheRoot = %q, want it under %q", root, tmp)
	}
	return root
}

func TestManifest(t *testing.T) {
	if _, err := Lookup(DefaultModel); err != nil {
		t.Fatalf("default model %q missing from manifest: %v", DefaultModel, err)
	}
	for _, m := range manifest {
		if m.ID == "" || m.Repo == "" || !strings.Contains(m.Repo, "/") || len(m.Revision) != 40 {
			t.Errorf("model %+v is not pinned to a repository and revision", m.ID)
		}
		if strings.Join(m.Labels, ",") != "SAFE,INJECTION" {
			t.Errorf("model %s labels = %v", m.ID, m.Labels)
		}
		if m.Window <= 0 || m.Window > m.MaxTokens || m.Overlap >= m.Window || m.Batch <= 0 {
			t.Errorf("model %s windowing = max %d window %d overlap %d batch %d",
				m.ID, m.MaxTokens, m.Window, m.Overlap, m.Batch)
		}
		if _, err := m.Variant(DefaultVariant); err != nil {
			t.Errorf("model %s: %v", m.ID, err)
		}
		for _, v := range m.Variants {
			if v.Name == "" || len(v.Files) < 2 {
				t.Errorf("model %s variant %+v has no files", m.ID, v.Name)
			}
			for _, f := range v.Files {
				if f.RepoPath == "" || f.LocalName == "" || len(f.SHA256) != 64 || f.Size <= 0 {
					t.Errorf("model %s variant %s has an unpinned file %+v", m.ID, v.Name, f)
				}
			}
			if name := weightName(v); name == "" || name == tokenizerLocal {
				t.Errorf("model %s variant %s weight file = %q", m.ID, v.Name, name)
			}
		}
	}
}

func TestLookupDefaultsAndErrors(t *testing.T) {
	m, err := Lookup("")
	if err != nil {
		t.Fatalf("Lookup(\"\"): %v", err)
	}
	if m.ID != DefaultModel {
		t.Errorf("Lookup(\"\") = %q, want %q", m.ID, DefaultModel)
	}
	if _, err := Lookup("no-such-model"); err == nil || !strings.Contains(err.Error(), "known models") {
		t.Fatalf("Lookup(unknown) error = %v", err)
	}
	v, err := m.Variant("")
	if err != nil {
		t.Fatalf("Variant(\"\"): %v", err)
	}
	if v.Name != DefaultVariant {
		t.Errorf("Variant(\"\") = %q, want %q", v.Name, DefaultVariant)
	}
	if _, err := m.Variant("no-such-variant"); err == nil || !strings.Contains(err.Error(), "available variants") {
		t.Fatalf("Variant(unknown) error = %v", err)
	}
}

func TestDirLayout(t *testing.T) {
	root := isolatedCache(t)
	m, err := Lookup("")
	if err != nil {
		t.Fatal(err)
	}
	v, err := m.Variant("")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := Dir(m, v)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, m.ID, m.Revision, v.Name)
	if dir != want {
		t.Fatalf("Dir = %q, want %q", dir, want)
	}
}

func TestResolveFromCache(t *testing.T) {
	isolatedCache(t)
	if _, err := Resolve("", "", ""); err == nil || !strings.Contains(err.Error(), "outpost models pull") {
		t.Fatalf("Resolve without artifacts error = %v, want the pull hint", err)
	}

	m, err := Lookup("")
	if err != nil {
		t.Fatal(err)
	}
	v, err := m.Variant("")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := Dir(m, v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{weightName(v), tokenizerLocal} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	resolved, err := Resolve("", "", "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.ModelPath != filepath.Join(dir, weightName(v)) {
		t.Errorf("ModelPath = %q", resolved.ModelPath)
	}
	if resolved.TokenizerPath != filepath.Join(dir, tokenizerLocal) {
		t.Errorf("TokenizerPath = %q", resolved.TokenizerPath)
	}
	if resolved.Model.ID != m.ID || resolved.Variant.Name != v.Name {
		t.Errorf("resolved identity = %s/%s", resolved.Model.ID, resolved.Variant.Name)
	}
}

func TestResolveFromModelDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := Resolve("", "", dir); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("Resolve on an empty model_dir error = %v", err)
	}
	for _, name := range []string{"model.onnx", "tokenizer.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	resolved, err := Resolve("", "", dir)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.Dir != dir || resolved.ModelPath != filepath.Join(dir, "model.onnx") ||
		resolved.TokenizerPath != filepath.Join(dir, "tokenizer.json") {
		t.Fatalf("resolved = %+v", resolved)
	}
	if _, err := Resolve("no-such-model", "", dir); err == nil {
		t.Fatal("Resolve accepted an unknown model with a model_dir override")
	}
}

// testRepo serves files for a fake repository over HTTP.
type testRepo struct {
	files    map[string][]byte
	requests map[string]int
}

func newTestRepo() *testRepo {
	return &testRepo{files: map[string][]byte{}, requests: map[string]int{}}
}

func (r *testRepo) add(path string, content []byte) File {
	r.files[path] = content
	return File{RepoPath: path, LocalName: filepath.Base(path), SHA256: sum(content), Size: int64(len(content))}
}

func (r *testRepo) start(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		parts := strings.SplitN(strings.TrimPrefix(req.URL.Path, "/"), "/resolve/", 2)
		if len(parts) != 2 {
			http.NotFound(w, req)
			return
		}
		rest := parts[1]
		path := rest[strings.Index(rest, "/")+1:]
		content, ok := r.files[path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		r.requests[path]++
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	old := resolveBase
	resolveBase = srv.URL
	t.Cleanup(func() { resolveBase = old })
}

func TestPullDownloadsVerifiesAndCaches(t *testing.T) {
	isolatedCache(t)
	repo := newTestRepo()
	weights := repo.add("onnx/model.onnx", []byte("weights"))
	tokenizer := repo.add("tokenizer.json", []byte("tokenizer.json contents"))
	repo.start(t)

	model := Model{ID: "outpost/test", Repo: "outpost/test", Revision: strings.Repeat("a", 40)}
	variant := Variant{Name: "fp32", Files: []File{weights, tokenizer}}
	dir, err := Dir(model, variant)
	if err != nil {
		t.Fatal(err)
	}

	var reportedFile string
	var reportedDone, reportedTotal int64
	progress := func(file string, done, total int64) {
		reportedFile, reportedDone, reportedTotal = file, done, total
	}

	ctx := context.Background()
	if err := Pull(ctx, model, variant, false, progress); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	for _, f := range variant.Files {
		got, err := os.ReadFile(filepath.Join(dir, f.LocalName))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(repo.files[f.RepoPath]) {
			t.Errorf("%s content = %q", f.LocalName, got)
		}
	}
	if reportedFile != tokenizer.LocalName || reportedDone != reportedTotal {
		t.Errorf("last progress = %s %d/%d, want a complete %s", reportedFile, reportedDone, reportedTotal, tokenizer.LocalName)
	}

	// A second pull finds verified files and does not touch the network.
	before := repo.requests[weights.RepoPath] + repo.requests[tokenizer.RepoPath]
	if err := Pull(ctx, model, variant, false, nil); err != nil {
		t.Fatalf("cached Pull: %v", err)
	}
	if after := repo.requests[weights.RepoPath] + repo.requests[tokenizer.RepoPath]; after != before {
		t.Errorf("cached Pull made %d requests, want none", after-before)
	}

	// A corrupted file is re-downloaded.
	if err := os.WriteFile(filepath.Join(dir, weights.LocalName), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Pull(ctx, model, variant, false, nil); err != nil {
		t.Fatalf("repair Pull: %v", err)
	}
	if repo.requests[weights.RepoPath] != 2 {
		t.Errorf("weights downloaded %d times, want 2", repo.requests[weights.RepoPath])
	}

	// --force downloads even verified files.
	if err := Pull(ctx, model, variant, true, nil); err != nil {
		t.Fatalf("forced Pull: %v", err)
	}
	if repo.requests[weights.RepoPath] != 3 {
		t.Errorf("weights downloaded %d times after force, want 3", repo.requests[weights.RepoPath])
	}
}

func TestPullRejectsChecksumMismatch(t *testing.T) {
	isolatedCache(t)
	repo := newTestRepo()
	weights := repo.add("onnx/model.onnx", []byte("expected weights"))
	weights.SHA256 = sum([]byte("other weights"))
	repo.start(t)

	model := Model{ID: "outpost/test", Repo: "outpost/test", Revision: strings.Repeat("b", 40)}
	variant := Variant{Name: "fp32", Files: []File{weights}}
	err := Pull(context.Background(), model, variant, false, nil)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Pull error = %v, want a checksum mismatch", err)
	}
	dir, dirErr := Dir(model, variant)
	if dirErr != nil {
		t.Fatal(dirErr)
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("failed pull left files behind: %v", entries)
	}
}

func TestPullRejectsWrongSize(t *testing.T) {
	isolatedCache(t)
	repo := newTestRepo()
	weights := repo.add("onnx/model.onnx", []byte("short"))
	weights.Size = int64(len("short")) + 10
	repo.start(t)

	model := Model{ID: "outpost/test", Repo: "outpost/test", Revision: strings.Repeat("c", 40)}
	variant := Variant{Name: "fp32", Files: []File{weights}}
	err := Pull(context.Background(), model, variant, false, nil)
	if err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("Pull error = %v, want a size mismatch", err)
	}
}
