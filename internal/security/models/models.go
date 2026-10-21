// Package models describes, resolves and downloads the local model artifacts
// used by Outpost's mandatory prompt-injection detector.
//
// The manifest is code, not configuration: every artifact is pinned to a
// revision and a SHA-256 so the detector can never silently run a different
// model than the one Outpost was built and tested against. `outpost models
// pull` is the only supported way to populate the cache; Outpost never
// downloads anything at startup.
package models

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/security"
	"github.com/ADPer0705/outpost/internal/version"
)

const (
	// DefaultModel is the classifier Outpost runs unless configured otherwise.
	DefaultModel = "prompt-injection-guard-small"
	// DefaultVariant is the artifact precision used unless configured otherwise.
	DefaultVariant = "fp32"

	// tokenizerFile is the tokenizer vocabulary shared by every variant. It is
	// served from the repository root, not from the onnx/ subdirectory.
	tokenizerRepoPath = "tokenizer.json"
	tokenizerLocal    = "tokenizer.json"

	// downloadTimeout bounds one HTTP transfer. Model files are large
	// (hundreds of megabytes), so this is deliberately generous.
	downloadTimeout = 30 * time.Minute
)

// resolveBase is the Hugging Face resolver prefix; tests override it.
var resolveBase = "https://huggingface.co"

// File is one pinned artifact inside a model repository.
type File struct {
	// RepoPath is the path inside the Hugging Face repository.
	RepoPath string
	// LocalName is the file name inside the local model directory.
	LocalName string
	// SHA256 is the lowercase hex digest of the file.
	SHA256 string
	// Size is the exact file size in bytes.
	Size int64
}

// Variant is one set of artifacts for a model: the weights plus tokenizer.
type Variant struct {
	Name  string
	Files []File
}

// Model is one pinned classifier revision and the runtime shape its ONNX
// export was validated with.
type Model struct {
	// ID is Outpost's name for the model: the value of
	// security.prompt_injection.model and the directory name in the cache.
	ID string
	// Repo is the Hugging Face repository path the artifacts come from.
	Repo string
	// Revision is the pinned repository commit.
	Revision string
	// Labels are the classifier outputs in logits order.
	Labels []string
	// MaxTokens is the model's maximum sequence length. Window, Overlap and
	// Batch describe how Outpost windows longer inputs.
	MaxTokens int
	Window    int
	Overlap   int
	Batch     int
	Variants  []Variant
}

var manifest = []Model{
	{
		ID:        "prompt-injection-guard-small",
		Repo:      "Horizon-Labs/prompt-injection-guard-small",
		Revision:  "0e3774536debbcd71dbb8534ef71451b583853b8",
		Labels:    []string{security.LabelSafe, security.LabelInjection},
		MaxTokens: 8192,
		Window:    2048,
		Overlap:   512,
		Batch:     4,
		Variants: []Variant{
			{
				Name: "fp32",
				Files: []File{
					{
						RepoPath:  "onnx/model.onnx",
						LocalName: "model.onnx",
						SHA256:    "e7aacffc0fe5b5a9362b2faea2c2aa7067d55ce88fb64b54a4dc2ec39e4523e7",
						Size:      563101474,
					},
					{
						RepoPath:  tokenizerRepoPath,
						LocalName: tokenizerLocal,
						SHA256:    "47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
						Size:      34387555,
					},
				},
			},
			{
				Name: "int8",
				Files: []File{
					{
						RepoPath:  "onnx/model_quantized.onnx",
						LocalName: "model_quantized.onnx",
						SHA256:    "61cd0741cdbfcc229e32e1de1392f352736d87d1e8b3c2b67ad9836bb7910d5d",
						Size:      268409234,
					},
					{
						RepoPath:  tokenizerRepoPath,
						LocalName: tokenizerLocal,
						SHA256:    "47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
						Size:      34387555,
					},
				},
			},
		},
	},
	{
		ID:        "prompt-injection-guard-base",
		Repo:      "Horizon-Labs/prompt-injection-guard-base",
		Revision:  "495ee67524911c8409f7aec7b5f135b94aef15ea",
		Labels:    []string{security.LabelSafe, security.LabelInjection},
		MaxTokens: 8192,
		Window:    2048,
		Overlap:   512,
		Batch:     4,
		Variants: []Variant{
			{
				Name: "fp32",
				Files: []File{
					{
						RepoPath:  "onnx/model.onnx",
						LocalName: "model.onnx",
						SHA256:    "5ae9f527897b1ffcb2b13440875769d0c28a25fb976b8b42465f0ad5b462b61b",
						Size:      1230730152,
					},
					{
						RepoPath:  tokenizerRepoPath,
						LocalName: tokenizerLocal,
						SHA256:    "47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
						Size:      34387555,
					},
				},
			},
			{
				Name: "int8",
				Files: []File{
					{
						RepoPath:  "onnx/model_quantized.onnx",
						LocalName: "model_quantized.onnx",
						SHA256:    "682d805f93f823d5a1ac73bd55808719c5489f14846faf20b97fd40dfc28b4be",
						Size:      641125912,
					},
					{
						RepoPath:  tokenizerRepoPath,
						LocalName: tokenizerLocal,
						SHA256:    "47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
						Size:      34387555,
					},
				},
			},
		},
	},
}

// List returns every model in the manifest, sorted by ID.
func List() []Model {
	out := append([]Model(nil), manifest...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lookup returns the manifest entry for id, or an error listing the known IDs.
func Lookup(id string) (Model, error) {
	if id == "" {
		id = DefaultModel
	}
	for _, m := range manifest {
		if m.ID == id {
			return m, nil
		}
	}
	return Model{}, fmt.Errorf("unknown model %q; known models: %s", id, strings.Join(modelIDs(), ", "))
}

// Variant returns the named variant of the model, or an error listing the
// variants the model ships.
func (m Model) Variant(name string) (Variant, error) {
	if name == "" {
		name = DefaultVariant
	}
	for _, v := range m.Variants {
		if v.Name == name {
			return v, nil
		}
	}
	names := make([]string, 0, len(m.Variants))
	for _, v := range m.Variants {
		names = append(names, v.Name)
	}
	return Variant{}, fmt.Errorf("model %s has no variant %q; available variants: %s", m.ID, name, strings.Join(names, ", "))
}

func modelIDs() []string {
	ids := make([]string, 0, len(manifest))
	for _, m := range manifest {
		ids = append(ids, m.ID)
	}
	sort.Strings(ids)
	return ids
}

// Resolved is a model variant installed on disk and ready to load.
type Resolved struct {
	Model         Model
	Variant       Variant
	Dir           string
	ModelPath     string
	TokenizerPath string
}

// CacheRoot returns the directory that holds downloaded model artifacts.
func CacheRoot() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolving user cache dir: %w", err)
	}
	return filepath.Join(base, "outpost", "models"), nil
}

// Dir returns the cache directory for one model variant.
func Dir(m Model, v Variant) (string, error) {
	root, err := CacheRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, m.ID, m.Revision, v.Name), nil
}

// Resolve locates an installed model variant. modelDir, when set, overrides
// the cache and must contain model.onnx and tokenizer.json. Resolve never
// downloads: a missing artifact is an error telling the user what to run.
func Resolve(modelID, variantName, modelDir string) (Resolved, error) {
	m, err := Lookup(modelID)
	if err != nil {
		return Resolved{}, err
	}
	v, err := m.Variant(variantName)
	if err != nil {
		return Resolved{}, err
	}
	resolved := Resolved{Model: m, Variant: v}
	if modelDir != "" {
		resolved.Dir = modelDir
		resolved.ModelPath = filepath.Join(modelDir, "model.onnx")
		resolved.TokenizerPath = filepath.Join(modelDir, tokenizerLocal)
	} else {
		dir, err := Dir(m, v)
		if err != nil {
			return Resolved{}, err
		}
		resolved.Dir = dir
		resolved.ModelPath = filepath.Join(dir, weightName(v))
		resolved.TokenizerPath = filepath.Join(dir, tokenizerLocal)
	}
	if err := requireFile(resolved.ModelPath); err != nil {
		return Resolved{}, fmt.Errorf("%w; install it with: outpost models pull %s --variant %s",
			err, m.ID, v.Name)
	}
	if err := requireFile(resolved.TokenizerPath); err != nil {
		return Resolved{}, fmt.Errorf("%w; install it with: outpost models pull %s --variant %s",
			err, m.ID, v.Name)
	}
	return resolved, nil
}

func weightName(v Variant) string {
	for _, f := range v.Files {
		if f.LocalName != tokenizerLocal {
			return f.LocalName
		}
	}
	return "model.onnx"
}

func requireFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("prompt-injection model file %s is not installed", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("prompt-injection model file %s is not a regular file", path)
	}
	return nil
}

// Progress reports download progress for one file. done and total are bytes;
// total is zero when the server did not send a Content-Length.
type Progress func(file string, done, total int64)

// Pull downloads any missing or corrupt artifacts of one model variant into
// the cache and verifies every file against the manifest. force re-downloads
// even when the cached file already verifies.
func Pull(ctx context.Context, m Model, v Variant, force bool, progress Progress) error {
	dir, err := Dir(m, v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating model directory: %w", err)
	}
	for _, f := range v.Files {
		target := filepath.Join(dir, f.LocalName)
		if !force {
			if err := verifyFile(target, f); err == nil {
				if progress != nil {
					progress(f.LocalName, f.Size, f.Size)
				}
				continue
			}
		}
		if err := downloadFile(ctx, m, f, target, progress); err != nil {
			return err
		}
		if progress != nil {
			progress(f.LocalName, f.Size, f.Size)
		}
	}
	return nil
}

func downloadFile(ctx context.Context, m Model, f File, target string, progress Progress) error {
	url := fmt.Sprintf("%s/%s/resolve/%s/%s", resolveBase, m.Repo, m.Revision, f.RepoPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("building request for %s: %w", f.RepoPath, err)
	}
	req.Header.Set("User-Agent", "outpost/"+version.String())
	client := &http.Client{Timeout: downloadTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", f.RepoPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: %s", f.RepoPath, resp.Status)
	}
	temp := target + ".download"
	out, err := os.Create(temp)
	if err != nil {
		return fmt.Errorf("creating %s: %w", temp, err)
	}
	hasher := sha256.New()
	var sink io.Writer = hasher
	if progress != nil {
		sink = io.MultiWriter(hasher, &progressReporter{
			file: f.LocalName, total: f.Size, report: progress,
		})
	}
	reader := io.TeeReader(resp.Body, sink)
	written, copyErr := io.Copy(out, reader)
	closeErr := out.Close()
	if copyErr != nil {
		os.Remove(temp)
		return fmt.Errorf("downloading %s: %w", f.RepoPath, copyErr)
	}
	if closeErr != nil {
		os.Remove(temp)
		return fmt.Errorf("writing %s: %w", temp, closeErr)
	}
	if written != f.Size {
		os.Remove(temp)
		return fmt.Errorf("downloading %s: got %d bytes, expected %d", f.RepoPath, written, f.Size)
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != f.SHA256 {
		os.Remove(temp)
		return fmt.Errorf("downloading %s: checksum mismatch (got %s, expected %s)", f.RepoPath, got, f.SHA256)
	}
	if err := os.Rename(temp, target); err != nil {
		os.Remove(temp)
		return fmt.Errorf("installing %s: %w", target, err)
	}
	return nil
}

// verifyFile checks an existing artifact against the manifest.
func verifyFile(path string, f File) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() != f.Size {
		return fmt.Errorf("%s has size %d, expected %d", path, info.Size(), f.Size)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return err
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != f.SHA256 {
		return fmt.Errorf("%s checksum is %s, expected %s", path, got, f.SHA256)
	}
	return nil
}

// progressReporter emits at most one progress update per second per file.
type progressReporter struct {
	file     string
	total    int64
	report   Progress
	done     int64
	lastSeen time.Time
}

func (p *progressReporter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.lastSeen.IsZero() || time.Since(p.lastSeen) >= time.Second {
		p.lastSeen = time.Now()
		p.report(p.file, p.done, p.total)
	}
	return len(b), nil
}
