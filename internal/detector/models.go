package detector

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
)

const (
	// DefaultModel is the pinned classifier model ID used by [LookupModel]
	// and `outpost models pull` (`internal/cli`) when no model ID is specified.
	DefaultModel = "prompt-injection-guard-small"
	// DefaultVariant is the default precision variant (`"fp32"`) selected by
	// [Model.Variant] and `outpost models pull --variant` when omitted.
	DefaultVariant = "fp32"
	// downloadTimeout caps the total HTTP client request duration per model
	// artifact download in [Pull].
	downloadTimeout = 30 * time.Minute
)

// resolveBase is the HuggingFace Hub base URL used by [Pull] to construct
// `<resolveBase>/<Repo>/resolve/<Revision>/<RepoPath>` download URLs. Kept as
// a package variable (rather than const) so tests can substitute a local server.
var resolveBase = "https://huggingface.co"

// File describes one pinned artifact inside a HuggingFace model repository
// [Variant] (for example, an ONNX weights file or `tokenizer.json`).
//
// Checked by [Resolve] (via `LocalName` presence) and downloaded/verified by
// [Pull] and `verifyFile` against `SHA256` and `Size`.
type File struct {
	// RepoPath is the relative path within the upstream HuggingFace repository.
	RepoPath string `json:"repo_path"`
	// LocalName is the filename written inside the local variant cache directory.
	LocalName string `json:"local_name"`
	// SHA256 is the lowercase hex-encoded SHA-256 digest enforced by Pull and verifyFile.
	SHA256 string `json:"sha256"`
	// Size is the exact expected byte length enforced alongside SHA256.
	Size int64 `json:"size"`
}

// Variant groups the pinned [File] artifacts (ONNX model weights + tokenizer)
// for a single precision variant (such as `"fp32"` or `"int8"`) of a [Model].
//
// Returned by [Model.Variant] and embedded in [Resolved.Variant] and
// `outpost models ls --json`.
type Variant struct {
	// Name identifies the precision variant (`"fp32"` or `"int8"`).
	Name string `json:"name"`
	// Files lists every artifact required for this variant.
	Files []File `json:"files"`
}

// Model describes a pinned HuggingFace ONNX prompt-injection classifier
// revision and its inference windowing parameters.
//
// Cataloged in `manifest`, returned by [ListModels] / [LookupModel], and used
// by `Service.startWorker` to pass `--window`, `--overlap`, and `--batch`
// flags to `outpost-detector` and by `internal/cli` (`outpost models ls`).
type Model struct {
	// ID is Outpost's short model identifier (e.g., `"prompt-injection-guard-small"`).
	ID string `json:"id"`
	// Repo is the HuggingFace repository slug (`<org>/<name>`).
	Repo string `json:"repo"`
	// Revision is the immutable HuggingFace Git commit SHA pinned for downloads and cache paths.
	Revision string `json:"revision"`
	// MaxTokens is the classifier's maximum supported sequence length (informational metadata).
	MaxTokens int `json:"max_tokens"`
	// Window is the sliding token window passed via `--window` to `outpost-detector`.
	Window int `json:"window"`
	// Overlap is the sliding token overlap passed via `--overlap` to `outpost-detector`.
	Overlap int `json:"overlap"`
	// Batch is the ONNX inference batch size passed via `--batch` to `outpost-detector`.
	Batch int `json:"batch"`
	// Variants lists the available precision variants (`fp32`, `int8`).
	Variants []Variant `json:"variants"`
}

// manifest is the compiled-in allowlist of pinned ONNX prompt-injection
// classifier models, immutable commit revisions, and SHA-256 file digests
// queried by [ListModels] and [LookupModel].
var manifest = []Model{
	{
		ID:        "prompt-injection-guard-small",
		Repo:      "Horizon-Labs/prompt-injection-guard-small",
		Revision:  "0e3774536debbcd71dbb8534ef71451b583853b8",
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
						RepoPath:  "tokenizer.json",
						LocalName: "tokenizer.json",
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
						RepoPath:  "tokenizer.json",
						LocalName: "tokenizer.json",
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
						RepoPath:  "tokenizer.json",
						LocalName: "tokenizer.json",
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
						RepoPath:  "tokenizer.json",
						LocalName: "tokenizer.json",
						SHA256:    "47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
						Size:      34387555,
					},
				},
			},
		},
	},
}

// ListModels returns a copy of all pinned classifier [Model] definitions
// sorted lexicographically by [Model.ID].
//
// Called by `internal/cli` (`outpost models ls`) to enumerate available models
// and inspect their installation status. Returns a defensive copy so callers
// cannot mutate `manifest`.
func ListModels() []Model {
	out := append([]Model(nil), manifest...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// LookupModel looks up a pinned [Model] in `manifest` by id, defaulting to
// [DefaultModel] when id is empty.
//
// Called by [Resolve] and [Pull]. Returns an error if id is not in the
// compiled-in allowlist.
func LookupModel(id string) (Model, error) {
	if id == "" {
		id = DefaultModel
	}
	for _, m := range manifest {
		if m.ID == id {
			return m, nil
		}
	}
	return Model{}, fmt.Errorf("unknown model %q", id)
}

// Variant returns the named precision [Variant] on m, defaulting to
// [DefaultVariant] (`"fp32"`) when name is empty.
//
// Called by [Resolve] and [Pull]. Returns an error if m does not define name.
func (m Model) Variant(name string) (Variant, error) {
	if name == "" {
		name = DefaultVariant
	}
	for _, v := range m.Variants {
		if v.Name == name {
			return v, nil
		}
	}
	return Variant{}, fmt.Errorf("model %s has no variant %q", m.ID, name)
}

// CacheRoot returns the base local cache directory (`<UserCacheDir>/outpost/models`)
// where pulled ONNX classifier models are stored.
//
// Used by [ModelDir]. Relies on `os.UserCacheDir()` (respecting
// `XDG_CACHE_HOME` on Linux).
func CacheRoot() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "outpost", "models"), nil
}

// ModelDir returns the immutable cache directory for (m, v):
// `<CacheRoot>/<m.ID>/<m.Revision>/<v.Name>`.
//
// Used by [Resolve] (when no custom `modelDir` override is provided) and
// [Pull]. Partitioning by `m.Revision` ensures pinned model updates do not
// collide with older cached revisions.
func ModelDir(m Model, v Variant) (string, error) {
	root, err := CacheRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, m.ID, m.Revision, v.Name), nil
}

// Resolved holds the resolved local filesystem paths and pinned metadata for an
// installed ONNX prompt-injection classifier variant.
//
// Returned by [Resolve] and [Pull]; consumed by `Service.startWorker` (for
// `--model`, `--tokenizer`, `--window`, `--overlap`, and `--batch` flags) and
// `internal/cli` (`outpost models pull`).
type Resolved struct {
	// Model is the matched pinned Model definition from manifest.
	Model Model
	// Variant is the matched precision Variant.
	Variant Variant
	// Dir is the directory containing the resolved artifacts.
	Dir string
	// ModelPath is the full path to the `.onnx` weights file.
	ModelPath string
	// TokenizerPath is the full path to `tokenizer.json`.
	TokenizerPath string
}

// Resolve locates an installed classifier variant in modelDir or, when modelDir
// is empty, in the default [ModelDir] cache path.
//
// Called by `Service.startWorker` (on daemon startup), [Pull] (post-download
// verification), and `internal/cli` (`outpost models ls`).
//
// Fast-startup note: Resolve verifies artifact existence via `os.Stat` rather
// than recomputing SHA-256 checksums on every boot; full digest verification
// happens during [Pull]. When `modelDir` is provided, it must contain files
// matching the variant's `File.LocalName` entries (e.g. `model.onnx` vs.
// `model_quantized.onnx`).
func Resolve(modelID, variantName, modelDir string) (Resolved, error) {
	m, err := LookupModel(modelID)
	if err != nil {
		return Resolved{}, err
	}
	v, err := m.Variant(variantName)
	if err != nil {
		return Resolved{}, err
	}

	dir := modelDir
	if dir == "" {
		dir, err = ModelDir(m, v)
		if err != nil {
			return Resolved{}, err
		}
	}

	var modelPath, tokPath string
	for _, f := range v.Files {
		p := filepath.Join(dir, f.LocalName)
		if _, err := os.Stat(p); err != nil {
			return Resolved{}, fmt.Errorf("missing model artifact %s (run `outpost models pull %s`)", p, m.ID)
		}
		if strings.HasSuffix(f.LocalName, ".onnx") {
			modelPath = p
		} else if f.LocalName == "tokenizer.json" {
			tokPath = p
		}
	}
	if modelPath == "" || tokPath == "" {
		return Resolved{}, fmt.Errorf("incomplete model artifacts in %s", dir)
	}
	return Resolved{
		Model:         m,
		Variant:       v,
		Dir:           dir,
		ModelPath:     modelPath,
		TokenizerPath: tokPath,
	}, nil
}

// Pull downloads and SHA-256/size-verifies all pinned artifacts for
// `(modelID, variantName)` into [ModelDir], skipping files that already pass
// `verifyFile` and returning the resulting [Resolved] descriptor.
//
// Called by `internal/cli` (`outpost models pull`).
//
// Behavior & atomicity:
//   - Optional `progress` callback receives `(file, written, total)` during
//     streaming downloads and once with `(LocalName, Size, Size)` for cached
//     files that already pass `verifyFile`.
//   - Downloads read at most `f.Size+1` bytes into `<dst>.tmp`, compute
//     SHA-256 + byte count on the fly, check `Close`, delete `.tmp` on any
//     oversize/read/write/close/checksum/rename error, and promote via
//     `os.Rename(tmp, dst)`.
//   - Bound by `downloadTimeout` (`30m`) per artifact and cancellable via ctx.
func Pull(ctx context.Context, modelID, variantName string, progress func(file string, written, total int64)) (Resolved, error) {
	m, err := LookupModel(modelID)
	if err != nil {
		return Resolved{}, err
	}
	v, err := m.Variant(variantName)
	if err != nil {
		return Resolved{}, err
	}
	dir, err := ModelDir(m, v)
	if err != nil {
		return Resolved{}, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Resolved{}, err
	}

	client := &http.Client{Timeout: downloadTimeout}
	for _, f := range v.Files {
		dst := filepath.Join(dir, f.LocalName)
		if verifyFile(dst, f.SHA256, f.Size) == nil {
			if progress != nil {
				progress(f.LocalName, f.Size, f.Size)
			}
			continue
		}

		url := fmt.Sprintf("%s/%s/resolve/%s/%s", resolveBase, m.Repo, m.Revision, f.RepoPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return Resolved{}, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return Resolved{}, fmt.Errorf("download %s: %w", f.LocalName, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return Resolved{}, fmt.Errorf("download %s: HTTP %d", f.LocalName, resp.StatusCode)
		}

		tmp := dst + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			resp.Body.Close()
			return Resolved{}, err
		}

		h := sha256.New()
		var written int64
		buf := make([]byte, 32*1024)
		limited := io.LimitReader(resp.Body, f.Size+1)
		for {
			n, rErr := limited.Read(buf)
			if n > 0 {
				written += int64(n)
				if written > f.Size {
					out.Close()
					resp.Body.Close()
					_ = os.Remove(tmp)
					return Resolved{}, fmt.Errorf("download %s: response exceeded expected size %d bytes", f.LocalName, f.Size)
				}
				if _, wErr := out.Write(buf[:n]); wErr != nil {
					out.Close()
					resp.Body.Close()
					_ = os.Remove(tmp)
					return Resolved{}, wErr
				}
				_, _ = h.Write(buf[:n])
				if progress != nil {
					progress(f.LocalName, written, f.Size)
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				out.Close()
				resp.Body.Close()
				_ = os.Remove(tmp)
				return Resolved{}, rErr
			}
		}
		resp.Body.Close()
		if err := out.Close(); err != nil {
			_ = os.Remove(tmp)
			return Resolved{}, err
		}

		gotSHA := hex.EncodeToString(h.Sum(nil))
		if gotSHA != f.SHA256 || written != f.Size {
			_ = os.Remove(tmp)
			return Resolved{}, fmt.Errorf("checksum mismatch for %s (got sha256=%s size=%d, want sha256=%s size=%d)", f.LocalName, gotSHA, written, f.SHA256, f.Size)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return Resolved{}, err
		}
	}

	return Resolve(modelID, variantName, dir)
}

// verifyFile checks that path exists with exact byte length wantSize and
// matches hex-encoded SHA-256 digest wantSHA. Used by [Pull] to skip
// re-downloading already verified local artifacts.
func verifyFile(path, wantSHA string, wantSize int64) error {
	st, err := os.Stat(path)
	if err != nil || st.Size() != wantSize {
		return fmt.Errorf("size mismatch")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fmt.Errorf("sha256 mismatch")
	}
	return nil
}
