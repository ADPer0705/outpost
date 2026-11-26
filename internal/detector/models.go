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
	DefaultModel    = "prompt-injection-guard-small"
	DefaultVariant  = "fp32"
	downloadTimeout = 30 * time.Minute
)

var resolveBase = "https://huggingface.co"

// File describes one pinned artifact in a model repository.
type File struct {
	RepoPath  string `json:"repo_path"`
	LocalName string `json:"local_name"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
}

// Variant is one precision artifact set (weights + tokenizer).
type Variant struct {
	Name  string `json:"name"`
	Files []File `json:"files"`
}

// Model describes a pinned ONNX classifier revision.
type Model struct {
	ID        string    `json:"id"`
	Repo      string    `json:"repo"`
	Revision  string    `json:"revision"`
	MaxTokens int       `json:"max_tokens"`
	Window    int       `json:"window"`
	Overlap   int       `json:"overlap"`
	Batch     int       `json:"batch"`
	Variants  []Variant `json:"variants"`
}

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

func ListModels() []Model {
	out := append([]Model(nil), manifest...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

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

func CacheRoot() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "outpost", "models"), nil
}

func ModelDir(m Model, v Variant) (string, error) {
	root, err := CacheRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, m.ID, m.Revision, v.Name), nil
}

type Resolved struct {
	Model         Model
	Variant       Variant
	Dir           string
	ModelPath     string
	TokenizerPath string
}

// Resolve locates an installed classifier variant or modelDir override.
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

// Pull downloads and verifies all pinned artifacts for modelID/variantName atomically.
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
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if _, wErr := out.Write(buf[:n]); wErr != nil {
					out.Close()
					resp.Body.Close()
					_ = os.Remove(tmp)
					return Resolved{}, wErr
				}
				_, _ = h.Write(buf[:n])
				written += int64(n)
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
		out.Close()
		resp.Body.Close()

		gotSHA := hex.EncodeToString(h.Sum(nil))
		if gotSHA != f.SHA256 || written != f.Size {
			_ = os.Remove(tmp)
			return Resolved{}, fmt.Errorf("checksum mismatch for %s (got sha256=%s size=%d, want sha256=%s size=%d)", f.LocalName, gotSHA, written, f.SHA256, f.Size)
		}
		if err := os.Rename(tmp, dst); err != nil {
			return Resolved{}, err
		}
	}

	return Resolve(modelID, variantName, dir)
}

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
