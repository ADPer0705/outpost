package detector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

// =============================================================================
// Pinned model manifest & types
// =============================================================================

const (
	// DefaultModel is the single pinned Model2Vec static embedding model used
	// for both prompt-injection detection and semantic clause embeddings.
	DefaultModel = "potion-base-8M"

	// ModelRepo is the HuggingFace repository slug for DefaultModel.
	ModelRepo = "minishlab/potion-base-8M"

	// ModelRevision is the immutable HuggingFace commit SHA pinned for pulls
	// and cache paths.
	ModelRevision = "bf8b056651a2c21b8d2565580b8569da283cab23"

	// EmbeddingDim is the vector width produced by DefaultModel.
	EmbeddingDim = 256

	// WeightsFileName and TokenizerFileName are the local artifact filenames.
	WeightsFileName   = "model.safetensors"
	TokenizerFileName = "tokenizer.json"

	downloadTimeout = 30 * time.Minute
)

// resolveBase is the HuggingFace Hub base URL used by [Pull]. Kept as a
// package variable so unit tests can substitute an httptest server.
var resolveBase = "https://huggingface.co"

// File describes one pinned artifact inside [Model].
type File struct {
	RepoPath  string `json:"repo_path"`
	LocalName string `json:"local_name"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
}

// Model describes the pinned Model2Vec weights and tokenizer specification.
type Model struct {
	ID           string `json:"id"`
	Repo         string `json:"repo"`
	Revision     string `json:"revision"`
	EmbeddingDim int    `json:"embedding_dim"`
	Files        []File `json:"files"`
}

// Resolved holds local filesystem paths for an installed [Model].
type Resolved struct {
	Model         Model
	Dir           string
	WeightsPath   string
	TokenizerPath string
}

// pinnedModel defines the single verified detector model artifact set.
var pinnedModel = Model{
	ID:           DefaultModel,
	Repo:         ModelRepo,
	Revision:     ModelRevision,
	EmbeddingDim: EmbeddingDim,
	Files: []File{
		{
			RepoPath:  "model.safetensors",
			LocalName: WeightsFileName,
			SHA256: "f65d0f325faadc1e121c319e2faa4117" +
				"0d3fa07d8c89abd48ca5358d9a223de2",
			Size: 30236760,
		},
		{
			RepoPath:  "tokenizer.json",
			LocalName: TokenizerFileName,
			SHA256: "e67e803f624fb4d67dea1c730d06e106" +
				"7e1b14d830e2c2202569e3ef0f70bb50",
			Size: 683666,
		},
	},
}

// =============================================================================
// Resolution & download
// =============================================================================

// PinnedModel returns a defensive copy of the compiled-in pinned [Model].
func PinnedModel() Model {
	out := pinnedModel
	out.Files = append([]File(nil), pinnedModel.Files...)
	return out
}

// CacheRoot returns the base local cache directory
// (`<UserCacheDir>/outpost/models`) where pulled model weights are stored.
func CacheRoot() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "outpost", "models"), nil
}

// ModelDir returns the immutable cache directory for [PinnedModel]:
// `<CacheRoot>/<Model.ID>/<Model.Revision>`.
func ModelDir() (string, error) {
	root, err := CacheRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, pinnedModel.ID, pinnedModel.Revision), nil
}

// Resolve locates the installed weights and tokenizer files in modelDir (when
// non-empty) or the default [ModelDir] cache, returning an error if either
// artifact is missing, empty, or not a regular file.
func Resolve(modelDir string) (Resolved, error) {
	dir := config.ExpandPath(strings.TrimSpace(modelDir))
	if dir == "" {
		var err error
		dir, err = ModelDir()
		if err != nil {
			return Resolved{}, err
		}
	}

	weightsPath := filepath.Join(dir, WeightsFileName)
	tokPath := filepath.Join(dir, TokenizerFileName)
	if err := verifyRegularNonEmpty(weightsPath); err != nil {
		return Resolved{}, fmt.Errorf(
			"model %s weights missing in %s (run 'outpost model pull'): %w",
			pinnedModel.ID,
			dir,
			err,
		)
	}
	if err := verifyRegularNonEmpty(tokPath); err != nil {
		return Resolved{}, fmt.Errorf(
			"model %s tokenizer missing in %s (run 'outpost model pull'): %w",
			pinnedModel.ID,
			dir,
			err,
		)
	}

	return Resolved{
		Model:         PinnedModel(),
		Dir:           dir,
		WeightsPath:   weightsPath,
		TokenizerPath: tokPath,
	}, nil
}

// Pull downloads and SHA-256 verifies all pinned artifacts for [PinnedModel]
// into [ModelDir], skipping files already present with matching size and hash.
func Pull(
	ctx context.Context,
	progress func(file string, written, total int64),
) (Resolved, error) {
	if ctx == nil {
		return Resolved{}, errors.New("pull context must not be nil")
	}

	dir, err := ModelDir()
	if err != nil {
		return Resolved{}, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Resolved{}, fmt.Errorf("create model dir %s: %w", dir, err)
	}

	client := &http.Client{Timeout: downloadTimeout}
	base := strings.TrimRight(resolveBase, "/")

	for _, f := range pinnedModel.Files {
		dest := filepath.Join(dir, f.LocalName)
		if err := verifyFile(dest, f.SHA256, f.Size); err == nil {
			if progress != nil {
				progress(f.LocalName, f.Size, f.Size)
			}
			continue
		}

		rawURL := fmt.Sprintf(
			"%s/%s/resolve/%s/%s",
			base,
			pinnedModel.Repo,
			pinnedModel.Revision,
			f.RepoPath,
		)
		if err := downloadVerifiedFile(
			ctx, client, rawURL, dir, f, progress,
		); err != nil {
			return Resolved{}, err
		}
	}

	return Resolved{
		Model:         PinnedModel(),
		Dir:           dir,
		WeightsPath:   filepath.Join(dir, WeightsFileName),
		TokenizerPath: filepath.Join(dir, TokenizerFileName),
	}, nil
}

// =============================================================================
// File download & integrity helpers
// =============================================================================

// downloadVerifiedFile streams rawURL into an atomic temp file in dir, checks
// byte length and SHA-256 against f, syncs, and renames into place.
func downloadVerifiedFile(
	ctx context.Context,
	client *http.Client,
	rawURL, dir string,
	f File,
	progress func(file string, written, total int64),
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("build request for %s: %w", f.LocalName, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", f.LocalName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"download %s: unexpected HTTP %d",
			f.LocalName,
			resp.StatusCode,
		)
	}

	tmp, err := os.CreateTemp(dir, "."+f.LocalName+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", f.LocalName, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", f.LocalName, err)
	}

	hasher := sha256.New()
	written, err := copyWithProgress(
		io.MultiWriter(tmp, hasher),
		io.LimitReader(resp.Body, f.Size+1),
		f.LocalName,
		f.Size,
		progress,
	)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", f.LocalName, err)
	}
	if written != f.Size {
		_ = tmp.Close()
		return fmt.Errorf(
			"verify %s: size mismatch (got %d, want %d)",
			f.LocalName,
			written,
			f.Size,
		)
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(gotSHA, f.SHA256) {
		_ = tmp.Close()
		return fmt.Errorf(
			"verify %s: sha256 mismatch (got %s, want %s)",
			f.LocalName,
			gotSHA,
			f.SHA256,
		)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", f.LocalName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", f.LocalName, err)
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, f.LocalName)); err != nil {
		return fmt.Errorf("install %s: %w", f.LocalName, err)
	}
	cleanup = false
	return nil
}

// copyWithProgress copies from src to dst while reporting cumulative byte
// counts to progress.
func copyWithProgress(
	dst io.Writer,
	src io.Reader,
	name string,
	total int64,
	progress func(file string, written, total int64),
) (int64, error) {
	buf := make([]byte, 64*1024)
	var written int64
	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			written += int64(nw)
			if wErr != nil {
				return written, wErr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
			if progress != nil {
				progress(name, written, total)
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return written, nil
			}
			return written, rErr
		}
	}
}

// verifyRegularNonEmpty checks that path exists as a non-empty regular file.
func verifyRegularNonEmpty(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if info.Size() <= 0 {
		return errors.New("file is empty")
	}
	return nil
}

// verifyFile checks that path is a regular file of wantSize bytes whose SHA-256
// digest equals wantSHA.
func verifyFile(path, wantSHA string, wantSize int64) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if wantSize > 0 && info.Size() != wantSize {
		return fmt.Errorf("size %d != %d", info.Size(), wantSize)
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
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("sha256 %s != %s", got, wantSHA)
	}
	return nil
}
