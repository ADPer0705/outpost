// Package testutil contains helpers shared by Outpost's tests.
package testutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// BuildFakeWorker compiles the fake detector worker into dir and returns the
// path to the binary. It is used by tests that need to exercise the detector
// subprocess protocol without a real model.
func BuildFakeWorker(t *testing.T, dir string) string {
	t.Helper()
	name := "fakeworker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", out, "./internal/testutil/fakeworker")
	cmd.Dir = moduleRoot(t)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building fake worker: %v\n%s", err, output)
	}
	return out
}

// DummyModelFiles writes placeholder model and tokenizer files into a fresh
// directory and returns their paths. The detector worker client only checks
// that the files exist before spawning a worker.
func DummyModelFiles(t *testing.T) (model string, tokenizer string) {
	t.Helper()
	dir := DummyModelDir(t)
	return filepath.Join(dir, "model.onnx"), filepath.Join(dir, "tokenizer.json")
}

// DummyModelDir writes placeholder model.onnx and tokenizer.json files into a
// fresh directory and returns the directory, matching the layout of
// security.prompt_injection.model_dir.
func DummyModelDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"model.onnx", "tokenizer.json"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("placeholder"), 0o600); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}
	return dir
}

// moduleRoot walks up from the test's working directory to the Go module root.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("resolving working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find go.mod above the test working directory")
		}
		dir = parent
	}
}
