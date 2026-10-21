package ocr

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-tesseract")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTesseractExtract(t *testing.T) {
	script := writeScript(t, "cat >/dev/null\nprintf 'hello from image'")
	extractor, err := New(script, "eng", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := extractor.Check(); err != nil {
		t.Fatal(err)
	}
	text, err := extractor.Extract(context.Background(), "image/png", []byte("image bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if text != "hello from image" {
		t.Fatalf("text = %q", text)
	}
}

func TestTesseractExtractFailures(t *testing.T) {
	script := writeScript(t, "cat >/dev/null\necho 'bad image' >&2\nexit 3")
	extractor, err := New(script, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := extractor.Extract(context.Background(), "image/png", []byte("x")); err == nil || !strings.Contains(err.Error(), "bad image") {
		t.Fatalf("error = %v", err)
	}
	if _, err := extractor.Extract(context.Background(), "image/png", nil); err == nil {
		t.Fatal("empty image accepted")
	}
	extractor.maxBytes = 2
	if _, err := extractor.Extract(context.Background(), "image/png", []byte("abc")); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("size error = %v", err)
	}
}

func TestTesseractTimeout(t *testing.T) {
	script := writeScript(t, "cat >/dev/null\nsleep 2")
	extractor, err := New(script, "", 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := extractor.Extract(context.Background(), "image/png", []byte("x")); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout took %s", elapsed)
	}
}

func TestTesseractValidation(t *testing.T) {
	if _, err := New("", "", time.Second); err == nil {
		t.Fatal("empty command accepted")
	}
	if _, err := New("bad\ncommand", "", time.Second); err == nil {
		t.Fatal("newline in command accepted")
	}
	extractor, err := New("definitely-not-a-real-command", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := extractor.Check(); err == nil {
		t.Fatal("missing command passed Check")
	}
}
