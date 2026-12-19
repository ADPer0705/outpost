package web

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDistFSServesIndexHTML(t *testing.T) {
	raw, err := fs.ReadFile(DistFS, "index.html")
	if err != nil {
		t.Fatalf("fs.ReadFile(DistFS, index.html): %v", err)
	}
	content := string(raw)
	if !strings.Contains(strings.ToLower(content), "<!doctype html>") ||
		!strings.Contains(content, "<title>Outpost") {
		t.Fatalf("unexpected index.html content: %q", content)
	}
}

func TestFallbackFSWhenIndexHTMLAbsent(t *testing.T) {
	// Simulate an unbuilt web/dist containing only .keep (no index.html).
	stub := fallbackFS{
		sub: fstest.MapFS{
			".keep": {Data: []byte("")},
		},
	}

	raw, err := fs.ReadFile(stub, "index.html")
	if err != nil {
		t.Fatalf("fs.ReadFile(stub, index.html): %v", err)
	}
	if string(raw) != fallbackIndexHTML {
		t.Fatalf("fallback index.html = %q, want %q", string(raw), fallbackIndexHTML)
	}
	if !strings.Contains(string(raw), "<!doctype html>") ||
		!strings.Contains(string(raw), "make build-ui") {
		t.Fatalf("expected valid HTML5 stub mentioning make build-ui, got %q", string(raw))
	}

	// Verify Stat, Seek, and Close on the returned fs.File.
	f, err := stub.Open("index.html")
	if err != nil {
		t.Fatalf("stub.Open(index.html): %v", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Name() != "index.html" || info.IsDir() || info.Size() != int64(len(fallbackIndexHTML)) {
		t.Fatalf("unexpected stub FileInfo: info=%+v err=%v", info, err)
	}
	seeker, ok := f.(io.Seeker)
	if !ok {
		t.Fatal("expected stubFile to implement io.Seeker")
	}
	if pos, err := seeker.Seek(2, io.SeekStart); err != nil || pos != 2 {
		t.Fatalf("Seek = (%d, %v), want (2, nil)", pos, err)
	}

	// Non-existent non-index asset still returns fs.ErrNotExist.
	if _, err := stub.Open("assets/app.js"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist for missing asset, got %v", err)
	}
	// Invalid paths return fs.ErrInvalid.
	if _, err := stub.Open("../etc/passwd"); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("expected fs.ErrInvalid for traversal path, got %v", err)
	}
	// Nil sub fallback also serves index.html and rejects others.
	nilSub := fallbackFS{}
	if b, err := fs.ReadFile(nilSub, "index.html"); err != nil || string(b) != fallbackIndexHTML {
		t.Fatalf("nilSub index.html = (%q, %v)", string(b), err)
	}
	if _, err := nilSub.Open("other.js"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("nilSub missing file = %v, want ErrNotExist", err)
	}
}
