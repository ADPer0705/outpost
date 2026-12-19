package web

import (
	"bytes"
	"embed"
	"errors"
	"io"
	"io/fs"
	"time"
)

//go:embed all:dist
var embeddedDist embed.FS

// DistFS provides the embedded Outpost Web UI static assets. When compiled
// before `make build-ui` has populated `web/dist/index.html`, it serves a
// minimal valid HTML5 fallback stub so `go build ./...` and `go test ./...`
// pass without Node.js.
var DistFS fs.FS = newDistFS()

const fallbackIndexHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Outpost</title></head><body>Outpost UI assets not built; run make build-ui.</body></html>`

func newDistFS() fs.FS {
	sub, err := fs.Sub(embeddedDist, "dist")
	if err != nil {
		return fallbackFS{}
	}
	return fallbackFS{sub: sub}
}

type fallbackFS struct {
	sub fs.FS
}

func (f fallbackFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if f.sub != nil {
		file, err := f.sub.Open(name)
		if err == nil {
			return file, nil
		}
		if name != "index.html" || !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	} else if name != "index.html" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}

	return &stubFile{
		name:   "index.html",
		data:   []byte(fallbackIndexHTML),
		reader: bytes.NewReader([]byte(fallbackIndexHTML)),
	}, nil
}

type stubFile struct {
	name   string
	data   []byte
	reader *bytes.Reader
}

func (s *stubFile) Stat() (fs.FileInfo, error) {
	return stubFileInfo{name: s.name, size: int64(len(s.data))}, nil
}

func (s *stubFile) Read(p []byte) (int, error) {
	return s.reader.Read(p)
}

func (s *stubFile) Seek(offset int64, whence int) (int64, error) {
	return s.reader.Seek(offset, whence)
}

func (s *stubFile) Close() error {
	return nil
}

type stubFileInfo struct {
	name string
	size int64
}

func (fi stubFileInfo) Name() string       { return fi.name }
func (fi stubFileInfo) Size() int64        { return fi.size }
func (fi stubFileInfo) Mode() fs.FileMode  { return 0o444 }
func (fi stubFileInfo) ModTime() time.Time { return time.Time{} }
func (fi stubFileInfo) IsDir() bool        { return false }
func (fi stubFileInfo) Sys() any           { return nil }

var (
	_ fs.FS     = fallbackFS{}
	_ fs.File   = (*stubFile)(nil)
	_ io.Seeker = (*stubFile)(nil)
)
