package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// NewLogger builds a logger that writes to stderr and, when file is non-empty,
// appends the same records to that file. The returned Closer closes the log file
// (if any) and may be nil.
func NewLogger(level, format, file string) (*slog.Logger, io.Closer, error) {
	return NewLoggerTo(os.Stderr, level, format, file)
}

// NewLoggerTo is NewLogger with an explicit process-output destination. HTTP
// mode passes stdout; stdio mode must pass stderr because stdout carries MCP
// protocol frames.
func NewLoggerTo(out io.Writer, level, format, file string) (*slog.Logger, io.Closer, error) {
	if out == nil {
		out = os.Stderr
	}
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, nil, fmt.Errorf("unknown log level %q", level)
	}

	w := out
	var closer io.Closer
	if file != "" {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, nil, fmt.Errorf("opening log file: %w", err)
		}
		w = io.MultiWriter(out, f)
		closer = f
	}

	opts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	switch strings.ToLower(format) {
	case "", "json":
		handler = slog.NewJSONHandler(w, opts)
	case "text":
		handler = slog.NewTextHandler(w, opts)
	default:
		if closer != nil {
			_ = closer.Close()
		}
		return nil, nil, fmt.Errorf("unknown log format %q", format)
	}
	return slog.New(handler), closer, nil
}

// NopCloser returns a Closer that does nothing, for use when no file sink is
// configured.
func NopCloser() io.Closer { return nopCloser{} }

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// WithMinLevel returns a logger derived from log that drops records below min.
// It is used to keep the MCP SDK's own verbose per-session logging out of an
// operator's logs without discarding it entirely.
func WithMinLevel(log *slog.Logger, min slog.Level) *slog.Logger {
	if log == nil {
		return nil
	}
	return slog.New(filterHandler{inner: log.Handler(), min: min})
}

type filterHandler struct {
	inner slog.Handler
	min   slog.Level
}

func (h filterHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= h.min && h.inner.Enabled(ctx, l)
}

func (h filterHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.inner.Handle(ctx, r)
}

func (h filterHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return filterHandler{inner: h.inner.WithAttrs(attrs), min: h.min}
}

func (h filterHandler) WithGroup(name string) slog.Handler {
	return filterHandler{inner: h.inner.WithGroup(name), min: h.min}
}
