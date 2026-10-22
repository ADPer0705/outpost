package credential

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// Source resolves a credential value at the moment it is needed. A source
// describes where a secret lives, not the secret itself, so a configuration
// loaded from disk never contains the value.
type Source interface {
	// Resolve returns the current value. Implementations must not cache it.
	Resolve(ctx context.Context) (Secret, error)
	// Describe returns a safe, human-readable location for diagnostics. It must
	// not contain secret material.
	Describe() string
}

const defaultMaxSecretBytes = 1 << 20 // 1 MiB

// EnvSource reads a secret from an environment variable.
type EnvSource struct {
	Name string
}

// Describe implements Source.
func (s EnvSource) Describe() string { return "environment variable " + s.Name }

// Resolve implements Source. An unset or empty variable is an error, not an
// empty secret.
func (s EnvSource) Resolve(ctx context.Context) (Secret, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	value, ok := os.LookupEnv(s.Name)
	if !ok {
		return "", &ErrEmptySecret{Source: s.Describe()}
	}
	if value == "" {
		return "", &ErrEmptySecret{Source: s.Describe()}
	}
	if strings.IndexByte(value, 0) >= 0 {
		return "", fmt.Errorf("credential from %s contains a NUL byte", s.Describe())
	}
	return Secret(value), nil
}

// FileSource reads a secret from a file. It is intended for Kubernetes mounted
// secrets, systemd credentials (via ${CREDENTIALS_DIRECTORY}), Docker secrets,
// and similar files. Trailing CR/LF bytes are removed so a conventional
// newline-terminated token file behaves like its token.
type FileSource struct {
	Path     string
	MaxBytes int64
}

// Describe implements Source.
func (s FileSource) Describe() string { return "file " + s.Path }

// Resolve implements Source. The file is read afresh on every call so secrets
// can rotate without rewriting the config.
func (s FileSource) Resolve(ctx context.Context) (Secret, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	limit := s.MaxBytes
	if limit <= 0 {
		limit = defaultMaxSecretBytes
	}
	f, err := os.Open(s.Path)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", s.Describe(), err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", s.Describe(), err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", s.Describe())
	}
	if info.Size() > limit {
		return "", fmt.Errorf("%s exceeds the %d-byte limit", s.Describe(), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", s.Describe(), err)
	}
	if int64(len(data)) > limit {
		return "", fmt.Errorf("%s exceeds the %d-byte limit", s.Describe(), limit)
	}
	data = bytes.TrimRight(data, "\r\n")
	if len(data) == 0 {
		return "", &ErrEmptySecret{Source: s.Describe()}
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("credential from %s contains a NUL byte", s.Describe())
	}
	return Secret(string(data)), nil
}
