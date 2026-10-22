package credential

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvSource(t *testing.T) {
	ctx := context.Background()
	t.Setenv("OUTPOST_TEST_CREDENTIAL", "s3cret")
	value, err := (EnvSource{Name: "OUTPOST_TEST_CREDENTIAL"}).Resolve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if value != "s3cret" {
		t.Fatalf("value = %q", value)
	}

	t.Setenv("OUTPOST_TEST_EMPTY", "")
	if _, err := (EnvSource{Name: "OUTPOST_TEST_EMPTY"}).Resolve(ctx); err == nil {
		t.Fatal("expected an error for an empty variable")
	}
	if _, err := (EnvSource{Name: "OUTPOST_TEST_UNSET"}).Resolve(ctx); err == nil {
		t.Fatal("expected an error for an unset variable")
	}
}

func TestFileSource(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, err := (FileSource{Path: path}).Resolve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if value != "abc" {
		t.Fatalf("value = %q, want trimmed token", value)
	}

	if err := os.WriteFile(path, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileSource{Path: path}).Resolve(ctx); err == nil {
		t.Fatal("expected an error for an empty file")
	}

	if err := os.WriteFile(path, []byte(strings.Repeat("a", 16)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileSource{Path: path, MaxBytes: 8}).Resolve(ctx); err == nil {
		t.Fatal("expected an error for an oversized file")
	}

	if _, err := (FileSource{Path: dir}).Resolve(ctx); err == nil {
		t.Fatal("expected an error for a directory")
	}
	if _, err := (FileSource{Path: filepath.Join(dir, "missing")}).Resolve(ctx); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}

func TestSourceErrorsDoNotContainSecret(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("secret\x00value"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (FileSource{Path: path}).Resolve(ctx)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaked secret material: %v", err)
	}
}
