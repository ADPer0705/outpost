package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	t.Setenv("OUTPOST_TEST_SUB", "nested/dir")

	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"~", home},
		{"~/outpost.yaml", filepath.Join(home, "outpost.yaml")},
		{"~/$OUTPOST_TEST_SUB/cfg.yaml", filepath.Join(home, "nested/dir/cfg.yaml")},
		{"/tmp/$OUTPOST_TEST_SUB", "/tmp/nested/dir"},
	}
	for _, tc := range tests {
		if got := ExpandPath(tc.in); got != tc.want {
			t.Errorf("ExpandPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBoolVal(t *testing.T) {
	if !BoolVal(nil, true) || BoolVal(nil, false) {
		t.Fatal("BoolVal(nil, def) did not return default")
	}
	if BoolVal(new(false), true) {
		t.Fatal("BoolVal(&false, true) = true, want false")
	}
	if !BoolVal(new(true), false) {
		t.Fatal("BoolVal(&true, false) = false, want true")
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "outpost.yaml")

	cfg := DefaultConfig("~/cfg", "~/data", filepath.Join(dir, "admin.sock"))
	cfg.Upstreams = nil
	cfg.Policies = nil

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", info.Mode().Perm())
	}

	entries, err := os.ReadDir(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %q", e.Name())
		}
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Upstreams == nil || loaded.Policies == nil {
		t.Fatalf("expected non-nil maps after Load, got Upstreams=%v Policies=%v", loaded.Upstreams, loaded.Policies)
	}
	if loaded.Secrets.MasterKeyPath != "~/cfg/master.key" {
		t.Fatalf("expected unexpanded path preserved, got %q", loaded.Secrets.MasterKeyPath)
	}
	if loaded.Server.Listen != "127.0.0.1:8080" {
		t.Fatalf("unexpected Listen: %q", loaded.Server.Listen)
	}
}
