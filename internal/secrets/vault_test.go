package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVaultRoundTripAndResolve(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")

	if err := GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat master.key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", info.Mode().Perm())
	}

	v, err := OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.Set("github_pat", "ghp_secret_value"); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got, err := v.Get("github_pat")
	if err != nil || got != "ghp_secret_value" {
		t.Fatalf("Get = (%q, %v), want ghp_secret_value", got, err)
	}

	resolved, err := v.ResolveMap(map[string]string{
		"TOKEN": "secret://github_pat",
		"PLAIN": "literal",
	})
	if err != nil {
		t.Fatalf("ResolveMap: %v", err)
	}
	if resolved["TOKEN"] != "ghp_secret_value" || resolved["PLAIN"] != "literal" {
		t.Fatalf("unexpected resolved map: %+v", resolved)
	}

	if _, err := v.ResolveMap(map[string]string{"BAD": "secret://does_not_exist"}); err == nil {
		t.Fatal("expected error for missing secret reference")
	}

	if err := v.Delete("github_pat"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	keys, err := v.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("expected empty vault after delete, got %v (err=%v)", keys, err)
	}
}
