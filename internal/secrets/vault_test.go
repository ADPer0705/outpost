package secrets

import (
	"bytes"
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
	if err := v.Set("remote_docs_token", "tok_inline_123"); err != nil {
		t.Fatalf("Set inline: %v", err)
	}

	got, err := v.Get("github_pat")
	if err != nil || got != "ghp_secret_value" {
		t.Fatalf("Get = (%q, %v), want ghp_secret_value", got, err)
	}

	resolved, err := v.ResolveMap(map[string]string{
		"TOKEN":         "secret://github_pat",
		"Authorization": "Bearer secret://remote_docs_token",
		"PLAIN":         "literal",
	})
	if err != nil {
		t.Fatalf("ResolveMap: %v", err)
	}
	if resolved["TOKEN"] != "ghp_secret_value" ||
		resolved["Authorization"] != "Bearer tok_inline_123" ||
		resolved["PLAIN"] != "literal" {
		t.Fatalf("unexpected resolved map: %+v", resolved)
	}

	if _, err := v.ResolveMap(map[string]string{"BAD": "secret://does_not_exist"}); err == nil {
		t.Fatal("expected error for missing secret reference")
	}
	if _, err := v.ResolveMap(map[string]string{"BAD_INLINE": "Bearer secret://missing_inline"}); err == nil {
		t.Fatal("expected error for missing inline secret reference")
	}

	snap, err := v.Snapshot()
	if err != nil || len(snap) != 2 || snap["github_pat"] != "ghp_secret_value" {
		t.Fatalf("unexpected Snapshot: %+v, err=%v", snap, err)
	}

	k1, err := v.DeriveSubkey("outpost-tofu-hmac-v2", 32)
	if err != nil || len(k1) != 32 {
		t.Fatalf("DeriveSubkey: len=%d err=%v", len(k1), err)
	}
	k2, err := v.DeriveSubkey("outpost-other-domain", 32)
	if err != nil || bytes.Equal(k1, k2) {
		t.Fatalf("expected domain-separated HKDF subkeys to differ")
	}

	if err := v.Delete("github_pat"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_ = v.Delete("remote_docs_token")
	keys, err := v.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("expected empty vault after delete, got %v (err=%v)", keys, err)
	}
}
