package secrets

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestVaultRoundTripAndResolve verifies master key generation (0600 perms),
// Vault Set/Get/Delete/List CRUD, exact and inline secret:// resolution via
// ResolveMap (including missing-reference errors), Snapshot, and domain-separated
// HKDF subkey derivation via DeriveSubkey.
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

// TestVaultConcurrentWrites verifies that concurrent Set/Delete operations across
// both a shared Vault instance and independent OpenVault handles serialize cleanly
// via the in-process mutex and <vaultPath>.lock without losing updates.
func TestVaultConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")

	if err := GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	shared, err := OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := shared.InitEmpty(); err != nil {
		t.Fatalf("InitEmpty: %v", err)
	}

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)

	// Half the writers share one *Vault (exercises writeMu + flock);
	// half open independent *Vault handles (exercises flock across handles).
	for i := range workers {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			errs <- shared.Set(fmt.Sprintf("shared_%02d", idx), fmt.Sprintf("val_s_%02d", idx))
		}(i)
		go func(idx int) {
			defer wg.Done()
			hv, openErr := OpenVault(keyPath, vaultPath)
			if openErr != nil {
				errs <- openErr
				return
			}
			errs <- hv.Set(fmt.Sprintf("handle_%02d", idx), fmt.Sprintf("val_h_%02d", idx))
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Set failed: %v", err)
		}
	}

	snap, err := shared.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap) != workers*2 {
		t.Fatalf("expected %d secrets after concurrent writes, got %d", workers*2, len(snap))
	}
	for i := range workers {
		if got := snap[fmt.Sprintf("shared_%02d", i)]; got != fmt.Sprintf("val_s_%02d", i) {
			t.Fatalf("shared_%02d = %q, want val_s_%02d", i, got, i)
		}
		if got := snap[fmt.Sprintf("handle_%02d", i)]; got != fmt.Sprintf("val_h_%02d", i) {
			t.Fatalf("handle_%02d = %q, want val_h_%02d", i, got, i)
		}
	}

	lockInfo, err := os.Stat(vaultPath + ".lock")
	if err != nil {
		t.Fatalf("Stat lock file: %v", err)
	}
	if lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 lock file perms, got %o", lockInfo.Mode().Perm())
	}
	if _, err := os.Stat(vaultPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("expected no leftover .tmp file, stat err=%v", err)
	}
}
