package secrets

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func TestVaultHardeningAndErrorPaths(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")

	// Pre-create keyPath with overly permissive 0644 mode; GenerateMasterKey
	// must atomically replace it with 0600 permissions.
	if err := os.WriteFile(keyPath, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey overwrite: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat master.key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms after overwrite, got %o", info.Mode().Perm())
	}

	v, err := OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}

	// Secret name validation in Set.
	for _, badName := range []string{"", "has space", "bad/slash"} {
		if err := v.Set(badName, "val"); err == nil {
			t.Errorf("Set(%q) succeeded, want validation error", badName)
		}
	}
	if err := v.Delete("missing"); err == nil {
		t.Fatal("Delete(missing) succeeded, want error")
	}

	if err := v.Set("api_tok", "tok_123"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := v.Set("other_tok", "tok_456"); err != nil {
		t.Fatalf("Set second secret: %v", err)
	}

	// ResolveValue paths: literal, standalone, inline, multi-inline, malformed.
	if got, err := v.ResolveValue("plain-literal"); err != nil || got != "plain-literal" {
		t.Fatalf("ResolveValue literal = (%q, %v)", got, err)
	}
	if got, err := v.ResolveValue("secret://api_tok"); err != nil || got != "tok_123" {
		t.Fatalf("ResolveValue standalone = (%q, %v)", got, err)
	}
	if got, err := v.ResolveValue("Bearer secret://api_tok"); err != nil ||
		got != "Bearer tok_123" {
		t.Fatalf("ResolveValue inline = (%q, %v)", got, err)
	}
	if got, err := v.ResolveValue("u=secret://api_tok&p=secret://other_tok"); err != nil ||
		got != "u=tok_123&p=tok_456" {
		t.Fatalf("ResolveValue multi-inline = (%q, %v)", got, err)
	}
	malformedRefs := []string{
		"secret://",
		"secret://api_tok/extra",
		"Bearer secret://",
		"Bearer secret://bad name",
		"secret://api_tok secret://",
	}
	for _, malformed := range malformedRefs {
		if _, err := v.ResolveValue(malformed); err == nil {
			t.Errorf("ResolveValue(%q) succeeded, want malformed reference error", malformed)
		}
	}

	// Wrong master key must fail cleanly.
	otherKeyPath := filepath.Join(dir, "other.key")
	if err := GenerateMasterKey(otherKeyPath); err != nil {
		t.Fatal(err)
	}
	vWrong, err := OpenVault(otherKeyPath, vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vWrong.Get("api_tok"); err == nil {
		t.Fatal("expected decrypt failure with wrong master key")
	}

	// Corrupted short nonce must return an error without panicking in gcm.Open.
	corruptPath := filepath.Join(dir, "corrupt.enc")
	if err := os.WriteFile(corruptPath, []byte(`{"nonce":"0011","ciphertext":"aabb"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	vCorrupt, err := OpenVault(keyPath, corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vCorrupt.Get("anything"); err == nil {
		t.Fatal("expected error for invalid nonce length, got nil")
	}
}

func TestVaultReservedPrefixBlockedInResolve(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")

	if err := GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	v, err := OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.InitEmpty(); err != nil {
		t.Fatalf("InitEmpty: %v", err)
	}
	if err := v.Set("__outpost_totp_secret", "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("Set reserved key: %v", err)
	}

	if !IsReservedName("__outpost_totp_secret") || IsReservedName("github_pat") {
		t.Fatalf("unexpected IsReservedName results")
	}
	if err := ValidateName("ok_key-1.2"); err != nil {
		t.Fatalf("ValidateName valid failed: %v", err)
	}
	if err := ValidateName("bad/key"); err == nil {
		t.Fatalf("ValidateName invalid succeeded, want error")
	}

	// Direct Vault.Get still works for internal subsystems (e.g., HITL TOTP).
	if got, err := v.Get("__outpost_totp_secret"); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Get reserved key = (%q, %v)", got, err)
	}

	// Standalone and inline secret:// resolution must refuse reserved keys.
	if _, err := v.ResolveValue("secret://__outpost_totp_secret"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved key error on standalone ResolveValue, got: %v", err)
	}
	if _, err := v.ResolveMap(map[string]string{"Auth": "Bearer secret://__outpost_totp_secret"}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved key error on inline ResolveMap, got: %v", err)
	}
}
