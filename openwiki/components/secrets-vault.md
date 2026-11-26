---
type: component
title: Secrets vault
description: AES-256-GCM encrypted key-value store, exact and inline secret:// expansion, full-vault snapshots for DLP, HKDF-SHA256 domain subkeys, and cmd.Env secret injection.
tags: [secrets, vault, aes-gcm, hkdf, security, credentials]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-71c60c97bd8ddbabffb64179
    resource: repo://internal/sandbox/sandbox_linux_test.go
  - id: openwiki-source-ea191b274045d73b05fc7a5f
    resource: repo://internal/secrets/vault_test.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Secrets vault

`internal/secrets` stores sensitive credentials encrypted on disk (`secrets.enc`) using AES-256-GCM with a local 256-bit `master.key`. Beyond injecting upstream environment variables and headers without exposing secrets in `outpost.yaml` or `/proc/<pid>/cmdline`, v2.0.0 uses the vault to feed the DLP Aho-Corasick matcher, store the HITL TOTP seed (`__outpost_totp_secret`), resolve OAuth 2.1 client credentials, and derive domain-separated cryptographic subkeys.

## Master key & on-disk AES-256-GCM format

- [`GenerateMasterKey`](../../internal/secrets/vault.go#L53-L63) creates parent directories at `0700`, draws 32 random bytes from `crypto/rand`, and writes 64 hex chars + `\n` at mode `0600`. [`OpenVault`](../../internal/secrets/vault.go#L71-L81) rejects any key that does not hex-decode to exactly 32 bytes.
- [`encryptedEnvelope`](../../internal/secrets/vault.go#L32-L35) persists `{ "nonce": "<hex>", "ciphertext": "<hex>" }` produced by AES-256-GCM encryption of a JSON `map[string]string` with `nil` additional authenticated data ([`loadMap` / `saveMap`](../../internal/secrets/vault.go#L88-L176)).
- Every read (`Get`, `List`, `ResolveMap`, `ResolveValue`, `Snapshot`) decrypts the file afresh; every write (`InitEmpty`, `Set`, `Delete`, [`vault.go#L182-L248`](../../internal/secrets/vault.go#L182-L248)) draws a fresh random GCM nonce, re-encrypts the whole map, writes `<vaultPath>.tmp` (`0600`), and atomically renames over `secrets.enc` without cross-process file locking or plaintext caching.

## Exact and inline `secret://` resolution

[`ResolveMap`](../../internal/secrets/vault.go#L259-L276) and [`ResolveValue`](../../internal/secrets/vault.go#L279-L288) expand [`SecretPrefix`](../../internal/secrets/vault.go#L27) (`secret://`) using [`resolveStringWithMap`](../../internal/secrets/vault.go#L290-L320):
- **Single-token exact reference:** A single `"secret://<name>"` value without whitespace looks up `m[<name>]` verbatim (supporting keys outside strict regex characters).
- **Inline expansion (`inlineSecretRefRe`):** Embedded occurrences matching `secret://([A-Za-z0-9_.-]+)` (such as `"Bearer secret://remote_docs_token"`) are expanded inline.
- **Fail-closed missing references:** Any unresolved key aborts the entire resolution call with `"unresolved secret reference %q for key %q"`; plain literal strings without `secret://` pass through unchanged.

## Preventing `/proc/<pid>/cmdline` secret leaks

In v1.0.0, passing environment secrets as `bwrap --setenv KEY VALUE` exposed resolved credentials in `/proc/<pid>/cmdline`. [`StdioTransport.Start`](../../internal/transport/stdio.go#L102-L109) now passes the sanitized `PATH`/`HOME`/`LANG` baseline merged with resolved `t.env` and sandbox overrides ([`buildSandboxEnv`](../../internal/transport/stdio.go#L168-L180)) strictly through `cmd.Env`—keeping process command lines free of secret values (verified in [`sandbox_linux_test.go#L136-L140`](../../internal/sandbox/sandbox_linux_test.go#L136-L140)).

## DLP snapshots & HKDF-SHA256 subkeys

- [`Vault.Snapshot`](../../internal/secrets/vault.go#L324-L334) returns an atomic copy of all secret key-value pairs so `dlp.Redactor.ReloadFromVault` can compile raw, Base64, Base64URL, and URL-escaped redaction patterns in memory on startup and `POST /v1/reload`.
- [`Vault.DeriveSubkey`](../../internal/secrets/vault.go#L338-L346) uses standard `crypto/hkdf` (SHA-256) with domain separation strings to derive secondary cryptographic keys from `master.key` without exposing the master key itself (for example, `daemon.New` derives `"outpost-tofu-hmac-v2"` (`32` bytes) for TOFU HMAC verification).

## Tests & coverage

[`TestVaultRoundTripAndResolve`](../../internal/secrets/vault_test.go#L10-L85) verifies `0600` master key creation, set/get round-trips, exact and inline `ResolveMap` expansion, missing-reference error handling for both exact and inline forms, `Snapshot()`, domain separation in `DeriveSubkey()`, deletion, and empty vault listing.

## See also

- [Discovery sanitization, risk compiler and TOFU](discovery-and-tofu.md) — consumes `DeriveSubkey("outpost-tofu-hmac-v2", 32)`.
- [Argument inspection, rate limits and DLP](inspection-and-dlp.md) — consumes `Vault.Snapshot()` for secret scrubbing.
- [Transport](transport.md) — `cmd.Env` sandbox secret injection and OAuth 2.1 `ResolveValue`.
