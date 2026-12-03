---
type: component
title: Secrets Vault
description: AES-256-GCM encrypted key-value store with flock-serialized writes, exact and inline secret:// expansion, reserved-key protection, full-vault snapshots for DLP, HKDF-SHA256 domain subkeys, and cmd.Env secret injection.
tags: [secrets, vault, aes-gcm, hkdf, security, credentials]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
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
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Secrets Vault

`internal/secrets` stores sensitive credentials encrypted on disk (`secrets.enc`) using AES-256-GCM with a local 256-bit `master.key`. Beyond injecting upstream environment variables and headers without exposing secrets in `outpost.yaml` or `/proc/<pid>/cmdline`, v2.0.0 uses the vault to feed the DLP Aho-Corasick matcher, store the HITL TOTP seed (`__outpost_totp_secret`), resolve OAuth 2.1 client credentials, and derive domain-separated cryptographic subkeys.

## Master key & on-disk AES-256-GCM format

- [`GenerateMasterKey`](../../internal/secrets/vault.go#L119-L162) creates parent directories at `0700`, draws 32 random bytes from `crypto/rand`, and writes 64 hex chars + `\n` at mode `0600`. [`OpenVault`](../../internal/secrets/vault.go#L170-L186) rejects any key that does not hex-decode to exactly 32 bytes.
- [`encryptedEnvelope`](../../internal/secrets/vault.go#L59-L62) persists `{ "nonce": "<hex>", "ciphertext": "<hex>" }` produced by AES-256-GCM encryption of a JSON `map[string]string` with `nil` additional authenticated data ([`loadMap` / `saveMap`](../../internal/secrets/vault.go#L188-L315)).
- Every read (`Get`, `List`, `ResolveMap`, `ResolveValue`, `Snapshot`) decrypts the file afresh with no plaintext heap caching; every write (`InitEmpty`, `Set`, `Delete`, [`vault.go#L317-L381`](../../internal/secrets/vault.go#L317-L381)) serializes across goroutines and processes via [`withWriteLock`](../../internal/secrets/vault.go#L84-L117) (`syscall.Flock` on `<vaultPath>.lock`), draws a fresh random GCM nonce, re-encrypts the whole map, writes a `0600` temp file via `os.CreateTemp(dir, ".secrets.enc-*.tmp")`, calls `Sync()`, and atomically renames over `secrets.enc`.

## Exact and inline `secret://` resolution

[`ResolveMap`](../../internal/secrets/vault.go#L402-L434) and [`ResolveValue`](../../internal/secrets/vault.go#L436-L445) expand [`SecretPrefix`](../../internal/secrets/vault.go#L30) (`secret://`) using [`resolveStringWithMap`](../../internal/secrets/vault.go#L469-L504) and [`lookupResolvableSecret`](../../internal/secrets/vault.go#L449-L461):
- **Reserved-key guard:** [`IsReservedName`](../../internal/secrets/vault.go#L44-L46) rejects any key starting with [`ReservedPrefix`](../../internal/secrets/vault.go#L35) (`__outpost_`) so internal secrets like `__outpost_totp_secret` cannot be resolved into upstream environments or headers.
- **Single-token exact reference:** A single `"secret://<name>"` value without whitespace looks up `m[<name>]` verbatim.
- **Inline expansion (`inlineSecretRefRe`):** Embedded occurrences matching `secret://([A-Za-z0-9_.-]+)` (such as `"Bearer secret://remote_docs_token"`) are expanded inline.
- **Fail-closed missing references:** Any unresolved key aborts the entire resolution call with `"unresolved secret reference %q for key %q"`; plain literal strings without `secret://` pass through unchanged.

## Preventing `/proc/<pid>/cmdline` secret leaks

In v1.0.0, passing environment secrets as `bwrap --setenv KEY VALUE` exposed resolved credentials in `/proc/<pid>/cmdline`. [`StdioTransport.Start`](../../internal/transport/stdio.go#L125-L179) now passes the sanitized `PATH`/`HOME`/`LANG` baseline merged with resolved `t.env` and sandbox overrides ([`buildSandboxEnv`](../../internal/transport/stdio.go#L267-L291)) strictly through `cmd.Env`—keeping process command lines free of secret values.

## DLP snapshots & HKDF-SHA256 subkeys

- [`Vault.Snapshot`](../../internal/secrets/vault.go#L506-L515) returns an atomic copy of all secret key-value pairs so `dlp.Redactor.ReloadFromVault` can compile raw, Base64, Base64URL, URL-escaped, and hex redaction patterns in memory on startup and `POST /v1/reload`.
- [`Vault.DeriveSubkey`](../../internal/secrets/vault.go#L517-L522) uses standard `crypto/hkdf` (SHA-256) with domain separation strings to derive secondary cryptographic keys from `master.key` without exposing the master key itself (for example, `daemon.New` derives `"outpost-tofu-hmac-v2"` (`32` bytes) for TOFU HMAC verification).

## Tests & coverage

[`vault_test.go`](../../internal/secrets/vault_test.go) verifies `0600` master key creation, set/get round-trips, exact and inline `ResolveMap` expansion, reserved-key rejection, missing-reference error handling, `Snapshot()`, domain separation in `DeriveSubkey()`, deletion, and empty vault listing.

## See also

- [Discovery sanitization, risk compiler and TOFU](discovery-and-tofu.md) — consumes `DeriveSubkey("outpost-tofu-hmac-v2", 32)`.
- [Argument inspection, rate limits and DLP](inspection-and-dlp.md) — consumes `Vault.Snapshot()` for secret scrubbing.
- [Transport](transport.md) — `cmd.Env` sandbox secret injection and OAuth 2.1 `ResolveValue`.
