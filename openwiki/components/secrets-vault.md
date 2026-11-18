---
type: component
title: Secrets vault
description: The AES-256-GCM encrypted secret store, its master key and envelope formats, secret:// reference resolution for upstream env and headers, and the security properties it does and does not provide.
tags: [secrets, encryption, aes-gcm, vault, credentials]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-ea191b274045d73b05fc7a5f
    resource: repo://internal/secrets/vault_test.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Secrets vault

Upstream credentials live in one encrypted file. Configuration refers to them by name using
`secret://<name>`, and the supervisor substitutes the plaintext only when it is about to
launch an upstream.

There is no keyring integration, no external secret manager, no per-secret access control and
no key rotation command.

## Files

| File | Default | Format | Mode |
| --- | --- | --- | --- |
| master key | `<configDir>/master.key` | 64 hex characters plus newline | `0600` |
| vault | `<configDir>/secrets.enc` | JSON envelope, hex fields | `0600` |

Both are created by `outpost init`. The key is 32 random bytes from `crypto/rand`,
hex-encoded. `OpenVault` trims whitespace, hex-decodes, and requires exactly 32 bytes:

```
invalid master key: expected 32-byte hex string
```

A missing or unreadable key is fatal for every command that needs the vault, including
`serve`, `secret`, and `doctor`.

## Envelope format

```json
{
  "nonce": "9f2c1d4ba7e053119a44c1de",
  "ciphertext": "b3f1…"
}
```

- Cipher: AES-256-GCM via `crypto/aes` + `crypto/cipher`.
- Nonce: fresh `gcm.NonceSize()` bytes (12) per save, hex-encoded.
- AAD: none. The nonce is not bound to a file path, config, or purpose.
- Plaintext: a JSON object mapping secret name to value, `map[string]string`.
- Encoding: `json.MarshalIndent` with two spaces.

Because the whole map is re-encrypted on every write, the ciphertext changes completely even
when one secret changes.

## Read and write paths

`loadMap` (every read):

1. `os.ReadFile(vaultPath)`. `os.ErrNotExist` returns an **empty map**, not an error — a
   missing vault behaves like an empty one.
2. Unmarshal the envelope; decode nonce and ciphertext from hex.
3. `gcm.Open`. Failure produces
   `decrypt vault failed (wrong master key or corrupted file)`.
4. Unmarshal the plaintext into the map.

`saveMap` (every write):

1. Marshal the map.
2. Encrypt with a fresh nonce.
3. `MkdirAll(filepath.Dir(vaultPath), 0700)`.
4. Write `<vaultPath>.tmp` with `0600`.
5. `os.Rename` over the vault.

There is no cache. `Get`, `Set`, `Delete`, `List` and `ResolveMap` each perform a full read,
decrypt and (for writes) full re-encrypt. A vault with 50 secrets is decrypted 50 times if
you resolve 50 upstreams.

There is also no file locking. Two concurrent `outpost secret set` processes can both read
the old map and the last rename wins, silently discarding the other write.

## API

| Method | Behavior |
| --- | --- |
| `GenerateMasterKey(path)` | 32 random bytes, hex + `\n`, mode `0600`, parent dir `0700` |
| `OpenVault(keyPath, vaultPath)` | loads and validates the key; does not touch the vault |
| `InitEmpty()` | writes an empty encrypted map |
| `Set(name, value)` | upsert; overwrites existing values silently |
| `Get(name)` | returns `secret "<name>" not found` when absent |
| `Delete(name)` | returns the same not-found error when absent |
| `List()` | sorted names, no values |
| `ResolveMap(in)` | substitutes `secret://` references |

## Reference syntax

`ResolveMap` inspects each value:

```go
if strings.HasPrefix(rawVal, SecretPrefix) {
    name := strings.TrimPrefix(rawVal, SecretPrefix)
    val, ok := m[name]
    if !ok {
        return nil, fmt.Errorf("unresolved secret reference %q for key %q", rawVal, k)
    }
    out[k] = val
} else {
    out[k] = rawVal
}
```

Rules:

- Only a **prefix** `secret://` triggers substitution. `Bearer secret://x` does not resolve;
  it is sent literally.
- The name is everything after the prefix, including any slashes or spaces.
- `secret://` with an empty name looks up `""`, which normally fails.
- Resolution failure aborts the whole map; there is no partial substitution.
- An empty input map returns `(nil, nil)` without touching the vault.
- Values without the prefix are copied verbatim, including `$VAR` strings — there is no
  environment expansion for secret values.

Resolution is called twice per launch, once for `env` and once for `headers`, each with a
separate decrypt:

```go
resolvedEnv, _ := vault.ResolveMap(uCfg.Env)
resolvedHeaders, _ := vault.ResolveMap(uCfg.Headers)
```

## Usage in configuration

```yaml
upstreams:
  github:
    transport: streamable_http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer secret://github_token"
    env:
      GITHUB_TOKEN: "secret://github_token"

  filesystem:
    transport: stdio
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      LOG_LEVEL: "info"
      API_KEY: "secret://filesystem_key"
```

The same secret may be referenced any number of times.

## CLI

```bash
# store (value read from stdin, one line, trailing CR/LF stripped)
printf 'ghp_xxx\n' | outpost secret set github_token

# store inline (value may appear in shell history and process args)
outpost secret set github_token ghp_xxx

# list names only
outpost secret ls
# github_token   (secret://github_token)

# remove
outpost secret rm github_token
```

`secret set` accepts one or two positional arguments (`cobra.RangeArgs(1, 2)`); with one
argument it reads a single line from stdin. All three commands load the vault described by
`secrets.master_key_path` and `secrets.vault_path` in the config file, with `--config`
applying.

## Security properties and limits

| Property | Status |
| --- | --- |
| At-rest encryption of the vault | yes, AES-256-GCM |
| Key stored separately from vault | yes, both `0600` |
| Key permission enforcement at runtime | no; only `doctor` warns |
| Integrity protection | GCM tag, but no AAD binding to context |
| Per-secret access control | no; one key opens everything |
| Key rotation | no; must re-enter all secrets |
| Encryption in memory | no; plaintext strings in the daemon heap |
| Hides secrets from `ps` | **no** for sandboxed stdio — see below |
| Hides secrets from child environment | no; they are injected as env vars |
| Audit of secret reads | no |

### Sandboxed secrets are visible in the process list

`StdioTransport.buildBwrapArgs` passes resolved environment values as bwrap arguments:

```go
args = append(args, "--setenv", k, mergedEnv[k])
```

`bwrap` arguments are visible in `/proc/<pid>/cmdline` to the same user and to root. A
sandboxed upstream with a secret in `env` therefore exposes that secret to any process that
can read the daemon user's process list. HTTP upstream headers are not exposed this way, but
they are still held in memory and sent over the network.

If this matters, prefer a file-backed secret inside a bind mount, or run Outpost as a
dedicated user in a pid namespace, rather than putting credentials in `env`.

## Tests

`internal/secrets/vault_test.go` verifies:

1. `GenerateMasterKey` produces `0600`.
2. `Set` then `Get` round-trips a value.
3. `ResolveMap` substitutes `secret://github_pat` and leaves `literal` untouched.
4. A missing reference returns an error.
5. `Delete` removes the last secret so `List` is empty.

It does not cover wrong-key decryption, corrupted ciphertext, concurrent writers or the
empty-name edge case.

## Recovery

| Symptom | Cause | Action |
| --- | --- | --- |
| `read master key: no such file` | never ran `init`, or wrong `--config` | run `outpost init` |
| `invalid master key` | truncated or non-hex file | restore the key; without it the vault is unrecoverable |
| `decrypt vault failed` | wrong key or corrupted file | restore both from backup |
| `unresolved secret reference` | name typo or deleted secret | `outpost secret ls` |
| Every upstream fails after `init --force` | key regenerated | re-enter all secrets |

## See also

- [Supervisor](supervisor.md) — where resolution happens before launch.
- [Configuration reference](../guides/configuration.md) — `secrets` and `env`/`headers` schema.
- [Operations guide](../guides/operations.md) — rotation and backup workflow.
