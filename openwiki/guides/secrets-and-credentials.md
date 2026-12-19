---
type: how-to
title: Secrets and credentials
description: Store credentials in the encrypted vault, reference them with secret://, rotate client/upstream credentials, and know what reload picks up.
tags: [guide, secrets, vault, credentials, rotation]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-5d6598c6d27663afaeaf71c3
    resource: repo://internal/broker/doc.go
  - id: openwiki-source-e30e1a4fc9fd25024e88be04
    resource: repo://internal/cli/secret.go
  - id: openwiki-source-3e99867f39add63451b5c30c
    resource: repo://internal/secrets/doc.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Secrets and credentials

Outpost keeps credentials **out of `outpost.yaml`** and out of process listings: they live in an AES-256-GCM encrypted vault (`secrets.enc`, keyed by the `0600` master key), and config references them by name.

## Store and reference a secret

```bash
printf '%s' "$GH_TOKEN" | outpost secret set github_pat   # stdin preferred (TTY echo masked)
# or: outpost secret set github_pat "$GH_TOKEN"           # warns: argv leaks to ps/history — avoid
outpost secret ls                                          # names + secret:// refs, never values
outpost secret rm github_pat
```

Reference it anywhere sensible in config — exact values and inline embeddings both resolve:

```yaml
upstreams:
  github:
    env: { "GH_TOKEN": "secret://github_pat" }
    headers: { "Authorization": "Bearer secret://github_pat" }
    oauth:
      client_secret: "secret://github_oauth_secret"
      subject_token: "secret://github_subject"
```

Rules:

- Values are capped at **1 MiB**; empty values are rejected.
- Names matching the reserved prefix `__outpost_` are internal (e.g. the HITL TOTP seed) and can neither be set via `outpost secret` nor resolved via `secret://` into an upstream — this keeps the gateway's own secrets from being handed to the servers it distrusts.
- `doctor` flags plaintext-looking secrets in config (known token prefixes, high entropy, suspicious key names) as CRITICAL — if doctor complains, move the value into the vault.
- Resolved secrets reach stdio children via process environment (`exec.Cmd.Env`), never via CLI flags, so they do not appear in `/proc/<pid>/cmdline`.

## Rotate

| Credential | Rotate with | Takes effect |
|---|---|---|
| Client bearer token | `outpost client rotate <id>` | Live (config reload) |
| Vault secret value | `outpost secret set <name>` (new value) | Disk-backed immediately for broker/HITL resolution; DLP matcher on reload; upstream env on upstream restart |
| Upstream OAuth client secret | `secret set` new value + `outpost reload` | Cached tokens flush on reload; transport picks up structural fields on upstream restart |
| Master key / vault file | Re-init (`outpost init --force`) — destructive | Breaks existing vault contents and audit continuity; back up first |

## What reload does with secrets

The vault loader is disk-backed with **no long-lived plaintext cache**: CLI changes are visible to new resolutions immediately, and `outpost reload` additionally refreshes the DLP redaction snapshot and flushes cached OAuth tokens (a generation counter prevents in-flight pre-reload fetches from repopulating the cache with stale credentials). There is no key-rotation API for the master key today — plan restarts/re-encryption accordingly if compromise is suspected; see [Incident response](incident-response.md).

Deep dive: [Secrets and credential brokering](../security/secrets-and-credential-brokering.md).
