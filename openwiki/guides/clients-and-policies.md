---
type: how-to
title: Clients and policies
description: Register MCP clients, mint and rotate bearer tokens, bind policy profiles, and write allow/ask/deny rules with blast-radius caps.
tags: [guide, iam, clients, policies, tokens]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-f2dfa02964b3dd2757436dbe
    resource: repo://internal/cli/doc.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-8fd0fd608dc5f7869ae35b4a
    resource: repo://internal/interceptor/doc.go
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Clients and policies

Outpost authorization has two halves: **clients** (who may connect) and **policies** (what they may do). A client presents a bearer token; the token's hash maps to a client record; the client record names a policy profile; the profile's ordered rules decide each `tools/call`.

## Register a client

```bash
outpost client add claude --policy dev-standard   # prints the op_live_… token ONCE — save it
outpost client ls
outpost client rotate claude                      # old token stops working
outpost client set claude --policy readonly       # rebind without rotating
outpost client rm claude
```

Only the token's SHA-256 hash (`sha256:<hex>`) is stored in `outpost.yaml` (`auth.clients[].token_hash`); ingress hashes the presented bearer and compares in constant time form. The plaintext is shown only at mint/rotate time — losing it means rotating. `add` requires a defined policy profile; an unknown `--policy` fails closed rather than creating an unbound client.

## Write a policy profile

Profiles are deny-by-default in the starter config (`dev-standard`, no rules). Rules evaluate **top-to-bottom, first match wins** — put specific `deny` rules before wildcard `allow` rules:

```bash
outpost policy add readonly --default deny
outpost policy rule add readonly --upstream fs --tool 'read_*' --tool 'list_*' --action allow
outpost policy rule add readonly --upstream '*' --tool '*' --action ask --max-tier TIER_1_WRITE
outpost policy ls
outpost policy show readonly
```

Via YAML the same profile is:

```yaml
policies:
  readonly:
    default: deny
    rules:
      - upstream: "fs"
        tools: ["read_*", "list_*"]
        action: allow
      - upstream: "*"
        tools: ["*"]
        action: ask
        max_tier: "TIER_1_WRITE"
```

Semantics to rely on:

- `upstream` and `tools` are `*`/`?` globs (`*` also crosses `/`); a rule matches when both glob lists match.
- `action: allow|deny|ask` — `ask` suspends the call for HITL approval; on `TIER_3_DESTRUCTIVE` tools it also requires TOTP.
- `max_tier` (`TIER_0_READ`…`TIER_3_DESTRUCTIVE`) caps the verified blast radius: a rule can allow a tool only up to that tier. A matched `max_tier` rule without a compiled tier fails closed.
- No match falls back to the profile `default`, itself defaulting to `deny` when unrecognized.
- Tools a client may never use are hidden from its `tools/list` entirely, so the agent cannot see what it cannot call.

## Dry-run before you ship it

```bash
outpost policy check claude fs read_file
```

`policy check` evaluates static config rules offline. Note its limit: it runs with an empty runtime tier, so it cannot reflect live `max_tier` outcomes derived from discovered tools. Mutating commands (`client add|rotate|set`, `policy add|set|rm|rule …`) save atomically under lock, refuse new CRITICAL preflight findings when `security.strict_audit_boot` is on, and live-reload a running daemon unless `--no-reload` is passed.

The same operations exist in the [Web UI](web-ui.md) (Clients and Policies pages, including a policy simulator). Deep dive: [Identity and access](../security/identity-and-access.md).
