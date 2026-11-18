---
type: component
title: Authorization and policy
description: How a bearer token maps to a client, a client to a policy profile, and a profile to an allow/deny decision for each upstream tool, including first-match rule ordering, glob semantics and fail-closed cases.
tags: [authorization, policy, access-control, glob, deny-by-default]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-3b25d5e2242cba34aedba12a
    resource: repo://internal/cli/policy.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-8e20c71818a06e5a8a9a5070
    resource: repo://internal/interceptor/policy_test.go
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Authorization and policy

Authorization in Outpost is a single function, `interceptor.EvaluatePolicy`, called from two
places: the `PolicyInterceptor` during `tools/call`, and the `tools/list` handler when
filtering each upstream's tool list. There is no separate RBAC engine, no external policy
service, and no per-tool metadata beyond names.

## The chain

```
Authorization: Bearer op_live_<random>
        │  sha256, constant-time compare
        ▼
config.Auth.Clients[i].ID  ────►  ClientConfig.PolicyProfile
                                        │
                                        ▼
                              config.Policies[profile]
                                        │
                          ┌─────────────┴──────────────┐
                          ▼                            ▼
                    ordered Rules                  Default
                (upstream glob, tool globs,      "allow" or
                     action allow|deny)          anything else
```

All three lookups happen inside `EvaluatePolicy` on every call, using the config snapshot
supplied by `getConfig()`. Nothing is cached, so `SIGHUP` reload changes effective
permissions immediately.

## Configuration shape

```yaml
auth:
  clients:
    - id: "opencode-local"
      token_hash: "sha256:9f2c…"
      policy_profile: "dev-standard"
    - id: "ci-runner"
      token_hash: "sha256:41ab…"
      policy_profile: "readonly"

policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "github"
        tools: ["search_*", "get_*", "list_*"]
        action: "allow"
      - upstream: "github"
        tools: ["delete_*", "merge_*"]
        action: "deny"
      - upstream: "filesystem"
        tools: ["*"]
        action: "allow"

  readonly:
    default: "deny"
    rules:
      - upstream: "*"
        tools: ["get_*", "list_*", "read_*"]
        action: "allow"
```

Both structures live under the same `Config`. `Auth.Clients` is a slice, so duplicate IDs
are possible and the **first** match wins during evaluation, while token authentication
accepts whichever entry matches the hash.

## Evaluation algorithm

```
1. find first client with ID == clientID
   none, or client.PolicyProfile == ""  →  DENY "unknown client %q"
2. profile, ok := cfg.Policies[profileName]
   !ok                                  →  DENY "policy profile %q not defined"
3. for i, rule := range profile.Rules:
     if !glob(rule.Upstream, upstream): continue
     for _, pattern := range rule.Tools:
       if glob(pattern, tool):
         return ALLOW iff rule.Action equals "allow" (case-insensitive)
4. return ALLOW iff profile.Default equals "allow" (case-insensitive)
```

Three properties follow directly:

- **No deny precedence.** A broad `allow` placed before a narrow `deny` wins. Order rules
  from most specific to most general if you want deny to dominate.
- **Rules are ORed within, ANDed across.** A rule requires the upstream glob to match and at
  least one tool glob in that same rule to match.
- **Empty values are inert.** A rule with `tools: []` can never match. A client whose
  `policy_profile` is the empty string is treated as an unknown client, even though it
  authenticated successfully.

## Glob semantics

`matchGlob` short-circuits `"*"` and otherwise calls `filepath.Match`:

| Pattern | Matches | Does not match |
| --- | --- | --- |
| `*` | anything | — |
| `get_*` | `get_file`, `get_` | `Get_file` (case-sensitive) |
| `read_?ile` | `read_file` | `read_afile` |
| `[gs]et_*` | `get_x`, `set_x` | `let_x` |
| `a[` (invalid pattern) | literal `a[` only | anything else |

Because `filepath.Match` is used, a malformed pattern does not error out the request: it
degrades to exact string equality. Patterns are case-sensitive, while the **action** is
compared with `strings.EqualFold`, so `ALLOW`, `Allow` and `allow` are all permits, and any
other string (`"deny"`, `"Allow "`, `""`) denies.

`filepath.Match` treats `/` specially (a `*` will not cross it), and `__` in qualified tool
names is not special because policy is evaluated on the **unqualified** names.

## Enforcement points

### tools/list — capabilities disappear

For each tool returned by an upstream, `handleToolsList` calls
`EvaluatePolicy(cfg, clientID, upstreamName, tool.Name)` and skips denied tools entirely
before namespacing. A denied tool is therefore indistinguishable from a tool that does not
exist; it is never listed, and there is no `denied` marker.

Consequence: an agent with an unconfigured profile sees an empty `tools` array and no error.
This is the intended fail-closed behavior but it looks like a broken upstream.

### tools/call — denial is an error

The pipeline runs before any supervisor interaction. A denial returns JSON-RPC code
`-32001` with:

```
policy denied (<upstream>__<tool>): <reason>
```

where `<reason>` is one of:

| Reason | Cause |
| --- | --- |
| `unknown client "<id>"` | no matching client entry or empty profile field |
| `policy profile "<name>" not defined` | profile referenced but absent |
| `matched explicit allow rule` | first matching rule allows |
| `matched explicit deny rule` | first matching rule denies |
| `fell back to profile default (<value>)` | no rule matched |

The error is returned to the client, unlike `tools/list` filtering, because silently
returning a result for a forbidden call would be misleading.

### Everything else

There is no policy on `initialize`, `ping` or notifications. Upstream notifications are
broadcast to all healthy upstreams regardless of client identity. Since the gateway
advertises no prompts or resources, those paths do not exist to protect.

## Worked examples

Given the config above, client `opencode-local` (profile `dev-standard`):

| Upstream | Tool | Decision | Why |
| --- | --- | --- | --- |
| `github` | `search_code` | ALLOW | rule 0 matches upstream and `search_*` |
| `github` | `delete_repo` | DENY | rule 0 upstream matches but no tool pattern does; rule 1 `delete_*` matches |
| `github` | `repo_delete` | DENY | no `delete_*` match; evaluation falls through to default `deny` |
| `filesystem` | `delete_file` | ALLOW | rule 2 `*` matches; no deny rule exists for this upstream |
| `postgres` | `query` | DENY | no rule matches the upstream; default `deny` |

Ordering only becomes hazardous when an earlier rule's pattern also covers the tool you
meant to deny — for example `tools: ["*"]` on `github` before a `delete_*` deny rule. The
`search_*`/`delete_*` split above is safe because the patterns are disjoint, which is why
the test can put the deny first and still assert the wildcard-allow case.

Correct deny-first ordering:

```yaml
  dev-standard:
    default: "deny"
    rules:
      - upstream: "github"
        tools: ["delete_*", "merge_*"]
        action: "deny"
      - upstream: "github"
        tools: ["*"]
        action: "allow"
```

The unit test encodes exactly this shape and asserts that `delete_repo` is denied even
though a later `*` allow rule exists
([`policy_test.go`](../../internal/interceptor/policy_test.go)).

## Simulating a decision

`outpost policy check` calls the same function, so it is an exact dry run:

```bash
outpost policy check opencode-local github search_code
# ALLOW  (profile=dev-standard, rule=rule[0] (github:search_* -> allow), reason=matched explicit allow rule)

outpost policy check ci-runner github delete_repo
# DENY  (profile=readonly, rule=default, reason=fell back to profile default (deny))

outpost policy check ghost github search_code --json
# {"allowed":false,"profile":"","matched_rule":"","reason":"unknown client \"ghost\""}
```

The command reads the config file directly; it does not need a running daemon.

## Failure modes and misconfigurations

| Symptom | Cause | Check |
| --- | --- | --- |
| Agent sees zero tools | profile empty or undefined, or `policies` key misspelled | `outpost policy check <client> <upstream> <tool>` |
| Everything denied despite allow rules | `default` missing and rules don't match; or rule action typo | look at the reported `rule` and `reason` |
| Deny rule ignored | an earlier allow rule matched the same upstream and tool | reorder rules, deny first |
| Reload did not change access | config path differs from the daemon's `--config` | compare `outpost status` socket and process args |
| Client authenticated but denied | token exists with `policy_profile: ""` | `outpost client ls`, then re-add with `--profile` |

## Security properties

- Deny-by-default is a property of the **profile**, not the server. A profile with
  `default: allow` and no rules permits every tool from every upstream, including upstreams
  added later.
- Rules do not restrict upstream startup. A denied call never starts an upstream, but a
  permitted call to any tool of an on-demand upstream will start it and expose all of its
  listed tools to `tools/list` filtering.
- Policy is name-based only. Two upstreams configured with the same `command` are separate
  namespaces and must be granted separately.
- There is no per-argument policy, rate limiting, or approval workflow. Anything that
  requires inspecting arguments needs a new interceptor.

## See also

- [HTTP ingress](ingress.md) — where the client ID comes from.
- [Configuration reference](../guides/configuration.md) — full schema.
- [Error codes](../reference/errors.md) — `-32001` and friends.
