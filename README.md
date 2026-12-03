# Outpost

**Current version: `2.1.0`**

Outpost is a zero-trust MCP security gateway and proxy. It exposes tools from any number of
local and remote upstream MCP servers behind one hardened Streamable HTTP endpoint, compiles
each tool's verified blast-radius tier, pins tool manifests against rug-pulls (TOFU),
inspects arguments and cross-turn data flows, isolates stdio servers with Linux Bubblewrap +
seccomp + Landlock + allowlisted egress proxies, brokers credentials without bearer
passthrough, and writes a tamper-evident Ed25519 hash-chained audit trail.

It builds as a single Go binary (`outpost`) with an optional Rust ONNX sidecar
(`outpost-detector`) for neural prompt-injection scoring and semantic paraphrase taint
embeddings.

## What it does

- **Multiplexing & namespacing:** Aggregates tools from `stdio` and `streamable_http`
  upstreams as `<upstream>__<tool>` behind `POST /mcp`.
- **Pre-boot static auditing:** `outpost preflight` flags plaintext secrets, unsandboxed
  stdio servers, toxic shell + unrestricted network combinations, broad `rw_binds`, and
  allow-default policies (`security.strict_audit_boot: true` blocks unsafe startup).
- **Discovery sanitization, adversarial tiering & TOFU pinning:** Strips invisible Unicode
  Tags (`U+E0000–U+E007F`), bidi controls, zero-width chars, variation selectors, and ANSI
  escapes before LLM ingestion; compiles each tool's verified `BlastRadius` (`TIER_0_READ`
  to `TIER_3_DESTRUCTIVE`) and `ExfilSink` flag regardless of lying server annotations; and
  quarantines mutated definitions with HMAC-SHA256 / RFC 8785 JCS TOFU pins (`-32010`).
- **Pre-execution request inspection & rate/loop limits:** Per-(client, tool) token buckets,
  canonical-argument loop breakers, retry idempotency caching (`-32014`), deny-by-default
  client policy profiles with `allow | ask | deny` + `max_tier` caps (`-32001`), and recursive
  multi-encoding argument unwrapping (double Base64, URL, Hex, HTML, fullwidth, nested JSON)
  against path traversal, sandbox escapes, SSRF/metadata URIs, read-only SQL writes/DDL, and
  shell injection (`-32011`).
- **Cross-turn taint & Lethal Trifecta risk FSM:** Tracks sensitive entities, Base64/Salami
  incremental chunks, Winnowing shingles, and optional Tier-2 clause Asymmetric MaxSim
  embeddings across turns (`-32012`), paired with a monotonic `CLEAN -> ELEVATED -> QUARANTINE`
  information-flow-control (IFC) risk state machine.
- **Human-in-the-loop (HITL) circuit breaker:** Pauses `ActionSuspend` calls (`ask`, Lethal
  Trifecta, elevated sessions, semantic similarity) for live `outpost approve|deny` over
  `admin.sock`, with replay-protected RFC 6238 TOTP required on `TIER_3_DESTRUCTIVE` calls
  (`-32013`).
- **Outbound DLP & secret brokering:** Enforces response size limits (`-32004`), redacts Vault
  secrets (Aho-Corasick across plaintext/Base64/URL forms), PEMs/API keys/JWTs, and high-entropy
  strings, injects `secret://` references safely into child `env` (never `/proc/<pid>/cmdline`),
  and mints RFC 8707 audience-bound OAuth 2.1 tokens via an SSRF-pinning `SafeDialer` with
  optional mTLS.
- **Kernel sandbox & server-RPC isolation:** Combines `bwrap` namespaces, seccomp-bpf syscall
  filtering, Landlock VFS confinement, `RLIMIT_CORE=0`/memory/FD caps, and `--unshare-net` UDS
  egress proxies; rejects all unsolicited upstream-initiated RPCs (`-32015`).
- **Tamper-evident audit & OTLP:** Appends hash-chained Ed25519-signed JSONL events (`outpost
  audit verify`) and exports best-effort W3C `traceparent` spans over OTLP/HTTP.

### Scope of this release

| Implemented | Not implemented / intentional bounds |
| --- | --- |
| `initialize`, `ping`, `tools/list`, `tools/call` | prompts, resources, resource templates, completions |
| Hardened Streamable HTTP (`POST /mcp`, DNS rebinding checks) | `GET /mcp` SSE stream (`405`), downstream stdio ingress |
| Unsolicited server-initiated RPC blocking (`-32015`) | forwarding upstream `sampling/createMessage` or `elicitation/create` |
| OAuth 2.1 client credentials & token exchange (`broker`) | downstream OAuth / dynamic client registration |
| `stdio` (`bwrap`+seccomp+Landlock+egress) & `streamable_http` + mTLS | WASM transports, legacy HTTP+SSE, WebSockets |
| TOFU, DLP, Taint, Risk FSM, HITL+TOTP, Rate/Loop, Signed Audit | Prometheus `/metrics` endpoint |

The gateway advertises only the `tools` capability (`listChanged: false`) and answers unsupported
client methods with `-32601`.

## Requirements

| Need | Notes |
| --- | --- |
| Linux | required for Bubblewrap, Landlock, seccomp, and Unix control sockets |
| Go 1.26+ | required to build `outpost` |
| Rust 1.85+ (edition 2024) | optional; only needed to build `outpost-detector` (`make build-detector`) |
| Bubblewrap (`bwrap`) | required for upstreams with `sandbox.enabled: true` |
| `curl` | for CLI examples below |

## Install

### Recommended: GitHub Release installer (complete setup)

Installs both `outpost` and `outpost-detector` into `~/.local/bin` with SHA-256 verification:

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/scripts/install.sh | sh
```

Pass `--with-systemd` to also install the user service unit (`outpost.service`):

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/scripts/install.sh | sh -s -- --with-systemd
```

### Build from source (requires Go 1.26+ and Rust 1.85+)

```bash
git clone https://github.com/ADPer0705/outpost
cd outpost
make build-detector   # builds Rust ONNX worker -> detector/target/release/outpost-detector
make install          # builds outpost and installs both outpost and outpost-detector to ~/.local/bin/
```

Individual developer targets:

```bash
make build            # writes ./outpost with version metadata
make build-detector   # Rust ONNX worker -> detector/target/release/outpost-detector
make test             # go test -race -v ./...
make test-detector    # cargo test --manifest-path detector/Cargo.toml
make vet              # go vet ./...
make release-tarball  # builds dist/outpost-v2.1.0-linux-amd64.tar.gz + dist/SHA256SUMS
make service-install  # installs a systemd user unit
```

## Quick start

```bash
outpost init
outpost doctor
outpost preflight --strict
outpost client add me        # prints a bearer token once — save it
outpost serve
```

`init` creates `~/.config/outpost/outpost.yaml`, a `0600` master key, an empty AES-256-GCM vault,
and an Ed25519 audit signing keypair, plus `~/.local/share/outpost/` for `audit.jsonl` and
`tofu.json`.

In another terminal:

```bash
outpost status

export TOKEN=op_live_...     # from client add
export MCP=http://127.0.0.1:8080/mcp

curl -sS -D- "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: <sid>" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: <sid>" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"example-fs__list_directory","arguments":{"path":"/tmp"}}}'
```

Inspect and verify the signed audit log:

```bash
outpost audit tail --lines 20
outpost audit verify
```

## Architecture

```
        agents                                   upstream MCP servers
   ┌──────────────┐                          ┌──────────┐ ┌──────────┐
   │ Claude       │                          │ github   │ │ docs     │
   │ OpenCode     │                          └────▲─────┘ └────▲─────┘
   │ custom agent │                               │            │
   └──────┬───────┘                  bwrap+seccomp+Landlock   HTTP + SafeDialer
          │ POST /mcp + Bearer + Session       + egress proxy  + mTLS + OAuth2.1
          ▼                                       │            │
   ┌─────────────────────────────────────────────────────────────────────┐
   │                              O U T P O S T                          │
   │  ingress (Host/Origin/413/strict RPC) ──► multiplexer (+ TOFU)      │
   │                                               │            ▲        │
   │     pipeline: rateLimit → policy → argInspector → taint → sessionFSM│
   │     reverse:  sanitizer → dlpRedactor → sessionFSM → taint → idemp. │
   │     gates:    hitl (TOTP) · supervisor · sandbox · broker · vault   │
   └───────────────────────────────────────┬─────────────────────────────┘
                                           │
               outpost-detector (ONNX) · signed audit.jsonl · OTLP · admin.sock
```

- **Acyclic package layout:** `cmd/outpost` is the single Go entry point; `internal/{core,config,secrets,version}` depend on no other internal packages; `internal/daemon` is the composition root that wires the full pipeline and control plane (`internal/control`).
- **Pre/post onion pipeline:** Forward `OnRequest` short-circuits on `ActionDeny` and latches `ActionSuspend` across remaining deterministic validators before suspending on `hitl.Gate`; reverse `OnResponse` sanitizes Unicode/ANSI escapes, redacts credentials via DLP, updates monotonic session risk/IFC state, extracts taint fingerprints, and stores idempotency responses.

## Configuration

Full reference: [openwiki/guides/configuration.md](openwiki/guides/configuration.md) and annotated sample: [outpost.example.yaml](internal/config/outpost.example.yaml).

| Section | Keys |
| --- | --- |
| `server` | `listen`, `admin_socket`, `allowed_hosts`, `allowed_origins`, `max_body_bytes`, `require_session_id` |
| `secrets` | `master_key_path`, `vault_path` |
| `auth.clients[]` | `id`, `token_hash`, `policy_profile` |
| `upstreams.<name>` | `transport`, `command`, `args`, `url`, `headers`, `env`, `trust`, `sensitivity`, `allow_loopback`, `tls`, `oauth`, `sandbox`, `lifecycle` |
| `sandbox` | `enabled`, `ro_binds`, `rw_binds`, `network`, `allowed_domains`, `memory_max_mb`, `max_open_files`, `seccomp`, `landlock` |
| `lifecycle` | `mode`, `idle_timeout`, `max_restarts`, `restart_window` |
| `policies.<profile>` | `default`, `rules[].upstream`, `rules[].tools`, `rules[].action` (`allow`\|`deny`\|`ask`), `rules[].max_tier` |
| `observability` | `audit_log`, `otel_endpoint` |
| `security` | `strict_audit_boot`, `tofu`, `dlp`, `taint`, `detector`, `hitl`, `rate_limit`, `audit_sign` |

Notes that matter:

- Upstream names must not contain `__` (reserved as the `<upstream>__<tool>` separator).
- Policy rules are evaluated top-to-bottom (first match wins); put specific `deny` rules before wildcard `allow` rules, and optionally set `max_tier` (`TIER_0_READ`..`TIER_3_DESTRUCTIVE`).
- `secret://name` references resolve both exact values (`env`) and inline values (`Authorization: "Bearer secret://token"`).
- Default `trust`/`sensitivity`: stdio sandboxes without network default to `TRUSTED`; `streamable_http`, network-enabled, or unsandboxed upstreams default to `UNTRUSTED`; omitted `sensitivity` defaults to `INTERNAL`.

## CLI

Global flags: `--config/-c`, `--socket/-s`, `--json`.

| Command | Purpose |
| --- | --- |
| `outpost init [--force]` | create config, master key, vault, and Ed25519 audit keypair |
| `outpost doctor` | verify `bwrap`, user namespaces, Landlock ABI, permissions, and vault |
| `outpost preflight [--strict] [--mcp-json PATH]` | static security audit of `outpost.yaml` / `mcp.json` |
| `outpost serve` | start the MCP firewall daemon and Unix control socket |
| `outpost status` | live daemon and upstream health via control socket |
| `outpost upstream ls\|start\|stop\|restart NAME` | manage running upstream transports |
| `outpost client add\|ls\|rm` | register agents and mint SHA-256 hashed bearer tokens |
| `outpost secret set\|ls\|rm` | manage encrypted vault entries |
| `outpost policy check CLIENT UPSTREAM TOOL` | dry-run client tool policy evaluation |
| `outpost tofu ls\|trust\|revoke\|reset` | inspect and approve/quarantine TOFU tool pins |
| `outpost approvals ls` / `approve ID [--otp CODE]` / `deny ID` | inspect and resolve suspended HITL requests |
| `outpost totp init` | provision a vault-backed RFC 6238 TOTP secret for `TIER_3` approvals |
| `outpost session ls\|reset ID` | inspect or reset session risk scores and taint buffers |
| `outpost models ls\|pull [MODEL] [--variant]` | download and SHA-256 verify pinned ONNX detector models |
| `outpost audit tail [-n N] [-f]` / `audit verify` | tail live events or verify Ed25519 hash-chain signatures |
| `outpost reload` | hot-reload config and vault secrets (`SIGHUP`) |
| `outpost version` | print semantic version and build commit |

## Security model

- **Fail closed:** Unknown clients, undefined profiles, invalid `max_tier`, or unmatched rules deny calls before any upstream contact. Ingress bounds request bodies (`413` over limit) and enforces `Host`/`Origin` DNS-rebinding checks.
- **Encrypted at rest, clean in `/proc`:** Credentials live in an AES-256-GCM JSON vault keyed by a `0600` master key. Child environment variables pass via `exec.Cmd.Env` rather than `bwrap --setenv` CLI args, preventing `/proc/<pid>/cmdline` leakage.
- **No silent rug-pulls or covert exfiltration:** Discovered tool definitions are canonicalized (RFC 8785) and HMAC-pinned; `ExfilSink` covers remote HTTP and network-enabled read sinks (such as search/fetch) as well as writes; DLP scrubs outbound responses and audit reasons.
- **Verifiable logs:** Audit entries chain via SHA-256 (`prev_hash` -> `hash`) and carry Ed25519 signatures verifiable offline with `audit.pub`.

## Operations

```bash
outpost serve                               # foreground
make service-install                        # install systemd user unit
systemctl --user enable --now outpost.service
systemctl --user reload outpost.service     # SIGHUP config + vault reload
```

| Change | `reload` / `SIGHUP` | Restart upstream | Restart daemon |
| --- | --- | --- | --- |
| policy rules / clients / DLP / rate limits / taint | yes | no | no |
| add or remove upstream | yes | no | no |
| command, args, env, sandbox, secrets | no | yes | no |
| `server.*`, `tofu`, `detector`, audit/vault paths | no | no | yes |

## Development

```bash
make build            # ./outpost with ldflags version/commit
make build-detector   # optional Rust ONNX worker
make test             # go test -race -v ./...
make vet && make fmt
```

Complete package reference and architecture walkthrough live in [openwiki/](openwiki/index.md):

- [Quickstart](openwiki/quickstart.md)
- [Architecture overview](openwiki/architecture/overview.md)
- [Request lifecycle](openwiki/architecture/request-lifecycle.md)
- [Configuration reference](openwiki/guides/configuration.md)
- [Operations guide](openwiki/guides/operations.md)
- [Troubleshooting](openwiki/guides/troubleshooting.md)
- [HTTP API](openwiki/reference/http-api.md)
- [CLI reference](openwiki/reference/cli.md)
- [Error codes](openwiki/reference/errors.md)

## License

Apache License 2.0. See [LICENSE](LICENSE) for the full text.
