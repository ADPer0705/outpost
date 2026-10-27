# Changelog

All notable changes to Outpost are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- `memory_mb` and `processes` are now enforced per sandbox with cgroup v2
  (`MemoryMax`/`TasksMax`) through a transient systemd user scope. They no
  longer map to `RLIMIT_AS`/`RLIMIT_NPROC`, which measured the wrong thing. A
  server that requests either limit fails closed when cgroup delegation is
  unavailable.
- `/tmp` and `/var/tmp` are capped at `sandbox.limits.tmpfs_mb` (default 256
  MiB) and `/dev/shm` at `sandbox.limits.shm_mb` (default 64 MiB).

### Fixed

- Sandboxed servers can no longer exhaust host memory by filling writable
  tmpfs mounts.

## [0.4.0] - 2026-10-23

Adds Linux-first, fail-closed Bubblewrap sandboxing for stdio upstreams. A
`stdio` server is now isolated by default; if the sandbox backend or probe is
unavailable, Outpost refuses to start instead of silently launching an
unrestricted child.

### Added

- Top-level and per-server `sandbox` configuration. `mode` defaults to
  `enforce`; `off` is the only explicit opt-out. `network` defaults to `none`
  (a private network namespace with loopback only); `host` is an explicit
  opt-in. A server-level policy overrides mode/network and can add grants and
  limits.
- Bubblewrap launcher with private user, mount, PID, IPC and UTS namespaces;
  optional private network; private `/proc`, `/dev`, `/tmp`, `/run` and
  `/var/tmp`; a clean environment; dropped capabilities; `no_new_privs`; a
  seccomp deny-list; Landlock filesystem rules on ABI 2 or newer; and hard
  rlimits for core dumps, open files, CPU, file size, address space and process
  count.
- Persistent per-server workspaces at `<config-dir>/sandboxes/<server>` mounted
  at `/home/sandbox`, or the configured `dir` as a writable working directory.
  Absolute `sandbox.read` and `sandbox.write` grants expose additional host
  paths. A path in both lists is mounted read-write.
- A hidden in-sandbox helper verifies namespaces, capabilities,
  `no_new_privs`, seccomp and network isolation before `execve`. The preflight
  probe runs a real command through the same wrapper.
- `outpost sandbox check [--json]` and the `OUTPOST_BWRAP` override.
  `server add` accepts `--sandbox-mode`, `--sandbox-network`, `--sandbox-read`,
  `--sandbox-write`, `--sandbox-inherit-env` and `--no-sandbox`.
- Sandbox backend, version, Landlock ABI, enforced/disabled counts and
  per-upstream effective mode/network in `/health`; sandbox columns in
  `outpost server list` and `outpost status`.
- Startup warnings for explicit opt-outs and `network: host`, plus e2e coverage
  for enforced isolation, sandbox health and fail-closed startup.

### Security

- Bubblewrap `0.6.1` or newer is required. Outpost refuses to run the sandbox
  as root, and refuses to launch a stdio server if user namespaces, the probe,
  seccomp, Landlock setup on supported kernels or a configured path grant
  fails.
- Host data paths are hidden unless explicitly granted. Writable grants that
  contain the Outpost executable, config or Bubblewrap launcher are rejected so
  a sandboxed server cannot replace control-plane inputs for a future launch.
- Credentials are never written to the sandbox policy file or Bubblewrap
  command line. Declared credential environment variables are stripped from the
  inherited environment; only resolved server env values are injected.
- The sandbox is a containment layer, not a trust decision. A compromised
  Outpost process, a hostile kernel, `network: host`, writable grants, or an
  explicit `mode: off` are outside its boundary.

### Notes

- **Upgrade impact:** stdio servers now require Bubblewrap and working
  unprivileged user namespaces. Run `outpost sandbox check` after upgrading.
  Add `sandbox: {mode: off}` (or `--no-sandbox` for one server) only as a
  deliberate compatibility escape hatch; it is logged and reported as
  `security.sandbox.status: disabled`.
- `npx`/`uvx` style runtime downloads do not work with the default
  `network: none`. Preinstall the package or set `network: host` for that
  server.
- The Linux `Pdeathsig` process attribute was removed from stdio launches;
  Bubblewrap's `--die-with-parent` and process-group cleanup handle parent
  death instead.
- The version is `0.4.0`.

## [0.3.0] - 2026-10-22

Adds fail-closed per-agent capability authorization. Every configured agent,
the local stdio transport and unauthenticated HTTP get an isolated view of the
upstream registry, so a denied capability cannot be listed, discovered or
called.

### Added

- Top-level `authorization` policy with a global `default`, reusable `roles`,
  per-agent rules, and explicit `stdio` and `anonymous` principals. Rules match
  an upstream `server`, optional `kinds` (`tool`, `prompt`, `resource`,
  `template`, `server`) and optional exposed `names` or resource URIs.
- Deny-overrides evaluation. Roles and direct rules are merged. A matching deny
  wins over every allow; otherwise the first matching allow permits; otherwise
  the principal default applies, then the global default.
- Per-principal MCP server views. Tools, prompts, resources, templates,
  `server/discover`, list-change notifications and list caches are built
  separately for every configured agent, `stdio` and `anonymous`. A verified
  token that does not map to a configured view gets an empty fail-closed view.
- Generic unknown results for denied calls, identical to unknown names.
  Denied tools, prompts, resources and completion references never reveal
  whether the capability exists.
- Filtered `outpost_list_servers` and `outpost_server_info`, which remain
  available with an empty policy but report only servers with a visible
  capability or an explicit `server` grant. Upstream instructions, error
  metadata and capability-integrity state require a `server` grant.
- `outpost_refresh` is no longer implicitly available under the default policy.
  It must be granted as a tool on the built-in `outpost` server. Refresh targets
  are limited to servers visible to the requesting principal.
- Authorization denials in the audit trail as
  `"authorization":{"decision":"deny",...}` with principal kind, capability
  kind, server, escaped item and policy source; never request content.
- `authorization.decision` live events and
  `outpost_authorization_decisions_total` metrics labelled by agent, agent kind,
  capability kind, server, result and source.
- Tests for policy precedence, roles, wildcards, glob names, unknown subjects,
  config validation and strict fields, per-view registration, audit mapping,
  and an end-to-end two-agent isolation test covering lists, calls, discovery
  and `outpost_refresh`.

### Security

- Authorization is always active and defaults to `deny`, including when the
  whole `authorization` section is omitted. There is no disabled mode.
- Identity comes only from a verified bearer token or the fixed transport
  principal (`stdio` or `anonymous`). `clientInfo`, session IDs and connection
  metadata are never used for authorization.
- `default: allow` is an explicit compatibility escape hatch for upgrades. It
  logs a warning and is not recommended.
- A rule with `server: "*"` covers upstream servers but never Outpost's
  built-in `outpost` capabilities; grant `outpost_refresh` explicitly.
- At registration, authorization runs after capability integrity and metadata
  sanitization, so policy can never make a quarantined, pending or blocked
  capability available. Allowed calls still pass request and result
  prompt-injection inspection.
- Upstream credentials and identity remain shared. There is no token
  passthrough and no per-agent upstream identity.
- The policy does not inspect arguments, results, time, source IP or rate.
  Argument-level policy and stdio sandboxing remain future work.

### Notes

- **Upgrade impact:** existing configurations have no `authorization` section
  and therefore no upstream capabilities after upgrading. Add rules for each
  agent, or set `authorization.default: allow` temporarily while migrating.
- Under the default policy, new agents created with `outpost agent add` start
  with no upstream capabilities until a matching `authorization.agents` entry grants
  them. Removing an agent also removes its authorization entry; removing a
  server removes rules that name it while keeping wildcard and built-in rules.
- Policy `names` match exposed names (`server__tool`, `server__prompt`) and
  exposed resource URIs (`outpost://server/...`), not upstream original names.
  A named rule does not grant `server` metadata; use an unnamed rule.
- The `outpost` server name is reserved for built-ins and rejected as an
  upstream server name.
- The version is `0.3.0`.

## [0.2.0] - 2026-10-22

Adds per-server capability integrity: Outpost pins the raw definitions an
upstream advertises and quarantines unapproved additions or changes before
prompt-injection sanitization.

### Added

- Per-server baselines for tools, prompts, resources, resource templates and
  server instructions, stored as canonical SHA-256 definitions under
  `<config-dir>/capabilities/<server>.json`. Pending reports are stored beside
  them as `<server>.pending.json`.
- Default `enforce` mode with per-item quarantine, plus explicit `observe` mode
  for diagnosis. `initial_trust: tofu` trusts the first successful discovery;
  `initial_trust: manual` requires approval before initial items are exposed.
- Raw-definition hashing before `mcpguard` rewrites, so scanner sanitization
  cannot invalidate the trust baseline. Icons, resource size and
  `annotations.lastModified` are excluded from material definitions.
- Removed capability items remain in the trusted baseline, preventing a
  remove-and-readd sequence from silently resetting trust. Incomplete list
  discovery hides the affected kind and never reports its baseline items as
  removed.
- `outpost capability status|list|diff|approve`. Approval recomputes hashes
  from pending definitions, updates the baseline atomically and takes effect on
  the next refresh or restart. `--all` and repeatable `--item KIND:KEY`
  selectors are supported.
- Capability state in `/health`, `outpost status`, `outpost_list_servers` and
  `outpost_server_info`; enforced pending changes and capability errors degrade
  aggregate health.
- Capability logs, `capability.change` SSE events, audit records with hashes
  only, and `outpost_capability_pending`, `outpost_capability_removed`,
  `outpost_capability_error` and `outpost_capability_changes_total` metrics.
- Tests for canonical hashing, TOFU/manual trust, added/changed/removed/readded
  items, incomplete discovery, duplicate identities, observe mode, storage
  permissions/corruption/symlinks, gateway filtering, health, CLI commands,
  configuration validation and raw-before-scanner ordering. An end-to-end test
  covers default-enforce quarantine followed by CLI approval.

### Security

- Capability baselines and pending reports are written atomically with mode
  `0600` in a `0700` directory. On Unix, reads reject group/other-readable,
  symlinked and oversized files; writes reject group/world-writable directories.
- Duplicate identities, unencodable definitions, corrupt baselines and a
  baseline that disappears after first use fail closed. Pending definitions are
  operator-facing only and are never returned to agents or copied into logs,
  audit records or events.
- Capability integrity is intentionally not authorization: approved items still
  pass mandatory prompt-injection inspection, and every authenticated agent can
  use every exposed capability. Definition hashing cannot detect an unchanged
  definition with changed runtime behavior; sandboxing, egress controls and
  independent server monitoring remain future or external controls.

### Notes

- The version is `0.2.0`. The previous release stored no capability baseline,
  so the first 0.2.0 discovery trusts the definitions currently advertised
  (TOFU). Review or reset upstreams you do not trust before that first start,
  or use `initial_trust: manual`.
- There is no command yet to forget a removed baseline item and no live admin
  socket. Approve changes from the CLI and refresh or restart the server.
- No per-agent capability authorization or argument policy is included yet.

## [0.1.0] - 2026-10-21

Adds managed static upstream credentials and OAuth-protected remote MCP
servers while keeping agents authenticated only to Outpost.

### Added

- Top-level `credentials` declarations with `env` and `file` sources. Values are
  resolved at connection time; `${credential:NAME}` is accepted only in stdio
  `env` values, HTTP `headers` values, `auth.token` and `auth.client_secret`.
- Structured HTTP upstream authentication: `auth.type: bearer` and
  `auth.type: oauth`, with `auth.token`, pre-registered or dynamically
  registered OAuth clients, optional scopes, loopback redirect URLs and
  per-server token files.
- OAuth authorization-code login using the Go MCP SDK: protected-resource and
  authorization-server discovery, PKCE, dynamic client registration, issuer
  validation, refresh-token use and step-up reauthorization.
- `outpost credential add|list|remove` and `outpost auth login|status|logout`.
  `server add` accepts `--bearer-credential` and OAuth flags. `server list`
  shows a non-secret authentication summary.
- Versioned per-server OAuth token files (`oauth/<server>.json` by default) with
  mode `0600`, `0700` parent directories, atomic replacement and resource/client
  identity checks. Refresh rotations are persisted.
- Headless OAuth login via a loopback callback and printed URL, with
  `--no-browser`; `serve` never prompts or opens a browser.
- Credential-aware transports: file credentials are re-read on reconnect,
  bearer tokens become `Authorization` headers, configured OAuth client secrets
  stay external, and URL userinfo becomes Basic auth with the endpoint sanitized.
- Stdio environment isolation: all declared env-backed credential variables are
  stripped from every child environment, then only referenced values are
  injected.
- Startup preflight for static credentials on enabled servers. Missing static
  values are fatal; missing or expired OAuth tokens degrade only the affected
  upstream.
- Unit, CLI, config, transport, token-store and fake authorization-server/MCP
  integration tests, including OAuth login, PKCE, DCR, issuer validation,
  token permissions and runtime refresh.

### Security

- Static credential values are not written back to the config or audit trail.
  Bearer tokens and OAuth client secrets use a redacting value type in logs and
  JSON.
- OAuth token files are unencrypted by design and protected by file permissions
  and the host account. On Unix, reads reject group/other-readable token files
  and writes reject group/world-writable token directories.
- Upstream OAuth tokens are never passed through to agents, and agents cannot
  supply upstream credentials. All agents share the upstream identity in this
  release.
- OAuth authorization failures return a generic agent-visible error, close the
  session and degrade the upstream; the operator gets only a local login hint.
- Combining URL userinfo with `auth.type` or an `Authorization` header is
  rejected. Config saves now use a unique temporary file, explicit `0600`, sync
  and rename.

### Notes

- The version is `0.1.0`. Run `outpost auth login SERVER` before `serve` for
  OAuth upstreams, or expect them to start degraded.
- No OS keyring, external secret manager, `command` credential source, device
  authorization grant or Client ID Metadata Document support is included.
- No per-agent upstream credentials or token passthrough; per-agent upstream
  identities and authorization policy remain future work.

## [0.0.1] - 2026-10-20

Initial release.

### Added

- Transparent MCP proxy for tools, prompts, resources, resource templates and
  completion requests.
- Upstream transports: stdio (spawned and supervised) and Streamable HTTP.
- Agent-facing transports: stdio and stateless Streamable HTTP.
- Namespaced tools and prompts (`server__name` by default) and
  `outpost://server/<original-uri>` resource URIs, including rewriting of
  resource links and embedded resources in results.
- Pass-through of `_meta`, `inputResponses`, `requestState`, arguments,
  results, resource URIs and `input_required` results.
- Built-in discovery tools: `outpost_list_servers`, `outpost_server_info` and
  synchronous `outpost_refresh`.
- Supervised upstream connections with restart policies, exponential backoff,
  list-change propagation and a five-minute periodic refresh safety net.
- Bearer-token agent identities stored as Argon2id hashes, with add, list,
  rotate and remove commands.
- YAML configuration with defaults, strict unknown-field checking,
  multiple-document rejection, duration validation, transport inference and
  runtime-only `${VAR}` expansion. CLI saves preserve raw references and write
  the file with mode `0600`.
- Structured logging, a JSONL audit trail, Prometheus metrics, an
  unauthenticated `/health` endpoint and a best-effort `/events` SSE stream.
- HTTP request cancellation propagation, startup readiness barrier and
  graceful shutdown/process-group cleanup.
- Unit, regression and end-to-end coverage for the CLI, configuration,
  routing, gateway forwarding, HTTP and stdio upstreams, resource templates,
  completion, URI rewriting, input-required forwarding and legacy protocol
  negotiation.
- Bundled Rust detector worker (`make detector`, `outpost-detector`) linked
  against ONNX Runtime, supervised by Outpost over stdio and restarted on
  exit. Model artifacts are installed explicitly with
  `outpost models pull`, which verifies every file against pinned revisions,
  sizes and SHA-256 hashes; Outpost never downloads models at startup.

### Security

- `/mcp` requires a bearer token when agents are configured; `/health`,
  `/metrics` and `/events` remain unauthenticated operator endpoints.
- Mandatory, non-disableable prompt-injection inspection of MCP requests,
  results, error strings, structured content, schemas, annotations, icons,
  server instructions and discovery metadata using a local ONNX classifier
  served by the bundled worker (`Horizon-Labs/prompt-injection-guard-small` by
  default, pinned revision, SHA-256 and size, `SAFE`/`INJECTION` labels,
  model-card threshold `0.5`). No Docker or external service is required.
- Fail-closed enforcement: content findings block whole requests/results,
  descriptive metadata is replaced with a placeholder, structural metadata
  quarantines the item, unsupported binary content is blocked, and detector
  failures block scans. Startup fails if the detector cannot be probed.
- Optional local Tesseract OCR for image text projection; images are blocked
  when OCR is disabled or fails.
- Security health, `outpost_security_*` Prometheus metrics, `security.finding`
  SSE events and audit security records that contain labels, scores, paths and
  content hashes but never flagged content.
- Unit, regression and end-to-end security coverage using a local fake worker,
  including request/result blocking, metadata sanitization/quarantine, health,
  metrics, events and startup failure.
- Audit records intentionally contain request metadata rather than full
  request/response payloads.
- No sandbox, per-agent authorization policy, taint tracking or multi-turn
  semantic detection is included yet. See
  [Known limitations](README.md#known-limitations) and
  [docs/security.md](docs/security.md).

### Notes

- The version is `0.0.1`. Builds default to this version; it can be overridden
  with `make build VERSION=...`.
- Protocol revisions are negotiated by the Go MCP SDK; there is no version
  configuration to maintain.
- Legacy HTTP+SSE is intentionally unsupported.
