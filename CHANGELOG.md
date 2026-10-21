# Changelog

All notable changes to Outpost are documented here. The project follows
[Semantic Versioning](https://semver.org/).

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
