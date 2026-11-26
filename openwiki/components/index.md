# Files

- [Audit and telemetry](audit-and-telemetry.md) - Non-blocking hash-chained Ed25519 JSONL audit logger, in-memory 100-event ring buffer, live NDJSON subscriber fan-out, DLP reason scrubbing, and OTLP/HTTP trace exporter.
- [Authorization and policy](authorization.md) - Per-client access policy profiles, first-match glob rules, fail-closed BlastRadius max_tier caps, interactive ask prompts, and the multi-interceptor pipeline precedence model.
- [Configuration loader](config-loader.md) - YAML configuration loading, atomic saving, path expansion, v2.0.0 security defaults, and pre-boot static security auditing via internal/staticaudit.
- [Control plane](control-plane.md) - Unix domain socket HTTP management server, 15-method Controller daemon seam, typed control.Client with path escaping, 64 KiB body caps, and NDJSON audit tailing.
- [Discovery sanitization, risk compiler and TOFU](discovery-and-tofu.md) - Discovery firewall combining invisible Unicode/ANSI stripping, adversarial BlastRadius/ExfilSink schema compilation, RFC 8785 canonicalization, and HKDF-HMAC TOFU rug-pull quarantine.
- [HITL approvals and TOTP](hitl-approvals.md) - Yield-and-resume Human-in-the-Loop approval gate, fail-closed timeout/disconnect defaults, desktop notifications, CLI/socket workflow, and replay-protected RFC 6238 TOTP.
- [HTTP ingress](ingress.md) - Loopback/origin DNS rebinding firewall, bearer authentication, hard 413 body limits, strict JSON-RPC 2.0 parsing, client-bound MCP sessions, and W3C traceparent injection.
- [Argument inspection, rate limits and DLP](inspection-and-dlp.md) - Per-tool rate limiting, canonical-argument loop breaking, retry idempotency caching, recursive encoding unwrapping with path/URI/SQL/shell inspection, and outbound Aho-Corasick/regex/entropy DLP.
- [MCP multiplexer](multiplexer.md) - JSON-RPC gateway router, upstream__tool namespacing, discovery/TOFU and HITL security hooks, concurrent session ID remapping, unsolicited server-RPC isolation, and audit emission.
- [Kernel sandbox and egress proxy](sandbox-and-egress.md) - Linux Bubblewrap containerization, classic seccomp-bpf syscall filtering, Landlock VFS confinement, resource limits, domain-allowlisted UDS egress proxy, and non-Linux stubs.
- [Secrets vault](secrets-vault.md) - AES-256-GCM encrypted key-value store, exact and inline secret:// expansion, full-vault snapshots for DLP, HKDF-SHA256 domain subkeys, and cmd.Env secret injection.
- [Upstream supervisor](supervisor.md) - How Outpost starts, monitors, restarts and reaps upstream MCP servers, including the state machine, backoff formula, circuit breaker threshold and idle reaping semantics.
- [Taint tracking, risk FSM and ONNX detector](taint-and-session-risk.md) - Two-tier cross-turn taint tracking (Winnowing shingles, Base64/salami entity detection, Asymmetric MaxSim), Lethal Trifecta IFC gating, monotonic risk FSM, and Rust ONNX detector worker.
- [Upstream transports and OAuth broker](transport.md) - UpstreamTransport contract, stdio+bwrap spawning via cmd.Env and SandboxHook, Streamable HTTP + SSE framing, SafeDialer anti-SSRF IP pinning, mTLS, and OAuth 2.1 token brokering.
