# Files

- [Audit and telemetry](audit-and-telemetry.md) - The asynchronous JSONL audit logger, its ring buffer and subscriber fan-out, the OTLP trace exporter, and the exact Event schema recorded for tools/call.
- [Authorization and policy](authorization.md) - How a bearer token maps to a client, a client to a policy profile, and a profile to an allow/deny decision for each upstream tool, including first-match rule ordering, glob semantics and fail-closed cases.
- [Configuration loader](config-loader.md) - The YAML schema, Load/Save semantics, path expansion rules, compiled-in defaults and CLI path derivation that determine which configuration file Outpost reads and writes.
- [Control plane](control-plane.md) - The unix-socket HTTP API that lets the CLI inspect status, start/stop/restart upstreams, reload configuration and stream the audit trail, including its security model and client implementation.
- [HTTP ingress](ingress.md) - The exact HTTP surface of the MCP listener, including route registration, bearer authentication, body limits, header checks, status codes and JSON-RPC error envelopes.
- [MCP multiplexer](multiplexer.md) - The protocol core that implements the MCP handshake, namespaces upstream tools, demultiplexes concurrent upstream responses by ID, retries expired HTTP sessions and audits every tool call.
- [Secrets vault](secrets-vault.md) - The AES-256-GCM encrypted secret store, its master key and envelope formats, secret:// reference resolution for upstream env and headers, and the security properties it does and does not provide.
- [Upstream supervisor](supervisor.md) - How Outpost starts, monitors, restarts and reaps upstream MCP servers, including the state machine, backoff formula, circuit breaker threshold and idle reaping semantics.
- [Upstream transports](transport.md) - The UpstreamTransport contract and its two implementations, stdio with Bubblewrap sandboxing and newline-delimited framing, and Streamable HTTP with session IDs and SSE parsing.
