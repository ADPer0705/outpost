# Guides

Task-oriented walkthroughs for installing, configuring, operating, debugging, and contributing to Outpost.

## Setup and day-one workflow

- **[Installation and releases](installation.md)** — Install from a SHA-256-verified GitHub release or build from source, optionally with the systemd user unit.
- **[Add an upstream](add-an-upstream.md)** — Configure `stdio` and `streamable_http` MCP upstreams with trust/sensitivity labels, sandboxing, egress allowlists, and lifecycle rules.
- **[Clients and policies](clients-and-policies.md)** — Register MCP clients, mint and rotate bearer tokens, bind policy profiles, and write `allow`/`ask`/`deny` rules with blast-radius caps.
- **[Secrets and credentials](secrets-and-credentials.md)** — Store credentials in the AES-256-GCM vault, reference them via `secret://`, rotate credentials safely, and know what reload picks up.
- **[Connect an agent](connect-an-agent.md)** — Point OpenCode, Claude Code, or any Streamable HTTP MCP client at Outpost with session binding and namespaced tool calls.
- **[Web UI](web-ui.md)** — Launch and use the embedded loopback Web UI, bootstrap-token sign-in, session/CSRF protections, and workspace overview.

## Day-two operations

- **[Operations and reloads](operations-and-reloads.md)** — Run `outpost serve`, check status, manage the systemd user service, and use the reload-vs-restart matrix.
- **[Troubleshooting](troubleshooting.md)** — Symptom-first diagnosis using JSON-RPC error codes, HTTP statuses, `doctor` findings, and audit events.
- **[Incident response](incident-response.md)** — Step-by-step runbooks for rug-pull quarantine, session quarantine, token compromise, HITL floods, and suspected audit tampering.

## Contributing

- **[Development](development.md)** — Build and test the pure-Go binary and embedded Web UI, follow package/doc/test conventions, run e2e suites, and cut releases.

Related: [Quickstart](../quickstart.md) · [Reference](../reference/) · [Wiki home](../index.md)
