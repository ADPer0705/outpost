# Architecture

How Outpost is structured internally, how every MCP request moves through the security pipeline, and where configuration and runtime state live.

**Recommended reading order:**

1. **[Architecture overview](overview.md)** — The three planes (data, control, admin/UI), trust boundaries, package layering, and runtime model.
2. **[Request lifecycle](request-lifecycle.md)** — End-to-end flow of `tools/list` and `tools/call` through discovery, the forward/reverse onion pipeline, HITL suspension, and upstream dispatch.
3. **[Configuration and state](configuration-and-state.md)** — On-disk files (`outpost.yaml`, keys, vault, audit log, TOFU pins), in-memory state, and what survives reload versus restart.

Related: [Security model](../concepts/security-model.md) · [Package map](../reference/package-map.md) · [Wiki home](../index.md)
