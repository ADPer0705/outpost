---
okf_version: "0.3"
title: Outpost Documentation
description: Architecture, guides, security deep dives, and API reference for Outpost — a zero-trust MCP security gateway and proxy (v2.3.0).
---

# Outpost Documentation

**Outpost `v2.3.0`** is a zero-trust MCP security gateway and proxy written in pure Go (`CGO_ENABLED=0`). It exposes local and remote upstream MCP servers behind a single hardened Streamable HTTP endpoint (`POST /mcp`), enforces compiled tool risk tiers and TOFU pinning, isolates `stdio` servers in Linux sandboxes, brokers credentials without bearer passthrough, and records an Ed25519 hash-chained audit trail.

> [!TIP]
> New to Outpost? Go straight to the **[Quickstart](quickstart.md)** — you will go from install to a policy-checked, audited MCP tool call in a few minutes.

## Find what you need

| I want to… | Start here |
| --- | --- |
| Install and make my first tool call | [Quickstart](quickstart.md) · [Installation and releases](guides/installation.md) |
| Manage Outpost in the browser | [Web UI](guides/web-ui.md) · [Web UI API](reference/web-ui-api.md) |
| Add MCP servers and connect an agent | [Add an upstream](guides/add-an-upstream.md) · [Connect an agent](guides/connect-an-agent.md) |
| Configure policies, clients, and vault secrets | [Clients and policies](guides/clients-and-policies.md) · [Secrets and credentials](guides/secrets-and-credentials.md) |
| Run in production with systemd and reloads | [Operations and reloads](guides/operations-and-reloads.md) |
| Diagnose an error or respond to an incident | [Troubleshooting](guides/troubleshooting.md) · [Incident response](guides/incident-response.md) |
| Understand the threat model and defenses | [Security model](concepts/security-model.md) · [Security deep dives](security/) |
| Trace how requests flow through the proxy | [Architecture overview](architecture/overview.md) · [Request lifecycle](architecture/request-lifecycle.md) |
| Look up a CLI flag, YAML key, or error code | [CLI reference](reference/cli.md) · [Configuration](reference/configuration.md) · [Errors and limits](reference/errors-and-limits.md) |
| Build, test, or contribute | [Development](guides/development.md) · [Package map](reference/package-map.md) |

## Outpost at a glance

```mermaid
flowchart LR
    Agent["MCP Agent"] -->|"POST /mcp (Bearer)"| Ingress["Ingress + Multiplexer"]
    Ingress --> Pipeline["Security Pipeline & HITL"]
    Pipeline --> Upstream["Sandboxed stdio / HTTP Upstreams"]
    Pipeline --> Audit["Signed Audit Log (Ed25519)"]
    CLI["Operator CLI"] -->|"admin.sock (/v1/*)"| Admin["Control & Admin Plane"]
    Browser["Operator Browser"] -->|"127.0.0.1 (/api/*)"| Admin
    Admin --> Ingress
```

## Sections

- **[Quickstart](quickstart.md)** — End-to-end walkthrough from installation to a verified audit chain.
- **[Concepts](concepts/)** — Threat model, trust boundaries, fail-closed principles, and the information-flow lattice.
- **[Architecture](architecture/)** — System planes, package layering, request lifecycle, and state/reload boundaries.
- **[Guides](guides/)** — Task-oriented how-tos for installation, upstreams, clients, policies, secrets, Web UI, operations, troubleshooting, and incident response.
- **[Security](security/)** — Deep dives into IAM, tool trust & input inspection, DLP/taint/session risk, sandboxing, credential brokering, and HITL/audit/preflight.
- **[Reference](reference/)** — Complete CLI, configuration, HTTP ingress, control-plane, Web UI API, error code, package map, and glossary lookups.

---

*Linux is required for Bubblewrap, Landlock, seccomp-BPF, and Unix control sockets. Source code and tests remain authoritative for exact implementation behavior.*
