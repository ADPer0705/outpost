# Files

- [Architecture overview](overview.md) - How Outpost v2.1.0 is assembled into a zero-trust MCP security gateway across core, firewall pipeline, sandbox/transport, ONNX detector sidecar, and daemon composition root.
- [Request lifecycle](request-lifecycle.md) - Step-by-step path of a POST /mcp call in Outpost v2.1.0 through Host/Origin validation, bearer auth, strict JSON-RPC parsing, session binding, lazy TOFU discovery, forward pipeline, HITL suspend/resume, upstream execution, reverse onion sanitization/DLP/taint, and Ed25519 audit recording.
- [Runtime model, concurrency and shutdown](runtime-model.md) - Goroutines, lock hierarchy, channel backpressure, child process groups (upstream stdio, egress proxy, ONNX detector), hot-reload semantics, and safe shutdown ordering in Outpost v2.1.0.
- [Security Model & Threat Architecture](security-model.md) - Threat model, trust boundaries, adversarial BlastRadius compilation, Lethal Trifecta IFC state machine, fail-closed invariants, cryptographic guarantees, and explicit release bounds in Outpost v2.1.0.
