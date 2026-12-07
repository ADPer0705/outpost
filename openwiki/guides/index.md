# Files

- [Configuration Reference](configuration.md) - Authoritative field-by-field YAML reference for outpost.yaml covering ingress hardening, encrypted vault paths, sandboxes, OAuth/mTLS, policies with max_tier, strict validation, and v2 security controls.
- [Development Guide](development.md) - Repository layout, minimal Go 1.26 and Rust Cargo dependencies, build, release, and test targets, cross-OS vet checks, kernel sandbox TestMain shims, Tier-1/Tier-2 E2E suites, and interceptor extension seams.
- [Installation and Releases](installation-and-releases.md) - Installing, verifying, upgrading, and distributing Outpost v2.1.0 via the GitHub Release installer, verified linux/amd64 tarballs, systemd user units, ONNX model pulls, and source builds.
- [Using Outpost with OpenCode](opencode-tutorial.md) - End-to-end tutorial for configuring Outpost as a sandboxed MCP security proxy for OpenCode, covering setup, vault secrets, opencode.json, tool discovery, HITL approvals, TOFU recovery, session resets, and audit verification.
- [Operations guide](operations.md) - Operational runbooks for provisioning, pre-boot preflight checks, systemd hosting, TOTP/HITL approvals, TOFU quarantine remediation, secret rotation, hot reloads, ONNX models, and signed audit verification.
- [Troubleshooting](troubleshooting.md) - Symptom-first diagnosis and remediation for Outpost startup blockers, HTTP/auth rejections, TOFU quarantines, argument/taint/HITL blocks, sandbox egress failures, and ONNX detector fallbacks.
