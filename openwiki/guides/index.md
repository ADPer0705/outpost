# Files

- [Configuration reference](configuration.md) - Authoritative field-by-field YAML reference for outpost.yaml covering ingress hardening, encrypted vault paths, sandboxes, OAuth/mTLS, policies with max_tier, and v2 security controls.
- [Development guide](development.md) - Repository layout, minimal Go 1.26 and Rust Cargo dependencies, build and test targets, cross-OS vet checks, kernel sandbox TestMain shims, and interceptor extension seams.
- [Operations guide](operations.md) - Operational runbooks for provisioning, pre-boot auditing, systemd hosting, TOTP/HITL approvals, TOFU quarantine remediation, secret rotation, hot reloads, ONNX models, and signed audit verification.
- [Troubleshooting](troubleshooting.md) - Symptom-first diagnosis and remediation for Outpost v2.0.0 startup blockers, HTTP/auth rejections, TOFU quarantines, argument/taint/HITL blocks, sandbox egress failures, and ONNX detector fallbacks.
