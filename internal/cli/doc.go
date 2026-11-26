// Package cli implements the Cobra command-line interface for Outpost.
//
// NewRootCmd configures global flags (--config, --socket, --json) and registers
// subcommands for daemon lifecycle (init, doctor, audit-config, serve, status,
// reload), upstream control, encrypted secret management, client/policy admin,
// TOFU pin management, HITL approvals and TOTP provisioning, session risk reset,
// pinned ONNX detector models, signed audit tail/verify, and version reporting.
package cli
