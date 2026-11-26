// Package daemon wires together and runs the Outpost security gateway.
//
// Daemon loads configuration and the secrets vault (enforcing strict static
// audit checks when configured), initializes Ed25519 signed auditing, TOFU
// persistence, optional ONNX detector sidecars, DLP, taint tracking, session
// risk FSM, HITL approvals, sandbox/OAuth hooks, the multiplexer, HTTP ingress,
// and Unix control plane, while handling SIGINT/SIGTERM and SIGHUP reloads.
package daemon
