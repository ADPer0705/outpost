// Package multiplexer routes MCP JSON-RPC requests across supervised upstream
// servers and orchestrates security verification, discovery pinning, and HITL.
//
// Multiplexer handles initialize, ping, tools/list, and tools/call, applies
// discovery sanitization/compilation/TOFU verification, executes the pipeline,
// suspends ActionSuspend calls on HITL approval, isolates and denies unsolicited
// server-initiated RPCs, and writes signed audit records.
package multiplexer
