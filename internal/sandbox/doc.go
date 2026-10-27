// Package sandbox provides the OS-level isolation layer for stdio MCP
// servers. On Linux it runs each server under Bubblewrap with a private mount,
// PID, IPC, UTS and network namespace, then applies Landlock, seccomp, rlimits
// and a sanitized environment before executing the server.
//
// The package is deliberately fail-closed: an enabled sandbox that cannot be
// constructed returns an error, and callers must never fall back to launching
// the server on the host.
package sandbox
