// Outpost is a local-first Model Context Protocol (MCP) security proxy,
// supervisor, and CLI binary.
//
// This package provides the minimal OS process entrypoint for the proxy. It
// wires command parsing and execution to internal/cli using build metadata
// from internal/version, enforces stdout/stderr stream separation for human
// pipes versus machine-readable --json callers, and propagates process exit
// codes.
//
// # Architecture
//
// Business logic and subcommands live under internal/cli and internal/daemon
// so they can be unit-tested without spawning subprocesses. Release builds
// inject version and commit metadata into internal/version via -ldflags.
package main
