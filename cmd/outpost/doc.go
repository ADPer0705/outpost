// Command outpost is the CLI and MCP proxy binary for Outpost.
//
// It delegates command parsing and execution to internal/cli using the build
// version from internal/version, formatting errors as JSON when --json is set
// or writing them to stderr otherwise.
package main
