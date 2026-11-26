// Package supervisor manages the lifecycle, health, and crash recovery of
// upstream MCP servers.
//
// Supervisor resolves secret:// references via secrets.Vault before building
// transports, starts eager upstreams on boot and on_demand upstreams on first
// use, reaps idle on_demand upstreams, restarts crashed processes with
// exponential backoff up to a sliding-window circuit breaker, and supports
// configuration hot-reload and notification broadcasting.
package supervisor
