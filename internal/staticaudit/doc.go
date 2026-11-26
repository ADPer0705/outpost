// Package staticaudit inspects outpost.yaml and external mcp.json files before
// startup to flag plaintext credentials, unsandboxed stdio upstreams, toxic
// shell-and-network combinations, broad host read-write binds, and allow-default
// policies.
package staticaudit
