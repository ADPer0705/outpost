// Package config defines the YAML configuration schema, loader, and atomic
// writer for outpost.yaml.
//
// It defines Config and subsections for HTTP/control ingress hardening, secrets
// vault paths, client authentication, upstream MCP transports (stdio, kernel
// sandbox profiles, Streamable HTTP, mTLS, OAuth 2.1 broker), policy rules with
// max_tier limits, and v2 security controls (TOFU, DLP, taint, detector, HITL,
// rate limiting, and Ed25519 audit signing).
package config
