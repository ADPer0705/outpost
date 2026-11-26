// Package dlp enforces outbound response size limits and redacts vault
// secrets (via linear-time Aho-Corasick), known credential regexes (PEM, AWS,
// GitHub, Slack, Google, JWT, URI passwords), and high-entropy secret strings.
package dlp
