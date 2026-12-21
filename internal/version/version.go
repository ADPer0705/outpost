package version

import "strings"

// Build metadata variables injected at link time via -ldflags (see Makefile).
// If built directly with `go build` without -ldflags, they retain their
// default values below.
var (
	// Version is the semantic version of the Outpost build.
	//
	// Used by cmd/outpost (passed to cli.NewRootCmd) and formatted by [String].
	//
	// Override at build time with `make build VERSION=x.y.z` or
	// `-ldflags "-X .../internal/version.Version=x.y.z"`.
	Version = "2.3.0"

	// Commit is the short git commit hash the binary was built from (defaults
	// to "unknown").
	//
	// Used by [String] to append the commit to `outpost version` output.
	//
	// It is not stored in source before committing; instead, `make build`
	// injects `git rev-parse --short HEAD` at link time via `-ldflags
	// "-X .../internal/version.Commit=..."`.
	Commit = "unknown"
)

// String returns the human-readable build version, formatted as "<Version>"
// when [Commit] is empty or "unknown" (case-insensitive after trimming), or
// "<Version> (<Commit>)" otherwise.
//
// Used by internal/cli (`outpost version` command) to display build metadata.
func String() string {
	v := strings.TrimSpace(Version)
	c := strings.TrimSpace(Commit)
	if c == "" || strings.EqualFold(c, "unknown") {
		return v
	}
	return v + " (" + c + ")"
}
