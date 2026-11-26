// Package version exposes build metadata for Outpost.
package version

// These variables are overridable at build time via -ldflags, e.g.
//
//	go build -ldflags "-X github.com/ADPer0705/outpost/internal/version.Version=0.0.2"
var (
	// Version is the semantic version of the build.
	Version = "1.1.0"
	// Commit is the git commit the binary was built from, if known.
	Commit = "unknown"
)

// String returns Version, suffixed with the commit in parentheses when one is
// configured.
func String() string {
	if Commit == "unknown" || Commit == "" {
		return Version
	}
	return Version + " (" + Commit + ")"
}
