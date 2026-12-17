// Package version exposes build-time semantic version and git commit metadata
// for Outpost.
//
// # How metadata is populated
//
// [Version] and [Commit] are package-level strings with compile-time defaults
// ("2.1.0" and "unknown"). During a release or local build, the linker
// overwrites them via -ldflags:
//
//	PKG=github.com/ADPer0705/outpost/internal/version
//	COMMIT=$(git rev-parse --short HEAD)
//	go build -ldflags "-X $PKG.Version=2.1.0 -X $PKG.Commit=$COMMIT"
//
// The repository Makefile automates this for `make build` and `make install`
// by reading `git rev-parse --short HEAD` at build time.
//
// # Where it is used
//
//   - cmd/outpost passes [Version] into cli.NewRootCmd for root CLI version
//     metadata.
//   - internal/cli calls [String] in the `outpost version` command.
package version
