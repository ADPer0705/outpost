// Package version exposes build-time semantic version and git commit metadata
// for Outpost.
//
// # How metadata is populated
//
// [Version] and [Commit] are package-level strings with compile-time defaults
// ("2.0.0" and "unknown"). During a release or local build, the linker
// overwrites them after the commit is made via -ldflags:
//
//	go build -ldflags "-X github.com/ADPer0705/outpost/internal/version.Version=2.0.1 \
//	                   -X github.com/ADPer0705/outpost/internal/version.Commit=$(git rev-parse --short HEAD)"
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
