// Package cli implements Outpost's command-line interface.
//
// The package is organized around [App], which owns the command's output
// streams, and a registry of top-level commands. Each command file registers
// its command in [commands] and implements a method on [App]. Commands use the
// standard library flag package through the helpers in flags.go, and write
// through App so their output can be captured in tests. Exit codes are:
//
//	0  success, including an explicit help request
//	1  runtime or configuration failure
//	2  invalid command-line invocation
package cli
