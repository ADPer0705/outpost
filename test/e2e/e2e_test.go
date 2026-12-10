// Package e2e_test contains true black-box end-to-end tests for Outpost.
//
// It deliberately never imports internal/* packages, interacting with Outpost
// solely through the compiled outpost binary, HTTP MCP ingress, the Unix
// domain control socket, and files on disk.
package e2e_test

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const (
	e2eVersion = "2.1.0-e2e"
	e2eCommit  = "e2e1234"
)

var (
	binPath     string
	testBinPath string
)

func TestMain(m *testing.M) {
	// Persona 1: invoked via symlink named "outpost-detector" (used by detector.Service).
	if filepath.Base(os.Args[0]) == "outpost-detector" {
		os.Exit(runMockDetector(os.Args[1:]))
	}
	// Persona 2: explicit sub-command personas for mock stdio MCP and detector sidecar.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__mock-mcp-stdio":
			os.Exit(runMockMCPStdio(os.Args[2:]))
		case "__mock-detector":
			os.Exit(runMockDetector(os.Args[2:]))
		}
	}

	os.Exit(runE2E(m))
}

func runE2E(m *testing.M) int {
	flag.Parse()
	if testing.Short() {
		return m.Run()
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e TestMain: os.Executable: %v\n", err)
		return 1
	}
	testBinPath = exe

	tmpDir, err := os.MkdirTemp("", "outpost-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	binPath = filepath.Join(tmpDir, "outpost")
	ldflags := fmt.Sprintf(
		"-X github.com/ADPer0705/outpost/internal/version.Version=%s -X github.com/ADPer0705/outpost/internal/version.Commit=%s",
		e2eVersion, e2eCommit,
	)
	// go test sets the working directory to the package directory (test/e2e).
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", binPath, "../../cmd/outpost")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build outpost binary: %v\n%s\n", err, out)
		return 1
	}

	return m.Run()
}
