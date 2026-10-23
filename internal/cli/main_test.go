package cli

import (
	"os"
	"testing"

	"github.com/ADPer0705/outpost/internal/sandbox"
)

// TestMain lets the test binary act as the hidden sandbox helper when
// Preflight or sandboxed transports execute the current executable.
func TestMain(m *testing.M) {
	if handled, code := sandbox.HelperMain(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
