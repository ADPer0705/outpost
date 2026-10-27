//go:build linux

package sandbox

import (
	"os"
	"testing"
)

// TestMain lets the test binary act as the hidden sandbox probe/exec helper.
// Preflight and Command execute the current executable under Bubblewrap.
func TestMain(m *testing.M) {
	if handled, code := HelperMain(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
