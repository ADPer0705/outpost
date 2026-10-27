package cli

import (
	"bytes"
	"testing"
)

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run(args)
	return out.String(), errOut.String(), code
}
