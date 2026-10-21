package e2e

import (
	"fmt"
	"testing"

	"github.com/ADPer0705/outpost/internal/security/detector/worker"
	"github.com/ADPer0705/outpost/internal/testutil"
)

// e2eInjectionMarker is recognized by the fake detector worker. The echo
// server uses the same literal in its poisoned fixtures.
const e2eInjectionMarker = "OUTPOST_E2E_INJECTION"

// fakeDetector stands in for Outpost's ONNX worker in end-to-end tests: a
// compiled fakeworker binary that classifies by marker substring, plus
// placeholder model files so model resolution succeeds.
type fakeDetector struct {
	bin      string
	modelDir string
}

// startFakeDetector builds a fake detector worker for one test.
func startFakeDetector(t *testing.T) *fakeDetector {
	t.Helper()
	dir := t.TempDir()
	return &fakeDetector{
		bin:      testutil.BuildFakeWorker(t, dir),
		modelDir: testutil.DummyModelDir(t),
	}
}

// configYAML returns the security section that points Outpost at the fake
// worker's model files.
func (f *fakeDetector) configYAML() string {
	return fmt.Sprintf("security:\n  prompt_injection:\n    model_dir: %q\n    timeout: 5s\n    probe_timeout: 2s\n",
		f.modelDir)
}

// env returns the environment that makes one outpost process use the fake
// worker binary.
func (f *fakeDetector) env() []string {
	return []string{worker.DetectorPathEnv + "=" + f.bin}
}
