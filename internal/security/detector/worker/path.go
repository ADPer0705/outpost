package worker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// DetectorPathEnv overrides where Outpost looks for the detector worker.
const DetectorPathEnv = "OUTPOST_DETECTOR_PATH"

// ResolvePath locates the outpost-detector executable: $OUTPOST_DETECTOR_PATH
// first, then a sibling of the running Outpost binary, then
// bin/outpost-detector relative to the working directory (the layout
// `make detector` produces for development).
func ResolvePath() (string, error) {
	if path := strings.TrimSpace(os.Getenv(DetectorPathEnv)); path != "" {
		if err := requireRegularFile(path); err != nil {
			return "", fmt.Errorf("%s=%s: %w", DetectorPathEnv, path, err)
		}
		return path, nil
	}

	name := workerBinaryName()
	tried := make([]string, 0, 2)
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), name)
		tried = append(tried, candidate)
		if requireRegularFile(candidate) == nil {
			return candidate, nil
		}
	}
	candidate := filepath.Join("bin", name)
	if abs, err := filepath.Abs(candidate); err == nil {
		candidate = abs
	}
	tried = append(tried, candidate)
	if requireRegularFile(candidate) == nil {
		return candidate, nil
	}

	return "", fmt.Errorf("detector worker %s not found (looked in %s); build it with `make detector` or set %s",
		name, strings.Join(tried, ", "), DetectorPathEnv)
}

func workerBinaryName() string {
	name := "outpost-detector"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func requireRegularFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("no path configured")
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%s does not exist", path)
		}
		return fmt.Errorf("checking %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}
