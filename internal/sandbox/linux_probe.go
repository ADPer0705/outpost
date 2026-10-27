package sandbox

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// Host probe
// ============================================================================

func runProbe(bwrap, version string) error {
	helper, err := helperExecutable()
	if err != nil {
		return err
	}
	args := namespaceArgs(version, config.SandboxNetworkNone)
	args = append(args,
		"--new-session",
		"--die-with-parent",
		"--cap-drop", "ALL",
		"--hostname", "outpost-probe",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--tmpfs", "/run",
		"--dir", "/var",
		"--tmpfs", "/var/tmp",
		"--tmpfs", "/dev/shm",
		"--dir", "/home",
	)
	for _, path := range systemReadOnlyPaths() {
		args = append(args, "--ro-bind-try", path, path)
	}
	args = append(args,
		"--dir", "/run/outpost",
		"--ro-bind", helper, "/run/outpost/outpost",
		"--chdir", "/tmp",
		"--", "/run/outpost/outpost", HelperProbe,
	)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bwrap, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8"}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("probe timed out")
	}
	if err != nil {
		return fmt.Errorf("probe failed: %w: %s", err, truncateOutput(out))
	}
	if !strings.Contains(string(out), "outpost sandbox probe: ok") {
		return fmt.Errorf("probe returned unexpected output: %s", truncateOutput(out))
	}
	return nil
}

func truncateOutput(out []byte) string {
	const max = 4096
	text := strings.TrimSpace(string(out))
	if len(text) > max {
		return text[:max] + "..."
	}
	return text
}
