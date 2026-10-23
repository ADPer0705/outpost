//go:build linux

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

func findBubblewrap() (string, string, error) {
	path := os.Getenv("OUTPOST_BWRAP")
	if path == "" {
		var err error
		path, err = exec.LookPath("bwrap")
		if err != nil {
			return "", "", fmt.Errorf("bubblewrap not found; install bubblewrap (>= %s) or set OUTPOST_BWRAP", MinBubblewrap)
		}
	} else if !filepath.IsAbs(path) {
		resolved, err := exec.LookPath(path)
		if err != nil {
			return "", "", fmt.Errorf("OUTPOST_BWRAP %q: %w", path, err)
		}
		path = resolved
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", "", fmt.Errorf("resolving bubblewrap path: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", "", fmt.Errorf("bubblewrap %s: %w", path, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", "", fmt.Errorf("bubblewrap %s is not executable", path)
	}
	out, err := exec.Command(path, "--version").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("running bubblewrap --version: %w", err)
	}
	match := versionRe.FindStringSubmatch(string(out))
	if match == nil {
		return "", "", fmt.Errorf("cannot parse bubblewrap version from %q", strings.TrimSpace(string(out)))
	}
	version := strings.Join(match[1:4], ".")
	if !versionAtLeast(version, MinBubblewrap) {
		return "", "", fmt.Errorf("bubblewrap %s is too old; version %s or newer is required", version, MinBubblewrap)
	}
	return path, version, nil
}

func versionAtLeast(version, minimum string) bool {
	a := strings.Split(version, ".")
	b := strings.Split(minimum, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(a) {
			x, _ = strconv.Atoi(a[i])
		}
		if i < len(b) {
			y, _ = strconv.Atoi(b[i])
		}
		if x != y {
			return x > y
		}
	}
	return true
}

func helperExecutable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating outpost executable: %w", err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolving outpost executable: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat outpost executable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("outpost executable is not a regular file")
	}
	return path, nil
}

func preflightPlatform() (HostStatus, error) {
	status := HostStatus{
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		LandlockABI:    landlockABI(),
		Root:           os.Geteuid() == 0,
		Seccomp:        seccompAvailable(),
		AppArmorUserns: appArmorRestrictsUserns(),
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		status.Kernel = strings.TrimSpace(string(data))
	}
	status.Landlock = status.LandlockABI >= 2
	if status.Root {
		return status, fmt.Errorf("outpost must run as an unprivileged user; running the sandbox as root is not supported")
	}
	bwrap, version, err := findBubblewrap()
	if err != nil {
		return status, err
	}
	status.BwrapPath = bwrap
	status.BwrapVersion = version
	if err := runProbe(bwrap, version); err != nil {
		status.ProbeError = err.Error()
		return status, fmt.Errorf("bubblewrap preflight failed: %w; run 'outpost sandbox check' for details", err)
	}
	status.UserNamespaces = true
	status.Seccomp = true
	return status, nil
}

func seccompAvailable() bool {
	data, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "errno") && strings.Contains(string(data), "kill_process")
}

func appArmorRestrictsUserns() bool {
	data, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "1"
}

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
