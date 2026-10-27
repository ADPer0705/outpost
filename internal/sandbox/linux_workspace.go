//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// Executable and working directory
// ============================================================================

func resolveExecutable(command, dir string) (string, error) {
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("empty command")
	}
	var candidate string
	if strings.ContainsRune(command, os.PathSeparator) {
		candidate = command
		if !filepath.IsAbs(candidate) {
			if dir != "" {
				candidate = filepath.Join(dir, candidate)
			} else {
				var err error
				candidate, err = filepath.Abs(candidate)
				if err != nil {
					return "", err
				}
			}
		}
	} else {
		path, err := exec.LookPath(command)
		if err != nil {
			return "", fmt.Errorf("finding command %q: %w", command, err)
		}
		candidate = path
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolving command %q: %w", command, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat command %q: %w", resolved, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("command %q is not a regular file", command)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("command %q is not executable", command)
	}
	return resolved, nil
}

func resolveWorkDir(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolving dir: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", fmt.Errorf("resolving dir: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat dir: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("dir %q is not a directory", dir)
	}
	if err := rejectWorkDir(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

func rejectWorkDir(dir string) error {
	clean := filepath.Clean(dir)
	for _, root := range []string{"/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/root", "/usr"} {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return fmt.Errorf("refusing to use %s as a writable working directory", clean)
		}
	}
	switch clean {
	case "/", "/var", "/tmp", "/var/tmp":
		return fmt.Errorf("refusing to use %s as a writable working directory", clean)
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == clean {
		return fmt.Errorf("refusing to use the home directory itself as dir; use a project subdirectory")
	}
	return nil
}

// ============================================================================
// Workspace
// ============================================================================

func prepareWorkspace(name, configPath string) (string, error) {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return "", fmt.Errorf("invalid server name for workspace")
	}
	base := ""
	if configPath != "" {
		resolved, err := filepath.Abs(configPath)
		if err != nil {
			return "", err
		}
		base = filepath.Dir(resolved)
	} else {
		defaultPath, err := config.Path("")
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(defaultPath) {
			defaultPath, err = filepath.Abs(defaultPath)
			if err != nil {
				return "", err
			}
		}
		base = filepath.Dir(defaultPath)
	}
	workspace := filepath.Join(base, "sandboxes", name)
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		return "", fmt.Errorf("creating workspace: %w", err)
	}
	if info, err := os.Lstat(workspace); err != nil {
		return "", err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("workspace %s is not a directory", workspace)
	}
	if err := os.Chmod(workspace, 0o700); err != nil {
		return "", fmt.Errorf("securing workspace: %w", err)
	}
	for _, sub := range []string{".cache", ".config", ".local/share", ".local/state", ".run"} {
		if err := os.MkdirAll(filepath.Join(workspace, sub), 0o700); err != nil {
			return "", fmt.Errorf("creating workspace directory: %w", err)
		}
	}
	resolved, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return "", fmt.Errorf("resolving workspace: %w", err)
	}
	return resolved, nil
}

// ============================================================================
// Runtime prefix
// ============================================================================

func runtimePrefix(command string) (prefix string, bindFile bool) {
	dir := filepath.Dir(command)
	for {
		base := filepath.Base(dir)
		if base == "bin" || base == "sbin" {
			prefix = filepath.Dir(dir)
			if prefix == "/" {
				return "", true
			}
			return prefix, false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", true
}

// homeRuntimePrefix reports whether an automatically inferred runtime prefix
// is inside a home tree. Auto-binding such a prefix could expose unrelated
// files under the operator's home, which is not part of the minimal host view.
func homeRuntimePrefix(prefix string) bool {
	if home, err := os.UserHomeDir(); err == nil {
		home = filepath.Clean(home)
		if home != "/" && withinPath(prefix, home) {
			return true
		}
	}
	for _, root := range []string{"/home", "/root", "/var/home"} {
		if withinPath(prefix, root) {
			return true
		}
	}
	return false
}
