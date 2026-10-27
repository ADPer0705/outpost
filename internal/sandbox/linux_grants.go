//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ============================================================================
// Grant resolution
// ============================================================================

func resolveGrants(effective EffectiveConfig) ([]string, []string, error) {
	read := make([]string, 0, len(effective.Read))
	write := make([]string, 0, len(effective.Write))
	seen := map[string]string{}
	add := func(raw string, isWrite bool) error {
		path, err := canonicalGrant(raw, isWrite)
		if err != nil {
			return err
		}
		if previous, ok := seen[path]; ok {
			if previous == "write" || !isWrite {
				return nil
			}
			// A path may appear in both lists; write supersedes read.
			for i, granted := range read {
				if granted == path {
					read = append(read[:i], read[i+1:]...)
					break
				}
			}
			seen[path] = "write"
			write = append(write, path)
			return nil
		}
		if isWrite {
			seen[path] = "write"
			write = append(write, path)
		} else {
			seen[path] = "read"
			read = append(read, path)
		}
		return nil
	}
	for _, path := range effective.Read {
		if err := add(path, false); err != nil {
			return nil, nil, err
		}
	}
	for _, path := range effective.Write {
		if err := add(path, true); err != nil {
			return nil, nil, err
		}
	}
	return read, write, nil
}

func canonicalGrant(raw string, write bool) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty filesystem grant")
	}
	if strings.Contains(raw, "${") {
		return "", fmt.Errorf("unexpanded reference in filesystem grant %q", raw)
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("filesystem grant %q must be absolute", raw)
	}
	if filepath.Clean(raw) != raw {
		return "", fmt.Errorf("filesystem grant %q must be clean", raw)
	}
	if raw == "/" {
		return "", fmt.Errorf("the host root cannot be granted")
	}
	if err := rejectSandboxGrant(raw, write); err != nil {
		return "", err
	}
	if err := rejectSensitivePath(raw); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("resolving grant %q: %w", raw, err)
	}
	if resolved == "/" {
		return "", fmt.Errorf("grant %q resolves to the host root", raw)
	}
	if err := rejectSandboxGrant(resolved, write); err != nil {
		return "", err
	}
	if err := rejectSensitivePath(resolved); err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat grant %q: %w", raw, err)
	}
	if info.IsDir() || info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return resolved, nil
	}
	return "", fmt.Errorf("grant %q is not a regular file or directory", raw)
}

func rejectSandboxGrant(path string, write bool) error {
	for _, root := range []string{"/proc", "/sys", "/dev", "/run"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return fmt.Errorf("path %q is managed by the sandbox and cannot be granted", path)
		}
	}
	if !write {
		for _, root := range []string{"/etc", "/home", "/root", "/var", "/tmp", "/var/tmp"} {
			if path == root {
				return fmt.Errorf("refusing to grant the whole %s tree read-only", root)
			}
		}
		if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == path {
			return fmt.Errorf("refusing to grant the home directory itself read-only")
		}
		return nil
	}
	for _, root := range []string{"/boot", "/etc", "/home", "/root", "/usr", "/var", "/tmp", "/var/tmp"} {
		if path == root {
			return fmt.Errorf("refusing to grant the whole %s tree read-write", root)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == path {
		return fmt.Errorf("refusing to grant the home directory itself read-write")
	}
	return nil
}

func rejectSensitivePath(path string) error {
	clean := filepath.Clean(path)
	for _, prefix := range []string{"/etc/ssh", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("refusing to grant sensitive host path %s", clean)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	for _, name := range []string{".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".kube", ".docker"} {
		prefix := filepath.Join(home, name)
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("refusing to grant sensitive host path %s", clean)
		}
	}
	return nil
}
