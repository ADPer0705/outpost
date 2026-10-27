//go:build linux

package sandbox

import (
	"fmt"
	"path/filepath"
)

// ============================================================================
// Control-path protection
// ============================================================================

// rejectWritableControlPaths prevents a server with an explicit writable grant
// from replacing Outpost's executable, config or Bubblewrap launcher for a
// future launch. These are control-plane inputs, not server data.
func rejectWritableControlPaths(helper, bwrap, configPath, dir, workspace string, writes []string) error {
	protected := []struct {
		name string
		path string
	}{
		{name: "outpost executable", path: helper},
	}
	if bwrap != "" {
		protected = append(protected, struct {
			name string
			path string
		}{name: "bubblewrap", path: normalizeControlPath(bwrap)})
	}
	if configPath != "" {
		protected = append(protected, struct {
			name string
			path string
		}{name: "outpost config", path: normalizeControlPath(configPath)})
	}
	writable := append([]string(nil), writes...)
	if dir != "" {
		writable = append(writable, dir)
	}
	if workspace != "" {
		writable = append(writable, workspace)
	}
	for _, raw := range writable {
		path := filepath.Clean(raw)
		for _, item := range protected {
			if item.path != "" && withinPath(item.path, path) {
				return fmt.Errorf("writable path %q contains the %s", path, item.name)
			}
		}
	}
	return nil
}

func normalizeControlPath(path string) string {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		return resolved
	}
	return absolute
}

// ============================================================================
// System mounts
// ============================================================================

func systemReadOnlyPaths() []string {
	return []string{
		"/usr",
		"/bin",
		"/sbin",
		"/lib",
		"/lib32",
		"/lib64",
		"/nix/store",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
		"/etc/localtime",
		"/etc/timezone",
		"/etc/passwd",
		"/etc/group",
		"/etc/nsswitch.conf",
		"/etc/hosts",
		"/etc/resolv.conf",
		"/etc/gai.conf",
		"/etc/services",
		"/etc/protocols",
		"/etc/ssl",
		"/etc/pki",
		"/etc/ca-certificates",
		"/etc/crypto-policies",
		"/etc/alternatives",
		"/etc/fonts",
		"/etc/mime.types",
	}
}
