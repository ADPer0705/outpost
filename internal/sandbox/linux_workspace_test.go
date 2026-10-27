//go:build linux

package sandbox

import (
	"path/filepath"
	"testing"
)

func TestHomeRuntimePrefixIsNotAutoMounted(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, command := range []string{
		filepath.Join(home, ".local", "bin", "node"),
		filepath.Join(home, "project", "bin", "tool"),
	} {
		prefix, _ := runtimePrefix(command)
		if prefix == "" || !homeRuntimePrefix(prefix) {
			t.Fatalf("runtimePrefix(%q) = %q, not detected as a home prefix", command, prefix)
		}
	}
	if homeRuntimePrefix("/usr") {
		t.Fatal("/usr was classified as a home runtime prefix")
	}
}

func TestRejectWorkDir(t *testing.T) {
	for _, dir := range []string{"/", "/etc", "/etc/outpost", "/usr/local/share", "/run/user/1000", "/root/project"} {
		if err := rejectWorkDir(dir); err == nil {
			t.Fatalf("rejectWorkDir(%q) = nil, want error", dir)
		}
	}
	for _, dir := range []string{"/tmp/project", "/var/lib/outpost", "/srv/project", "/opt/project"} {
		if err := rejectWorkDir(dir); err != nil {
			t.Fatalf("rejectWorkDir(%q) = %v", dir, err)
		}
	}
}
