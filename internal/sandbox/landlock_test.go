//go:build linux

package sandbox

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestLandlockABIVersionAndAddPathRule(t *testing.T) {
	abi := LandlockABIVersion()
	if abi == 0 {
		t.Skip("Landlock unavailable on running kernel")
	}

	readBits := uint64(
		unix.LANDLOCK_ACCESS_FS_EXECUTE |
			unix.LANDLOCK_ACCESS_FS_READ_FILE |
			unix.LANDLOCK_ACCESS_FS_READ_DIR,
	)
	writeBits := uint64(
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
			unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
			unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
			unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
			unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
			unix.LANDLOCK_ACCESS_FS_MAKE_REG,
	)
	if abi >= 3 {
		writeBits |= uint64(unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	}

	attr := landlockRulesetAttrV1{HandledAccessFS: readBits | writeBits}
	fd, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		t.Fatalf("landlock_create_ruleset: %v", errno)
	}
	rulesetFD := int(fd)
	defer unix.Close(rulesetFD)

	dir := t.TempDir()
	regFile := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(regFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Unix domain socket exercises !isDir without directory or TRUNCATE bits.
	sockPath := filepath.Join(dir, "test.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	for _, tc := range []struct {
		name   string
		path   string
		access uint64
	}{
		{"missing path skipped", filepath.Join(dir, "nope"), readBits},
		{"directory", dir, readBits | writeBits},
		{"regular file", regFile, readBits | writeBits},
		{"char device /dev/null", "/dev/null", readBits | writeBits},
		{"unix socket", sockPath, readBits | writeBits},
	} {
		if err := addPathRule(rulesetFD, tc.path, tc.access); err != nil {
			t.Errorf("addPathRule(%s): %v", tc.name, err)
		}
	}
}

func TestApplyLandlockSubprocessConfinement(t *testing.T) {
	if LandlockABIVersion() == 0 {
		t.Skip("Landlock unavailable on running kernel")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rwDir := t.TempDir()
	forbiddenDir := t.TempDir()

	cmd := exec.Command(exe, "__test-landlock", rwDir, forbiddenDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess Landlock probe failed: %v\n%s", err, out)
	}
}

// runLandlockProbe runs in a dedicated child process via TestMain so calling
// ApplyLandlock does not permanently restrict the Go test runner process.
func runLandlockProbe(rwDir, forbiddenDir string) error {
	ro := []string{"/proc", "/dev", "/usr", "/lib", "/lib64", "/bin"}
	rw := []string{rwDir, "/dev/null"}
	if err := ApplyLandlock(ro, rw); err != nil {
		return fmt.Errorf("ApplyLandlock: %w", err)
	}

	if err := os.WriteFile(filepath.Join(rwDir, "ok.txt"), []byte("ok"), 0o600); err != nil {
		return fmt.Errorf("write inside rwDir failed: %w", err)
	}
	f, err := os.OpenFile("/dev/null", os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/null O_TRUNC failed: %w", err)
	}
	_ = f.Close()

	blocked := filepath.Join(forbiddenDir, "pwn.txt")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err == nil {
		return fmt.Errorf("write outside rwPaths unexpectedly succeeded: %s", blocked)
	}
	return nil
}
