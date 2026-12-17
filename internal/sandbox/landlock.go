//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// =============================================================================
// Types & kernel ABI probe
// =============================================================================

// landlockRulesetAttrV1 mirrors `struct landlock_ruleset_attr` (ABI v1+).
type landlockRulesetAttrV1 struct {
	HandledAccessFS uint64
}

// LandlockABIVersion probes the running Linux kernel's Landlock ABI version
// (`LANDLOCK_CREATE_RULESET_VERSION`), returning 0 when Landlock is disabled
// or unsupported.
//
// Called by [Manager.PrepareCommand] to decide whether to pass `--landlock` to
// [RunShim], by [ApplyLandlock], and by `internal/cli` (`outpost doctor`).
func LandlockABIVersion() int {
	v, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		unix.LANDLOCK_CREATE_RULESET_VERSION,
	)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// =============================================================================
// Ruleset application
// =============================================================================

// ApplyLandlock restricts the current process across all OS threads so
// read/execute filesystem access is confined to roPaths and read/write/create/
// remove (plus cross-directory rename/link control on ABI >= 2 and truncate on
// ABI >= 3) access is confined to rwPaths.
//
// Called by [RunShim] inside `bwrap` before executing the target MCP upstream.
// Returns `nil` when [LandlockABIVersion] is 0; non-existent paths in roPaths
// or rwPaths are skipped rather than failing ruleset creation.
func ApplyLandlock(roPaths, rwPaths []string) error {
	abi := LandlockABIVersion()
	if abi == 0 {
		return nil
	}

	readBits := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR)

	writeBits := uint64(unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)

	if abi >= 2 {
		writeBits |= uint64(unix.LANDLOCK_ACCESS_FS_REFER)
	}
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
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFD := int(fd)
	defer unix.Close(rulesetFD)

	for _, p := range roPaths {
		if err := addPathRule(rulesetFD, p, readBits); err != nil {
			return fmt.Errorf("landlock ro rule %q: %w", p, err)
		}
	}
	for _, p := range rwPaths {
		if err := addPathRule(rulesetFD, p, readBits|writeBits); err != nil {
			return fmt.Errorf("landlock rw rule %q: %w", p, err)
		}
	}

	if err := setNoNewPrivsAllThreads(); err != nil {
		return err
	}
	return restrictSelfAllThreads(rulesetFD)
}

// =============================================================================
// Path & thread helpers
// =============================================================================

// setNoNewPrivsAllThreads enables `PR_SET_NO_NEW_PRIVS` across OS threads.
func setNoNewPrivsAllThreads() error {
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err == nil && nnp == 1 {
		return nil
	}
	_, _, errno := syscall.AllThreadsSyscall6(
		unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0,
	)
	if errno == 0 {
		return nil
	}
	if errno != unix.EOPNOTSUPP && errno != unix.ENOTSUP {
		return fmt.Errorf("prctl PR_SET_NO_NEW_PRIVS: %w", errno)
	}
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl PR_SET_NO_NEW_PRIVS: %w", err)
	}
	return nil
}

// restrictSelfAllThreads enforces rulesetFD across all process OS threads.
func restrictSelfAllThreads(rulesetFD int) error {
	_, _, errno := syscall.AllThreadsSyscall(
		unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0,
	)
	if errno == 0 {
		return nil
	}
	if errno != unix.EOPNOTSUPP && errno != unix.ENOTSUP {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	runtime.LockOSThread()
	_, _, err2 := unix.Syscall(
		unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0,
	)
	if err2 != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", err2)
	}
	return nil
}

// addPathRule attaches a Landlock path rule for path if it exists, masking
// directory-only and unsupported access bits on non-directory paths.
func addPathRule(rulesetFD int, path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR
	if !isDir {
		// Non-directories cannot receive READ_DIR or MAKE_*/REMOVE_* bits.
		fileMask := uint64(
			unix.LANDLOCK_ACCESS_FS_READ_FILE |
				unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
				unix.LANDLOCK_ACCESS_FS_EXECUTE |
				unix.LANDLOCK_ACCESS_FS_TRUNCATE,
		)
		access &= fileMask
	}
	if access == 0 {
		return nil
	}

	rule := unix.LandlockPathBeneathAttr{
		Allowed_access: access,
		Parent_fd:      int32(fd),
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFD),
		unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&rule)),
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
