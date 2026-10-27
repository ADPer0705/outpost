//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ============================================================================
// Filesystem rules
// ============================================================================

// pathRule is a Landlock hierarchy grant. Write implies the full set of
// filesystem mutation rights; read-only grants still allow execute.
type pathRule struct {
	Path  string
	Write bool
}

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

// landlockABI returns the Landlock ABI supported by the running kernel, or 0
// when Landlock is unavailable.
func landlockABI() int {
	r, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION, 0, 0, 0)
	if errno != 0 {
		return 0
	}
	return int(r)
}

// applyLandlock restricts the calling thread (and the process it will exec)
// to the supplied filesystem hierarchy. It requires Landlock ABI 2 because that
// is the first version with the full rule set used here; older kernels rely on
// the Bubblewrap mount namespace. Failures once supported are returned so the
// helper can fail closed.
func applyLandlock(rules []pathRule) error {
	abi := landlockABI()
	if abi < 2 {
		return nil
	}
	handled := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_REFER)
	if abi >= 3 {
		handled |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	attr := landlockRulesetAttr{HandledAccessFS: handled}
	fd, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer unix.Close(int(fd))

	merged := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if rule.Path == "" {
			continue
		}
		merged[rule.Path] = merged[rule.Path] || rule.Write
	}
	for path, write := range merged {
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("landlock stat %s: %w", path, err)
		}
		allowed := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE)
		if info.IsDir() {
			allowed |= unix.LANDLOCK_ACCESS_FS_READ_DIR
			if write {
				allowed |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
					unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
					unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
					unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
					unix.LANDLOCK_ACCESS_FS_MAKE_REG |
					unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
					unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
					unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
					unix.LANDLOCK_ACCESS_FS_REFER
				if abi >= 3 {
					allowed |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
				}
			}
		} else if write {
			allowed |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE
			if abi >= 3 {
				allowed |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
			}
		}
		parent, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("landlock open %s: %w", path, err)
		}
		ruleAttr := struct {
			AllowedAccess uint64
			ParentFD      int32
		}{AllowedAccess: allowed, ParentFD: int32(parent)}
		_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd,
			unix.LANDLOCK_RULE_PATH_BENEATH,
			uintptr(unsafe.Pointer(&ruleAttr)), 0, 0, 0)
		unix.Close(parent)
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule %s: %w", path, errno)
		}
	}
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}
