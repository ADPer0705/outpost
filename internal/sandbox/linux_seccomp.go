//go:build linux

package sandbox

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ============================================================================
// Seccomp
// ============================================================================

type seccompRule struct {
	Number uintptr
	Action uint32
}

const (
	seccompErrnoEPERM  = uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	seccompErrnoENOSYS = uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS))
)

// installSeccomp installs a deny-list filter on the current (locked) thread.
// The filter is inherited across exec and blocks namespace, mount, tracing,
// kernel-module, keyring and other administrative operations that a proxy
// server has no legitimate reason to perform.
func installSeccomp() error {
	if seccompArch() == 0 {
		return fmt.Errorf("seccomp: unsupported Linux architecture")
	}
	rules := seccompDenyRules()
	filters := make([]unix.SockFilter, 0, 8+2*len(rules))
	add := func(code uint16, jt, jf uint8, k uint32) {
		filters = append(filters, unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k})
	}
	ld := uint16(unix.BPF_LD | unix.BPF_W | unix.BPF_ABS)
	jeq := uint16(unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K)
	jset := uint16(unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K)
	ret := uint16(unix.BPF_RET | unix.BPF_K)

	add(ld, 0, 0, 4) // seccomp_data.arch
	add(jeq, 1, 0, seccompArch())
	add(ret, 0, 0, unix.SECCOMP_RET_KILL_PROCESS)
	add(ld, 0, 0, 0) // seccomp_data.nr
	if seccompArch() == unix.AUDIT_ARCH_X86_64 {
		// x32 syscalls carry __X32_SYSCALL_BIT. Deny them outright so they
		// cannot bypass the 64-bit syscall numbers checked below.
		add(jset, 0, 1, 0x40000000)
		add(ret, 0, 0, seccompErrnoEPERM)
	}
	add(jeq, 0, 3, uint32(unix.SYS_CLONE))
	add(ld, 0, 0, 16) // seccomp_data.args[0]
	add(jset, 0, 1, uint32(unix.CLONE_NEWUSER|
		unix.CLONE_NEWNS|
		unix.CLONE_NEWNET|
		unix.CLONE_NEWPID|
		unix.CLONE_NEWIPC|
		unix.CLONE_NEWUTS|
		unix.CLONE_NEWCGROUP|
		unix.CLONE_NEWTIME))
	add(ret, 0, 0, seccompErrnoEPERM)
	for _, rule := range rules {
		add(jeq, 0, 1, uint32(rule.Number))
		add(ret, 0, 0, rule.Action)
	}
	add(ret, 0, 0, unix.SECCOMP_RET_ALLOW)

	program := unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER,
		uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_SECCOMP): %w", err)
	}
	// Keep the BPF program reachable until the kernel has copied it in prctl.
	runtime.KeepAlive(filters)
	return nil
}
