//go:build linux && (amd64 || arm64)

package sandbox

import "golang.org/x/sys/unix"

// ============================================================================
// Deny list
// ============================================================================

// seccompDenyRules lists administrative syscalls that are not needed by a
// stdio MCP server. clone3 returns ENOSYS so libc falls back to clone, whose
// namespace flags are checked separately.
func seccompDenyRules() []seccompRule {
	return []seccompRule{
		{unix.SYS_MOUNT, seccompErrnoEPERM},
		{unix.SYS_UMOUNT2, seccompErrnoEPERM},
		{unix.SYS_PIVOT_ROOT, seccompErrnoEPERM},
		{unix.SYS_CHROOT, seccompErrnoEPERM},
		{unix.SYS_SETNS, seccompErrnoEPERM},
		{unix.SYS_UNSHARE, seccompErrnoEPERM},
		{unix.SYS_OPEN_TREE, seccompErrnoEPERM},
		{unix.SYS_MOVE_MOUNT, seccompErrnoEPERM},
		{unix.SYS_FSOPEN, seccompErrnoEPERM},
		{unix.SYS_FSCONFIG, seccompErrnoEPERM},
		{unix.SYS_FSMOUNT, seccompErrnoEPERM},
		{unix.SYS_FSPICK, seccompErrnoEPERM},
		{unix.SYS_MOUNT_SETATTR, seccompErrnoEPERM},
		{unix.SYS_PTRACE, seccompErrnoEPERM},
		{unix.SYS_PROCESS_VM_READV, seccompErrnoEPERM},
		{unix.SYS_PROCESS_VM_WRITEV, seccompErrnoEPERM},
		{unix.SYS_KCMP, seccompErrnoEPERM},
		{unix.SYS_PIDFD_GETFD, seccompErrnoEPERM},
		{unix.SYS_BPF, seccompErrnoEPERM},
		{unix.SYS_PERF_EVENT_OPEN, seccompErrnoEPERM},
		{unix.SYS_USERFAULTFD, seccompErrnoEPERM},
		{unix.SYS_IO_URING_SETUP, seccompErrnoEPERM},
		{unix.SYS_ADD_KEY, seccompErrnoEPERM},
		{unix.SYS_REQUEST_KEY, seccompErrnoEPERM},
		{unix.SYS_KEYCTL, seccompErrnoEPERM},
		{unix.SYS_INIT_MODULE, seccompErrnoEPERM},
		{unix.SYS_FINIT_MODULE, seccompErrnoEPERM},
		{unix.SYS_DELETE_MODULE, seccompErrnoEPERM},
		{unix.SYS_KEXEC_LOAD, seccompErrnoEPERM},
		{unix.SYS_KEXEC_FILE_LOAD, seccompErrnoEPERM},
		{unix.SYS_SWAPON, seccompErrnoEPERM},
		{unix.SYS_SWAPOFF, seccompErrnoEPERM},
		{unix.SYS_REBOOT, seccompErrnoEPERM},
		{unix.SYS_SETTIMEOFDAY, seccompErrnoEPERM},
		{unix.SYS_CLOCK_SETTIME, seccompErrnoEPERM},
		{unix.SYS_ADJTIMEX, seccompErrnoEPERM},
		{unix.SYS_SETHOSTNAME, seccompErrnoEPERM},
		{unix.SYS_SETDOMAINNAME, seccompErrnoEPERM},
		{unix.SYS_OPEN_BY_HANDLE_AT, seccompErrnoEPERM},
		{unix.SYS_SYSLOG, seccompErrnoEPERM},
		{unix.SYS_FANOTIFY_INIT, seccompErrnoEPERM},
		{unix.SYS_CLONE3, seccompErrnoENOSYS},
	}
}
