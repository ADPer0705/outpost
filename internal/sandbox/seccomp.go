//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// =============================================================================
// BPF constants & architecture lookup
// =============================================================================

// Classic BPF opcodes, seccomp return actions, and ABI constants.
const (
	bpfLD  = 0x00
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJMP = 0x05
	bpfJEQ = 0x10
	bpfJGE = 0x30
	bpfK   = 0x00
	bpfRET = 0x06

	seccompRetKillProcess = 0x80000000
	seccompRetErrno       = 0x00050000
	seccompRetAllow       = 0x7fff0000

	auditArchX86_64  = 0xc000003e
	auditArchAarch64 = 0xc00000b7
	x32SyscallBit    = 0x40000000
)

// expectedAuditArch maps runtime.GOARCH to the kernel `AUDIT_ARCH_*` constant.
func expectedAuditArch() (uint32, error) {
	switch runtime.GOARCH {
	case "amd64":
		return auditArchX86_64, nil
	case "arm64":
		return auditArchAarch64, nil
	default:
		return 0, fmt.Errorf("unsupported seccomp architecture %q", runtime.GOARCH)
	}
}

// blockedSyscallNumbers lists kernel/escape syscalls denied with `EPERM`.
func blockedSyscallNumbers() []uint32 {
	return []uint32{
		unix.SYS_PTRACE,
		unix.SYS_PROCESS_VM_READV,
		unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_MOUNT,
		unix.SYS_UMOUNT2,
		unix.SYS_PIVOT_ROOT,
		unix.SYS_BPF,
		unix.SYS_USERFAULTFD,
		unix.SYS_KEXEC_LOAD,
		unix.SYS_KEXEC_FILE_LOAD,
		unix.SYS_PERF_EVENT_OPEN,
		unix.SYS_KEYCTL,
		unix.SYS_ADD_KEY,
		unix.SYS_REQUEST_KEY,
		unix.SYS_INIT_MODULE,
		unix.SYS_FINIT_MODULE,
		unix.SYS_DELETE_MODULE,
		unix.SYS_IO_URING_SETUP,
		unix.SYS_IO_URING_ENTER,
		unix.SYS_IO_URING_REGISTER,
	}
}

// =============================================================================
// Filter compiler & pipe
// =============================================================================

// BuildSeccompBPF compiles a little-endian classic BPF (`sock_filter`) seccomp
// program for the current Linux architecture (`amd64` or `arm64`).
//
// Called by [NewSeccompPipe] and unit tests. The filter kills processes with a
// mismatched `AUDIT_ARCH` or x32 ABI syscall numbers (`nr >= 0x40000000` on
// `amd64`) and returns `EPERM` for dangerous escape/kernel syscalls (`ptrace`,
// `process_vm_readv`/`writev`, `mount`, `umount2`, `pivot_root`, `bpf`,
// `userfaultfd`, `kexec_load`/`kexec_file_load`, `perf_event_open`, keyring
// syscalls, module loading/unloading, and `io_uring_*`) as well as
// `socket(AF_PACKET, ...)`.
func BuildSeccompBPF() ([]byte, error) {
	arch, err := expectedAuditArch()
	if err != nil {
		return nil, err
	}
	return buildSeccompBPFForArch(arch, blockedSyscallNumbers())
}

// buildSeccompBPFForArch compiles classic BPF rules for arch and blocked.
func buildSeccompBPFForArch(arch uint32, blocked []uint32) ([]byte, error) {
	retErrnoEPERM := uint32(seccompRetErrno | uint32(unix.EPERM))

	// Program layout:
	//   [0] LD arch (offset 4)
	//   [1] JEQ arch -> ok (jt=1, jf=0)
	//   [2] RET KILL_PROCESS
	//   [3] LD nr (offset 0)
	//   (amd64: [4] JGE x32SyscallBit -> [5] RET KILL_PROCESS, else baseIdx)
	//   [baseIdx .. baseIdx+N-1] JEQ blocked[i] -> EPERM return
	//   [baseIdx+N]   JEQ SYS_SOCKET -> check AF_PACKET, else ALLOW
	//   [baseIdx+N+1] RET ALLOW
	//   [baseIdx+N+2] LD arg0 (offset 16)
	//   [baseIdx+N+3] JEQ AF_PACKET -> EPERM, else ALLOW
	//   [baseIdx+N+4] RET ALLOW
	//   [baseIdx+N+5] RET EPERM
	var insns []unix.SockFilter
	stmt := func(code uint16, k uint32) unix.SockFilter {
		return unix.SockFilter{Code: code, K: k}
	}
	jump := func(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}

	insns = append(insns,
		stmt(bpfLD|bpfW|bpfABS, 4), // seccomp_data.arch
		jump(bpfJMP|bpfJEQ|bpfK, arch, 1, 0),
		stmt(bpfRET|bpfK, seccompRetKillProcess),
		stmt(bpfLD|bpfW|bpfABS, 0), // seccomp_data.nr
	)
	if arch == auditArchX86_64 {
		insns = append(insns,
			jump(bpfJMP|bpfJGE|bpfK, x32SyscallBit, 0, 1),
			stmt(bpfRET|bpfK, seccompRetKillProcess),
		)
	}

	baseIdx := len(insns)
	n := len(blocked)
	epermIdx := baseIdx + n + 5
	for i, sysNr := range blocked {
		curIdx := baseIdx + i
		delta := epermIdx - curIdx - 1
		if delta < 0 || delta > 255 {
			return nil, fmt.Errorf("seccomp bpf jump offset out of range: %d", delta)
		}
		insns = append(insns, jump(bpfJMP|bpfJEQ|bpfK, sysNr, uint8(delta), 0))
	}

	// Check SYS_SOCKET arg0 == AF_PACKET.
	insns = append(insns,
		jump(bpfJMP|bpfJEQ|bpfK, uint32(unix.SYS_SOCKET), 1, 0),
		stmt(bpfRET|bpfK, seccompRetAllow),
		stmt(bpfLD|bpfW|bpfABS, 16), // seccomp_data.args[0]
		jump(bpfJMP|bpfJEQ|bpfK, uint32(unix.AF_PACKET), 1, 0),
		stmt(bpfRET|bpfK, seccompRetAllow),
		stmt(bpfRET|bpfK, retErrnoEPERM),
	)

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, insns); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// NewSeccompPipe compiles [BuildSeccompBPF], writes the bytecode into an OS
// pipe, closes the write end, and returns the read-end `*os.File` ready to be
// passed to `bwrap` via `cmd.ExtraFiles` (`--seccomp <fd>`).
//
// Called by [Manager.PrepareCommand] when `Sandbox.Seccomp` defaults to true.
func NewSeccompPipe() (*os.File, error) {
	bpfBytes, err := BuildSeccompBPF()
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(bpfBytes); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	_ = w.Close()
	return r, nil
}
