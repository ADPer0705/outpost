//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"io"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func evalSeccompBPF(t *testing.T, prog []byte, arch, nr uint32, arg0 uint64) uint32 {
	t.Helper()
	insns := make([]unix.SockFilter, len(prog)/8)
	if err := binary.Read(bytes.NewReader(prog), binary.LittleEndian, insns); err != nil {
		t.Fatalf("decode BPF: %v", err)
	}

	var acc uint32
	pc := 0
	for range 1024 {
		if pc < 0 || pc >= len(insns) {
			t.Fatalf("BPF pc out of bounds: %d", pc)
		}
		in := insns[pc]
		switch in.Code {
		case bpfLD | bpfW | bpfABS:
			switch in.K {
			case 0:
				acc = nr
			case 4:
				acc = arch
			case 16:
				acc = uint32(arg0)
			default:
				t.Fatalf("unexpected seccomp_data offset %d", in.K)
			}
			pc++
		case bpfJMP | bpfJEQ | bpfK:
			if acc == in.K {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfJMP | bpfJGE | bpfK:
			if acc >= in.K {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfRET | bpfK:
			return in.K
		default:
			t.Fatalf("unsupported BPF opcode %#x at pc=%d", in.Code, pc)
		}
	}
	t.Fatal("BPF evaluator exceeded step limit")
	return 0
}

func TestBuildSeccompBPF_EvaluatorPipeAndMultiArch(t *testing.T) {
	prog, err := BuildSeccompBPF()
	if err != nil {
		t.Fatalf("BuildSeccompBPF: %v", err)
	}
	arch, err := expectedAuditArch()
	if err != nil {
		t.Fatalf("expectedAuditArch: %v", err)
	}

	got := evalSeccompBPF(t, prog, 0xdeadbeef, uint32(unix.SYS_READ), 0)
	if got != seccompRetKillProcess {
		t.Fatalf("wrong arch = %#x, want KILL_PROCESS (%#x)", got, seccompRetKillProcess)
	}

	wantEPERM := uint32(seccompRetErrno | uint32(unix.EPERM))
	for _, nr := range blockedSyscallNumbers() {
		if got := evalSeccompBPF(t, prog, arch, nr, 0); got != wantEPERM {
			t.Fatalf("blocked syscall %d = %#x, want EPERM (%#x)", nr, got, wantEPERM)
		}
	}

	socketChecks := []struct {
		arg0 uint64
		want uint32
	}{
		{unix.AF_PACKET, wantEPERM},
		{unix.AF_INET, seccompRetAllow},
		{unix.AF_UNIX, seccompRetAllow},
	}
	for _, tc := range socketChecks {
		got := evalSeccompBPF(t, prog, arch, uint32(unix.SYS_SOCKET), tc.arg0)
		if got != tc.want {
			t.Fatalf("socket(%d) = %#x, want %#x", tc.arg0, got, tc.want)
		}
	}
	if got := evalSeccompBPF(t, prog, arch, uint32(unix.SYS_READ), 0); got != seccompRetAllow {
		t.Fatalf("SYS_READ = %#x, want ALLOW (%#x)", got, seccompRetAllow)
	}

	// Verify both amd64 (with x32 ABI kill) and arm64 filter generation.
	x64Prog, err := buildSeccompBPFForArch(auditArchX86_64, blockedSyscallNumbers())
	if err != nil {
		t.Fatalf("buildSeccompBPFForArch(amd64): %v", err)
	}
	x32Nr := uint32(unix.SYS_PTRACE) | x32SyscallBit
	if got := evalSeccompBPF(t, x64Prog, auditArchX86_64, x32Nr, 0); got != seccompRetKillProcess {
		t.Fatalf("x32 syscall = %#x, want KILL_PROCESS", got)
	}
	arm64Prog, err := buildSeccompBPFForArch(auditArchAarch64, blockedSyscallNumbers())
	if err != nil {
		t.Fatalf("buildSeccompBPFForArch(arm64): %v", err)
	}
	arm64Got := evalSeccompBPF(t, arm64Prog, auditArchAarch64, uint32(unix.SYS_PTRACE), 0)
	if arm64Got != wantEPERM {
		t.Fatalf("arm64 ptrace = %#x, want EPERM", got)
	}

	// Overflow (> 255) jump offset must fail cleanly.
	tooMany := make([]uint32, 300)
	if _, err := buildSeccompBPFForArch(arch, tooMany); err == nil {
		t.Fatal("expected jump offset overflow error for 300 blocked syscalls")
	}

	pipeFile, err := NewSeccompPipe()
	if err != nil {
		t.Fatalf("NewSeccompPipe: %v", err)
	}
	defer pipeFile.Close()
	pipeBytes, err := io.ReadAll(pipeFile)
	if err != nil {
		t.Fatalf("ReadAll pipeFile: %v", err)
	}
	if !bytes.Equal(pipeBytes, prog) {
		t.Fatalf("pipe (%d B) != BPF (%d B) on %s", len(pipeBytes), len(prog), runtime.GOARCH)
	}
}
