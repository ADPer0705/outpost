//go:build linux && arm64

package sandbox

import "golang.org/x/sys/unix"

func seccompArch() uint32 { return unix.AUDIT_ARCH_AARCH64 }
