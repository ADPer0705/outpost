//go:build linux && !amd64 && !arm64

package sandbox

// Unsupported architectures must fail closed rather than install a filter
// with the wrong audit architecture.
func seccompArch() uint32 { return 0 }

func seccompDenyRules() []seccompRule { return nil }
