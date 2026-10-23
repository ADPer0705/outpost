//go:build linux

package sandbox

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// execPolicy is the only data passed to the sandbox helper through the policy
// file. Environment values, credentials and command arguments are deliberately
// excluded: credentials are inherited only through the sanitized environment.
type execPolicy struct {
	Version   int          `json:"version"`
	Name      string       `json:"name"`
	Network   string       `json:"network"`
	ReadOnly  []string     `json:"readOnly,omitempty"`
	ReadWrite []string     `json:"readWrite,omitempty"`
	Limits    policyLimits `json:"limits"`
}

type policyLimits struct {
	CPUSeconds int64 `json:"cpuSeconds,omitempty"`
	FileSizeMB int64 `json:"fileSizeMB,omitempty"`
	OpenFiles  int64 `json:"openFiles,omitempty"`
	MemoryMB   int64 `json:"memoryMB,omitempty"`
	Processes  int64 `json:"processes,omitempty"`
}

func helperMainPlatform(args []string) int {
	switch args[0] {
	case HelperExec:
		return runExecHelper(args[1:])
	case HelperProbe:
		return runProbeHelper()
	default:
		fmt.Fprintln(os.Stderr, "outpost sandbox: unknown helper")
		return 126
	}
}

func runExecHelper(args []string) int {
	if len(args) < 3 || args[1] != "--" {
		fmt.Fprintln(os.Stderr, "outpost sandbox: invalid exec helper arguments")
		return 126
	}
	policyPath := args[0]
	command := args[2:]
	if command[0] == "" {
		fmt.Fprintln(os.Stderr, "outpost sandbox: empty command")
		return 126
	}
	policy, err := readExecPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "outpost sandbox: %v\n", err)
		return 126
	}
	if err := prepareSandbox(policy.Network, policy.Limits, policyRules(policy)); err != nil {
		fmt.Fprintf(os.Stderr, "outpost sandbox: %v\n", err)
		return 126
	}
	if err := unix.Exec(command[0], command, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "outpost sandbox: exec %s: %v\n", command[0], err)
		return 127
	}
	return 0
}

func runProbeHelper() int {
	rules := []pathRule{
		{Path: "/tmp", Write: true},
		{Path: "/proc"},
		{Path: "/dev", Write: true},
		{Path: "/usr"},
		{Path: "/bin"},
		{Path: "/sbin"},
		{Path: "/lib"},
		{Path: "/lib64"},
		{Path: "/etc"},
	}
	if err := prepareSandbox("none", policyLimits{OpenFiles: 4096}, rules); err != nil {
		fmt.Fprintf(os.Stderr, "outpost sandbox probe: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, "outpost sandbox probe: ok")
	return 0
}

func readExecPolicy(path string) (execPolicy, error) {
	var policy execPolicy
	data, err := os.ReadFile(path)
	if err != nil {
		return policy, fmt.Errorf("reading policy: %w", err)
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return policy, fmt.Errorf("parsing policy: %w", err)
	}
	if policy.Version != 1 {
		return policy, fmt.Errorf("unsupported policy version %d", policy.Version)
	}
	if policy.Network != "none" && policy.Network != "host" {
		return policy, fmt.Errorf("invalid network policy %q", policy.Network)
	}
	if policy.Limits.CPUSeconds < 0 || policy.Limits.FileSizeMB < 0 ||
		policy.Limits.OpenFiles < 0 || policy.Limits.MemoryMB < 0 || policy.Limits.Processes < 0 {
		return policy, fmt.Errorf("invalid negative resource limit")
	}
	return policy, nil
}

func policyRules(policy execPolicy) []pathRule {
	rules := make([]pathRule, 0, len(policy.ReadOnly)+len(policy.ReadWrite))
	for _, path := range policy.ReadOnly {
		rules = append(rules, pathRule{Path: path})
	}
	for _, path := range policy.ReadWrite {
		rules = append(rules, pathRule{Path: path, Write: true})
	}
	return rules
}

func prepareSandbox(network string, limits policyLimits, rules []pathRule) error {
	// Landlock and seccomp apply per thread. Pin this goroutine so the same
	// thread both installs the restrictions and performs execve.
	runtime.LockOSThread()
	if err := verifySandbox(network, false); err != nil {
		return err
	}
	if err := applyLimits(limits); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE): %w", err)
	}
	if err := applyLandlock(rules); err != nil {
		return err
	}
	if err := installSeccomp(); err != nil {
		return err
	}
	if err := verifySandbox(network, true); err != nil {
		return err
	}
	return nil
}

func verifySandbox(network string, afterSeccomp bool) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("refusing to run as root inside the sandbox")
	}
	if os.Getppid() != 1 {
		return fmt.Errorf("not running under a private PID namespace (parent pid %d)", os.Getppid())
	}
	status, err := procStatus()
	if err != nil {
		return err
	}
	if status["NoNewPrivs"] != "1" {
		return fmt.Errorf("no_new_privs is not set")
	}
	if caps, ok := status["CapEff"]; !ok {
		return fmt.Errorf("cannot read CapEff")
	} else if value, err := strconv.ParseUint(caps, 16, 64); err != nil || value != 0 {
		return fmt.Errorf("sandbox retains capabilities (%s)", caps)
	}
	if afterSeccomp {
		seccomp := status["Seccomp"]
		if seccomp != "2" {
			return fmt.Errorf("seccomp filter is not active (status %q)", seccomp)
		}
	}
	if network == "none" {
		interfaces, err := net.Interfaces()
		if err != nil {
			return fmt.Errorf("listing network interfaces: %w", err)
		}
		for _, iface := range interfaces {
			if iface.Name != "lo" {
				return fmt.Errorf("network namespace is not private (interface %s)", iface.Name)
			}
		}
	}
	if _, err := os.Stat("/proc/1"); err != nil {
		return fmt.Errorf("private procfs is not available: %w", err)
	}
	return nil
}

func procStatus() (map[string]string, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil, fmt.Errorf("reading /proc/self/status: %w", err)
	}
	status := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		status[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return status, nil
}
