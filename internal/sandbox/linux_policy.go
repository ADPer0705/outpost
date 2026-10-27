package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ============================================================================
// Helper policy file
// ============================================================================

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

// writeExecPolicy serializes policy into a private temporary directory that is
// bind-mounted read-only into the sandbox. The returned cleanup removes it.
func writeExecPolicy(policy execPolicy) (string, func(), error) {
	policyDir, err := os.MkdirTemp("", "outpost-sandbox-")
	if err != nil {
		return "", nil, fmt.Errorf("creating policy directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(policyDir) }
	if err := os.Chmod(policyDir, 0o700); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("securing policy directory: %w", err)
	}
	data, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("serializing policy: %w", err)
	}
	policyPath := filepath.Join(policyDir, "policy.json")
	if err := os.WriteFile(policyPath, data, 0o600); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("writing policy: %w", err)
	}
	return policyPath, cleanup, nil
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
