package staticaudit

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityWarn     Severity = "WARN"
)

type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Target   string   `json:"target"`
	Message  string   `json:"message"`
}

var (
	secretKeyHints = []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "AUTH", "PAT", "CREDENTIAL", "API_KEY"}
	shellExecBins  = map[string]struct{}{
		"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "fish": {},
		"python": {}, "python3": {}, "node": {}, "ruby": {}, "perl": {}, "pwsh": {},
	}
	sensitiveBindPrefixes = []string{"/", "/etc", "/usr", "/var", "/bin", "/lib", "/lib64", "/sbin"}
)

// AuditConfig inspects Outpost's configuration before spawning any upstream
// servers and returns prioritized security findings.
func AuditConfig(cfg *config.Config) []Finding {
	if cfg == nil {
		return nil
	}
	var findings []Finding

	// 1. Check ingress listener binding
	if host, _, err := net.SplitHostPort(cfg.Server.Listen); err == nil {
		if host != "127.0.0.1" && host != "localhost" && host != "::1" && len(cfg.Server.AllowedHosts) == 0 {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     "NON_LOOPBACK_INGRESS",
				Target:   "server.listen",
				Message:  fmt.Sprintf("listener %q is not loopback-bound and has no allowed_hosts configured", cfg.Server.Listen),
			})
		}
	}

	// 2. Check upstreams in deterministic order
	names := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		u := cfg.Upstreams[name]
		findings = append(findings, auditMapSecrets("upstreams."+name+".env", u.Env)...)
		findings = append(findings, auditMapSecrets("upstreams."+name+".headers", u.Headers)...)

		if u.Transport == "stdio" {
			if !u.Sandbox.Enabled {
				findings = append(findings, Finding{
					Severity: SeverityCritical,
					Code:     "UNSANDBOXED_STDIO",
					Target:   "upstreams." + name,
					Message:  "stdio upstream runs without bwrap sandbox isolation (sandbox.enabled: false)",
				})
			}

			if isShellOrInterpreter(u.Command, u.Args) {
				if !u.Sandbox.Enabled || (u.Sandbox.Network && len(u.Sandbox.AllowedDomains) == 0) {
					findings = append(findings, Finding{
						Severity: SeverityCritical,
						Code:     "TOXIC_EXEC_NETWORK_COMBO",
						Target:   "upstreams." + name,
						Message:  fmt.Sprintf("shell/interpreter command %q combined with unrestricted network access", u.Command),
					})
				}
			}

			for _, rw := range u.Sandbox.RWBinds {
				if isBroadOrSensitivePath(rw) {
					findings = append(findings, Finding{
						Severity: SeverityCritical,
						Code:     "BROAD_RW_BIND",
						Target:   "upstreams." + name + ".sandbox.rw_binds",
						Message:  fmt.Sprintf("read-write bind %q exposes critical host or credential paths", rw),
					})
				}
			}
		}
	}

	// 3. Check policies
	pNames := make([]string, 0, len(cfg.Policies))
	for p := range cfg.Policies {
		pNames = append(pNames, p)
	}
	sort.Strings(pNames)
	for _, pName := range pNames {
		prof := cfg.Policies[pName]
		if strings.EqualFold(prof.Default, "allow") {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     "DEFAULT_ALLOW_POLICY",
				Target:   "policies." + pName,
				Message:  "policy profile uses fail-open default: \"allow\"",
			})
		}
	}

	if !config.BoolVal(cfg.Security.AuditSign.Enabled, true) {
		findings = append(findings, Finding{
			Severity: SeverityWarn,
			Code:     "UNSIGNED_AUDIT_LOG",
			Target:   "security.audit_sign.enabled",
			Message:  "Ed25519 audit log signing is disabled",
		})
	}

	return findings
}

// AuditMCPJSON scans an external Claude/Cursor/OpenCode mcp.json file for
// plaintext secrets and toxic shell+network server configurations.
func AuditMCPJSON(path string) ([]Finding, error) {
	data, err := os.ReadFile(config.ExpandPath(path))
	if err != nil {
		return nil, err
	}
	var doc struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
			Headers map[string]string `json:"headers"`
			URL     string            `json:"url"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse mcp.json: %w", err)
	}

	var findings []Finding
	names := make([]string, 0, len(doc.MCPServers))
	for n := range doc.MCPServers {
		names = append(names, n)
	}
	sort.Strings(names)

	for _, name := range names {
		srv := doc.MCPServers[name]
		findings = append(findings, auditMapSecrets("mcpServers."+name+".env", srv.Env)...)
		findings = append(findings, auditMapSecrets("mcpServers."+name+".headers", srv.Headers)...)
		if srv.Command != "" {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     "UNPROXIED_MCP_STDIO",
				Target:   "mcpServers." + name,
				Message:  fmt.Sprintf("direct stdio server %q runs outside Outpost sandbox/policy firewall", srv.Command),
			})
		}
	}
	return findings, nil
}

// HasCritical reports whether any finding has CRITICAL severity.
func HasCritical(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityCritical {
			return true
		}
	}
	return false
}

func auditMapSecrets(target string, m map[string]string) []Finding {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []Finding
	for _, k := range keys {
		val := strings.TrimSpace(m[k])
		if val == "" || strings.Contains(val, secrets.SecretPrefix) {
			continue
		}
		if looksLikePlaintextSecret(k, val) {
			out = append(out, Finding{
				Severity: SeverityCritical,
				Code:     "PLAINTEXT_SECRET",
				Target:   target + "." + k,
				Message:  fmt.Sprintf("plaintext credential in %s.%s (use secret://<name> vault reference)", target, k),
			})
		}
	}
	return out
}

func looksLikePlaintextSecret(key, val string) bool {
	upperKey := strings.ToUpper(key)
	for _, hint := range secretKeyHints {
		if strings.Contains(upperKey, hint) {
			return true
		}
	}
	for _, prefix := range []string{"ghp_", "github_pat_", "sk-", "AKIA", "xoxb-", "xoxp-", "AIza", "Bearer "} {
		if strings.HasPrefix(val, prefix) {
			return true
		}
	}
	return len(val) >= 20 && shannonEntropy(val) > 4.2
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func isShellOrInterpreter(cmd string, args []string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	if _, ok := shellExecBins[base]; ok {
		return true
	}
	for _, a := range args {
		if a == "-c" || a == "-e" || a == "--eval" {
			return true
		}
	}
	return false
}

func isBroadOrSensitivePath(raw string) bool {
	expanded := filepath.Clean(config.ExpandPath(raw))
	home, _ := os.UserHomeDir()
	for _, p := range sensitiveBindPrefixes {
		if expanded == p {
			return true
		}
	}
	if home != "" {
		if expanded == home {
			return true
		}
		for _, sub := range []string{".ssh", ".gnupg", ".aws", ".kube", ".config"} {
			sens := filepath.Join(home, sub)
			if expanded == sens || strings.HasPrefix(expanded, sens+string(os.PathSeparator)) {
				return true
			}
		}
	}
	return false
}
