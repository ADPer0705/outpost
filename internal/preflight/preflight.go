package preflight

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// Severity classifies the risk level of a preflight [Finding].
//
// Consumed by internal/daemon (where [SeverityCritical] aborts startup under
// `security.strict_audit_boot`) and internal/cli (`outpost preflight`, where
// `--strict` exits non-zero if [HasCritical] is true).
type Severity string

const (
	// SeverityCritical indicates a severe security misconfiguration that blocks
	// startup under `security.strict_audit_boot` and fails `--strict` CLI runs.
	SeverityCritical Severity = "CRITICAL"

	// SeverityHigh indicates an elevated-risk configuration (such as non-loopback
	// ingress without allowed_hosts, fail-open policy defaults, or unproxied stdio
	// servers in external mcp.json).
	SeverityHigh Severity = "HIGH"

	// SeverityWarn indicates a hardened feature is disabled (such as Ed25519
	// audit log signing).
	SeverityWarn Severity = "WARN"
)

// Finding describes a single static security issue reported by [CheckConfig] or
// [CheckMCPJSON].
//
// Serialized as JSON by `outpost preflight --json` and formatted into
// human-readable reports by internal/cli and internal/daemon boot error
// messages. `Target` identifies the dotted config/JSON path (e.g.
// `"upstreams.fs.env.GITHUB_TOKEN"`), and `Code` is a stable machine-readable
// identifier.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Target   string   `json:"target"`
	Message  string   `json:"message"`
}

var (
	// validSecretRefRe requires at least one valid secret name character after
	// secrets.SecretPrefix so bare "secret://" values are not treated as vaulted.
	validSecretRefRe = regexp.MustCompile(regexp.QuoteMeta(secrets.SecretPrefix) + `[A-Za-z0-9_.-]+`)

	// secretKeySubstrings are unambiguous case-insensitive key substrings
	// treated as probable credential variable/header names.
	secretKeySubstrings = []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTHORIZATION"}

	// secretKeyTokens are exact uppercase token matches (split on non-alphanumeric
	// separators) for shorter credential key hints, preventing false positives
	// such as PATH, GOPATH, KEYBOARD_LAYOUT, or AUTHOR.
	secretKeyTokens = map[string]struct{}{
		"PAT": {}, "KEY": {}, "AUTH": {}, "APIKEY": {},
		"ACCESSKEY": {}, "PRIVATEKEY": {}, "CLIENTSECRET": {}, "BEARER": {},
	}

	// shellExecBins lists executable basenames considered interactive shells,
	// script interpreters, or package-runner executors for TOXIC_EXEC_NETWORK_COMBO detection.
	shellExecBins = map[string]struct{}{
		"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "fish": {},
		"python": {}, "python3": {}, "node": {}, "ruby": {}, "perl": {}, "pwsh": {},
		"npx": {}, "uvx": {}, "bun": {}, "bunx": {}, "deno": {}, "pipx": {},
		"php": {}, "lua": {}, "tsx": {}, "ts-node": {},
	}

	// sensitiveSystemDirs lists top-level OS directories flagged (along with
	// any nested subpath) as BROAD_RW_BIND when mounted read-write into a stdio
	// sandbox.
	sensitiveSystemDirs = []string{
		"/etc", "/usr", "/var", "/bin", "/lib", "/lib64", "/sbin",
		"/root", "/proc", "/sys", "/dev",
	}

	// sensitiveHomeDirs lists user home subdirectories flagged (along with any
	// nested subpath) as BROAD_RW_BIND when mounted read-write.
	sensitiveHomeDirs = []string{".ssh", ".gnupg", ".aws", ".kube", ".config", ".local"}
)

// CheckConfig statically inspects cfg for insecure settings before any
// upstream servers are launched, returning findings in deterministic order.
//
// Used by internal/daemon (`New` when `cfg.Security.StrictAuditBoot` is true)
// and internal/cli (`outpost preflight`). Returns nil if cfg is nil.
//
// Emitted finding codes:
//   - `INVALID_UPSTREAM_NAME` ([SeverityCritical]): upstream key is empty/
//     whitespace-only or contains `"__"` (tool namespace separator).
//   - `NON_LOOPBACK_INGRESS` ([SeverityHigh]): `Server.Listen` parses via
//     `net.SplitHostPort` to a non-loopback host (anything other than
//     `"localhost"` or a loopback IP per `net.IP.IsLoopback`) with empty
//     `AllowedHosts`.
//   - `PLAINTEXT_SECRET` ([SeverityCritical]): `Upstream.Env`,
//     `Upstream.Headers`, or `Upstream.OAuth` (`ClientSecret`/`SubjectToken`)
//     contain plaintext credentials without a valid `secret://<name>` ref.
//   - `RESERVED_SECRET_REF` ([SeverityCritical]): `Upstream.Env`,
//     `Upstream.Headers`, or `Upstream.OAuth` (`ClientSecret`/`SubjectToken`)
//     reference an internal reserved `secret://__outpost_*` key.
//   - `UNSANDBOXED_STDIO` ([SeverityCritical]): `stdio` upstream has
//     `Sandbox.Enabled == false`.
//   - `TOXIC_EXEC_NETWORK_COMBO` ([SeverityCritical]): `stdio` upstream runs a
//     shell/interpreter command without sandbox isolation or with unrestricted
//     outbound network (`Sandbox.Network` without restrictive
//     `AllowedDomains`, rejecting blank/wildcard/catch-all entries).
//   - `BROAD_RW_BIND` ([SeverityCritical]): `stdio` upstream mounts `/`, `/home`,
//     `$HOME`, system directories (`/etc`, `/usr`, `/var`, `/bin`, `/lib`,
//     `/lib64`, `/sbin`, `/root`, `/proc`, `/sys`, `/dev`) or their subpaths,
//     sensitive home dotfiles (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.config`,
//     `.local`), or configured Outpost protected files read-write.
//   - `DEFAULT_ALLOW_POLICY` ([SeverityHigh]): policy profile sets `Default` to
//     `"allow"` (case-insensitive).
//   - `UNSIGNED_AUDIT_LOG` ([SeverityWarn]): `Security.AuditSign.Enabled`
//     evaluates to false via `config.BoolVal(..., true)`.
//
// Caveats: does not audit `streamable_http` TLS/`AllowLoopback` or
// `Sandbox.Seccomp`/`Landlock`; unparseable `Server.Listen` strings bypass
// the non-loopback check.
func CheckConfig(cfg *config.Config) []Finding {
	if cfg == nil {
		return nil
	}
	var findings []Finding

	// 1. Check ingress listener binding
	if host, _, err := net.SplitHostPort(cfg.Server.Listen); err == nil {
		if !isLoopbackHost(host) && len(cfg.Server.AllowedHosts) == 0 {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     "NON_LOOPBACK_INGRESS",
				Target:   "server.listen",
				Message:  fmt.Sprintf("listener %q is not loopback-bound and has no allowed_hosts configured", cfg.Server.Listen),
			})
		}
	}

	// 2. Check upstreams in deterministic order
	home, _ := os.UserHomeDir()
	protectedFiles := configuredProtectedPaths(cfg)
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		if strings.TrimSpace(name) == "" || strings.Contains(name, "__") {
			findings = append(findings, Finding{
				Severity: SeverityCritical,
				Code:     "INVALID_UPSTREAM_NAME",
				Target:   "upstreams." + name,
				Message:  fmt.Sprintf("upstream name %q must be non-empty and must not contain \"__\"", name),
			})
		}
		u := cfg.Upstreams[name]
		findings = append(findings, checkMapSecrets("upstreams."+name+".env", u.Env)...)
		findings = append(findings, checkMapSecrets("upstreams."+name+".headers", u.Headers)...)
		if u.OAuth != nil {
			findings = append(findings, checkPlaintextSecretField("upstreams."+name+".oauth.client_secret", u.OAuth.ClientSecret)...)
			findings = append(findings, checkPlaintextSecretField("upstreams."+name+".oauth.subject_token", u.OAuth.SubjectToken)...)
		}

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
				if !u.Sandbox.Enabled || (u.Sandbox.Network && !hasRestrictiveAllowedDomains(u.Sandbox.AllowedDomains)) {
					findings = append(findings, Finding{
						Severity: SeverityCritical,
						Code:     "TOXIC_EXEC_NETWORK_COMBO",
						Target:   "upstreams." + name,
						Message:  fmt.Sprintf("shell/interpreter command %q combined with unrestricted network access", u.Command),
					})
				}
			}

			for _, rw := range u.Sandbox.RWBinds {
				if isBroadOrSensitivePath(rw, home, protectedFiles) {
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
	for _, pName := range slices.Sorted(maps.Keys(cfg.Policies)) {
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

// isLoopbackHost reports whether host is "localhost" (case-insensitive) or a
// loopback IP address (127.0.0.0/8 or ::1).
func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSpace(host), "localhost") {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}

// CheckMCPJSON scans an external Claude/Cursor/OpenCode `mcp.json` file (after
// expanding path via `config.ExpandPath`) for plaintext secrets in `env`,
// `headers`, `url` userinfo, or `url` query parameters (`PLAINTEXT_SECRET`,
// [SeverityCritical]), reserved internal secret references
// (`RESERVED_SECRET_REF`, [SeverityCritical]), and direct `stdio` `command`
// entries running outside Outpost (`UNPROXIED_MCP_STDIO`, [SeverityHigh]).
//
// Used by internal/cli (`outpost preflight --mcp-json`). Servers are
// traversed in sorted name order. Only `command`, `url`, `env`, and `headers`
// are decoded and inspected.
func CheckMCPJSON(path string) ([]Finding, error) {
	data, err := os.ReadFile(config.ExpandPath(strings.TrimSpace(path)))
	if err != nil {
		return nil, err
	}
	var doc struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			URL     string            `json:"url"`
			Env     map[string]string `json:"env"`
			Headers map[string]string `json:"headers"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse mcp.json: %w", err)
	}

	var findings []Finding
	for _, name := range slices.Sorted(maps.Keys(doc.MCPServers)) {
		srv := doc.MCPServers[name]
		findings = append(findings, checkMapSecrets("mcpServers."+name+".env", srv.Env)...)
		findings = append(findings, checkMapSecrets("mcpServers."+name+".headers", srv.Headers)...)
		if strings.TrimSpace(srv.URL) != "" {
			if u, parseErr := url.Parse(strings.TrimSpace(srv.URL)); parseErr == nil {
				if u.User != nil {
					findings = append(findings, Finding{
						Severity: SeverityCritical,
						Code:     "PLAINTEXT_SECRET",
						Target:   "mcpServers." + name + ".url",
						Message:  fmt.Sprintf("plaintext userinfo credentials embedded in mcpServers.%s.url", name),
					})
				}
				if q := u.Query(); len(q) > 0 {
					qMap := make(map[string]string, len(q))
					for qk, vals := range q {
						if len(vals) > 0 {
							qMap[qk] = vals[0]
						}
					}
					findings = append(findings, checkMapSecrets("mcpServers."+name+".url.query", qMap)...)
				}
			}
		}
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

// HasCritical reports whether any entry in findings has [SeverityCritical].
//
// Used by internal/daemon (boot gating under `security.strict_audit_boot`),
// internal/cli (`outpost preflight --strict` and JSON summary output), and
// unit tests.
func HasCritical(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityCritical {
			return true
		}
	}
	return false
}

// checkPlaintextSecretField emits a CRITICAL finding when a known credential
// field has a non-empty value that is not a single valid non-reserved
// secret://<name> reference.
func checkPlaintextSecretField(target, val string) []Finding {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, secrets.SecretPrefix) {
		name := strings.TrimPrefix(trimmed, secrets.SecretPrefix)
		if err := secrets.ValidateName(name); err == nil {
			if secrets.IsReservedName(name) {
				return []Finding{{
					Severity: SeverityCritical,
					Code:     "RESERVED_SECRET_REF",
					Target:   target,
					Message:  fmt.Sprintf("%s references reserved internal secret %q", target, name),
				}}
			}
			return nil
		}
	}
	return []Finding{{
		Severity: SeverityCritical,
		Code:     "PLAINTEXT_SECRET",
		Target:   target,
		Message:  fmt.Sprintf("plaintext credential in %s (use secret://<name> vault reference)", target),
	}}
}

// checkMapSecrets inspects string key-value pairs (env vars or HTTP headers) in
// sorted key order and emits PLAINTEXT_SECRET for non-empty values that contain
// plaintext secrets even if mixed with valid secret://<name> references, and
// RESERVED_SECRET_REF if any reference targets an internal reserved secret.
func checkMapSecrets(target string, m map[string]string) []Finding {
	if len(m) == 0 {
		return nil
	}
	var out []Finding
	for _, k := range slices.Sorted(maps.Keys(m)) {
		val := strings.TrimSpace(m[k])
		if val == "" {
			continue
		}
		var reservedHit bool
		for _, match := range validSecretRefRe.FindAllString(val, -1) {
			name := strings.TrimPrefix(match, secrets.SecretPrefix)
			if secrets.IsReservedName(name) {
				reservedHit = true
				break
			}
		}
		if reservedHit {
			out = append(out, Finding{
				Severity: SeverityCritical,
				Code:     "RESERVED_SECRET_REF",
				Target:   target + "." + k,
				Message:  fmt.Sprintf("%s.%s references reserved internal secret", target, k),
			})
			continue
		}

		remainder := strings.TrimSpace(validSecretRefRe.ReplaceAllString(val, ""))
		if remainder == "" || isAuthSchemePrefix(remainder) {
			continue
		}
		if looksLikePlaintextSecret(k, remainder) {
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

func isAuthSchemePrefix(s string) bool {
	return strings.EqualFold(s, "Bearer") ||
		strings.EqualFold(s, "Basic") ||
		strings.EqualFold(s, "Token")
}

// looksLikePlaintextSecret returns true if key matches secretKeySubstrings or
// contains an exact token in secretKeyTokens, val starts with a known token
// prefix, or val looks like a high-entropy or long hex credential.
func looksLikePlaintextSecret(key, val string) bool {
	upperKey := strings.ToUpper(key)
	for _, sub := range secretKeySubstrings {
		if strings.Contains(upperKey, sub) {
			return true
		}
	}
	for _, tok := range strings.FieldsFunc(upperKey, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if _, ok := secretKeyTokens[tok]; ok {
			return true
		}
	}
	for _, prefix := range []string{"ghp_", "github_pat_", "sk-", "AKIA", "xoxb-", "xoxp-", "AIza", "Bearer ", "op_live_"} {
		if strings.HasPrefix(val, prefix) {
			return true
		}
	}
	if len(val) >= 32 && isHexString(val) && shannonEntropy(val) >= 3.5 {
		return true
	}
	return len(val) >= 20 && shannonEntropy(val) > 4.2
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

// shannonEntropy computes byte-level Shannon entropy in bits per byte.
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

// isShellOrInterpreter reports whether cmd (or a wrapped target under env,
// timeout, nice, stdbuf, or nohup) matches a known shell/interpreter binary
// basename or args includes inline evaluation flags (-c, -e, --eval).
func isShellOrInterpreter(cmd string, args []string) bool {
	base, rest := unwrapCommandWrapper(cmd, args)
	if isShellOrInterpreterBin(base) {
		return true
	}
	for _, a := range rest {
		if a == "-c" || a == "-e" || a == "--eval" {
			return true
		}
	}
	return false
}

func isShellOrInterpreterBin(base string) bool {
	if _, ok := shellExecBins[base]; ok {
		return true
	}
	for _, prefix := range []string{"python", "node", "ruby", "perl", "php", "lua", "pwsh"} {
		if strings.HasPrefix(base, prefix) && isVersionSuffix(base[len(prefix):]) {
			return true
		}
	}
	return false
}

func isVersionSuffix(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	return true
}

func unwrapCommandWrapper(cmd string, args []string) (string, []string) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	rest := args
	for depth := 0; depth < 4; depth++ {
		switch base {
		case "env":
			i := 0
			for i < len(rest) {
				a := strings.TrimSpace(rest[i])
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-C" || a == "-S" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
					i++
					continue
				}
				break
			}
			if i >= len(rest) {
				return base, rest
			}
			base = strings.ToLower(filepath.Base(strings.TrimSpace(rest[i])))
			rest = rest[i+1:]
		case "nice":
			i := 0
			for i < len(rest) {
				a := strings.TrimSpace(rest[i])
				if a == "--" {
					i++
					break
				}
				if a == "-n" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				break
			}
			if i >= len(rest) {
				return base, rest
			}
			base = strings.ToLower(filepath.Base(strings.TrimSpace(rest[i])))
			rest = rest[i+1:]
		case "timeout":
			i := 0
			for i < len(rest) {
				a := strings.TrimSpace(rest[i])
				if a == "--" {
					i++
					break
				}
				if a == "-s" || a == "-k" || a == "--signal" || a == "--kill-after" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				break
			}
			// Skip the mandatory duration argument after flags.
			i++
			if i >= len(rest) {
				return base, rest
			}
			base = strings.ToLower(filepath.Base(strings.TrimSpace(rest[i])))
			rest = rest[i+1:]
		case "stdbuf", "nohup":
			i := 0
			for i < len(rest) {
				a := strings.TrimSpace(rest[i])
				if a == "--" {
					i++
					break
				}
				if base == "stdbuf" && (a == "-i" || a == "-o" || a == "-e") {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				break
			}
			if i >= len(rest) {
				return base, rest
			}
			base = strings.ToLower(filepath.Base(strings.TrimSpace(rest[i])))
			rest = rest[i+1:]
		default:
			return base, rest
		}
	}
	return base, rest
}

func hasRestrictiveAllowedDomains(domains []string) bool {
	if len(domains) == 0 {
		return false
	}
	for _, d := range domains {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" || trimmed == "*" || trimmed == "*.*" || trimmed == "0.0.0.0" {
			return false
		}
	}
	return true
}

func configuredProtectedPaths(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	rawPaths := []string{
		cfg.Secrets.MasterKeyPath,
		cfg.Secrets.VaultPath,
		cfg.Security.AuditSign.PrivateKeyPath,
		cfg.Security.TOFU.StorePath,
		cfg.Observability.AuditLog,
	}
	var out []string
	for _, raw := range rawPaths {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		out = append(out, filepath.Clean(config.ExpandPath(raw)))
	}
	return out
}

// isPathOrSubpath reports whether clean path equals base or sits inside base.
func isPathOrSubpath(path, base string) bool {
	return path == base || strings.HasPrefix(path, base+string(os.PathSeparator))
}

// isBroadOrSensitivePath reports whether raw (expanded and lexically cleaned
// without symlink resolution) equals `/`, `/home`, or home, or equals/descends
// from sensitiveSystemDirs or $HOME/{.ssh,.gnupg,.aws,.kube,.config,.local},
// or exposes any configured Outpost key/vault/state file.
func isBroadOrSensitivePath(raw, home string, protectedFiles []string) bool {
	expanded := filepath.Clean(config.ExpandPath(raw))
	if expanded == "/" || expanded == "/home" {
		return true
	}
	for _, p := range sensitiveSystemDirs {
		if isPathOrSubpath(expanded, p) {
			return true
		}
	}
	if home != "" {
		if expanded == home {
			return true
		}
		for _, sub := range sensitiveHomeDirs {
			if isPathOrSubpath(expanded, filepath.Join(home, sub)) {
				return true
			}
		}
	}
	for _, pf := range protectedFiles {
		if isPathOrSubpath(pf, expanded) {
			return true
		}
	}
	return false
}
