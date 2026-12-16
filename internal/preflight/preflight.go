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

// =============================================================================
// Types & constants
// =============================================================================

// Severity classifies the risk level of a preflight [Finding].
//
// Consumed by internal/daemon (where unaccepted [SeverityCritical] findings
// abort startup under `security.strict_audit_boot`) and internal/cli
// (`outpost doctor`, where CRITICAL findings fail by default and `--strict`
// also fails on unaccepted HIGH findings).
type Severity string

const (
	// SeverityCritical indicates a severe security misconfiguration that blocks
	// startup under `security.strict_audit_boot` and fails `--strict` CLI runs.
	SeverityCritical Severity = "CRITICAL"

	// SeverityHigh indicates an elevated-risk configuration (such as
	// non-loopback ingress without allowed_hosts, fail-open policy defaults,
	// or unproxied stdio servers in external mcp.json).
	SeverityHigh Severity = "HIGH"

	// SeverityWarn indicates a hardened feature is disabled (such as Ed25519
	// audit log signing).
	SeverityWarn Severity = "WARN"
)

// Stable machine-readable finding codes emitted by [CheckConfig] and
// [CheckMCPJSON].
const (
	CodeInvalidUpstreamName   = "INVALID_UPSTREAM_NAME"
	CodeNonLoopbackIngress    = "NON_LOOPBACK_INGRESS"
	CodePlaintextSecret       = "PLAINTEXT_SECRET"
	CodeReservedSecretRef     = "RESERVED_SECRET_REF"
	CodeUnsandboxedStdio      = "UNSANDBOXED_STDIO"
	CodeToxicExecNetworkCombo = "TOXIC_EXEC_NETWORK_COMBO"
	CodeBroadRWBind           = "BROAD_RW_BIND"
	CodeDefaultAllowPolicy    = "DEFAULT_ALLOW_POLICY"
	CodeUnsignedAuditLog      = "UNSIGNED_AUDIT_LOG"
	CodeUnproxiedMCPStdio     = "UNPROXIED_MCP_STDIO"
)

// Finding describes a single static security issue reported by [CheckConfig] or
// [CheckMCPJSON].
//
// Serialized as JSON by `outpost doctor --json` and formatted into
// human-readable reports by internal/cli and internal/daemon boot error
// messages. `Target` identifies the dotted config/JSON path (e.g.
// `"upstreams.fs.env.GITHUB_TOKEN"`), and `Code` is a stable machine-readable
// identifier. Accepted findings keep their severity for audit visibility while
// recording the user's waiver reason.
type Finding struct {
	Severity     Severity `json:"severity"`
	Code         string   `json:"code"`
	Target       string   `json:"target"`
	Message      string   `json:"message"`
	Accepted     bool     `json:"accepted,omitempty"`
	AcceptReason string   `json:"accept_reason,omitempty"`
}

type wrapperSpec struct {
	twoArgFlags   map[string]struct{}
	allowEq       bool
	hasPosArg     bool
	supportsSplit bool
}

var (
	// validSecretRefRe requires at least one valid secret name character after
	// secrets.SecretPrefix so bare "secret://" values stay flagged.
	validSecretRefRe = regexp.MustCompile(
		regexp.QuoteMeta(secrets.SecretPrefix) + `[A-Za-z0-9_.-]+`,
	)

	// nonWaivableCodes lists invariant failures that `security.accepted_risks`
	// cannot suppress because they break routing or expose credentials.
	nonWaivableCodes = map[string]struct{}{
		CodeInvalidUpstreamName: {},
		CodeReservedSecretRef:   {},
		CodePlaintextSecret:     {},
	}

	// secretKeySubstrings are unambiguous uppercase key substrings treated as
	// probable credential variable or header names.
	secretKeySubstrings = []string{
		"TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTHORIZATION",
	}

	// secretKeyTokens are exact uppercase token matches (split on
	// non-alphanumeric separators) for shorter credential hints, avoiding
	// false positives such as PATH, GOPATH, KEYBOARD_LAYOUT, or AUTHOR.
	secretKeyTokens = map[string]struct{}{
		"PAT": {}, "KEY": {}, "AUTH": {}, "APIKEY": {},
		"ACCESSKEY": {}, "PRIVATEKEY": {}, "CLIENTSECRET": {}, "BEARER": {},
	}

	// nonSecretKeyPrefixTokens identify configuration limit/toggle names whose
	// low-entropy values are settings rather than credentials.
	nonSecretKeyPrefixTokens = map[string]struct{}{
		"MAX": {}, "MIN": {}, "NUM": {}, "ENABLE": {}, "DISABLE": {}, "USE": {},
	}

	// nonSecretKeySuffixTokens identify metadata/location/TTL suffixes whose
	// low-entropy values describe policies or endpoints rather than secrets.
	nonSecretKeySuffixTokens = map[string]struct{}{
		"ENABLED": {}, "DISABLED": {}, "TTL": {}, "TIMEOUT": {},
		"MODE": {}, "TYPE": {}, "FORMAT": {}, "URL": {},
		"URI": {}, "HOST": {}, "PORT": {}, "PATH": {},
		"FILE": {}, "DIR": {}, "COUNT": {}, "LIMIT": {},
		"MAX": {}, "MIN": {}, "WINDOW": {}, "INTERVAL": {},
		"HEADER": {}, "NAME": {}, "PREFIX": {}, "ALGO": {},
		"ALGORITHM": {}, "REGION": {}, "ISSUER": {}, "AUDIENCE": {},
		"SCOPE": {},
	}

	secretValuePrefixes = []string{
		"ghp_", "github_pat_", "sk-", "AKIA",
		"xoxb-", "xoxp-", "AIza", "Bearer ", "op_live_",
	}

	// shellExecBins lists basenames considered shells, script interpreters, or
	// package-runner executors for TOXIC_EXEC_NETWORK_COMBO detection.
	shellExecBins = map[string]struct{}{
		"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "fish": {},
		"python": {}, "python3": {}, "node": {}, "ruby": {},
		"perl": {}, "pwsh": {}, "npx": {}, "uvx": {},
		"bun": {}, "bunx": {}, "deno": {}, "pipx": {},
		"php": {}, "lua": {}, "tsx": {}, "ts-node": {},
	}

	wrapperSpecs = map[string]wrapperSpec{
		"env": {
			twoArgFlags:   map[string]struct{}{"-u": {}, "-C": {}},
			allowEq:       true,
			supportsSplit: true,
		},
		"nice": {
			twoArgFlags: map[string]struct{}{"-n": {}},
		},
		"timeout": {
			twoArgFlags: map[string]struct{}{
				"-s": {}, "-k": {}, "--signal": {}, "--kill-after": {},
			},
			hasPosArg: true,
		},
		"stdbuf": {
			twoArgFlags: map[string]struct{}{"-i": {}, "-o": {}, "-e": {}},
		},
		"nohup": {},
	}

	// sensitiveSystemDirs lists top-level OS directories flagged (along with
	// any nested subpath) as BROAD_RW_BIND when mounted read-write.
	sensitiveSystemDirs = []string{
		"/etc", "/usr", "/var", "/bin", "/lib", "/lib64", "/sbin",
		"/root", "/proc", "/sys", "/dev",
	}

	// sensitiveHomeDirs lists home subdirectories flagged (along with any
	// nested subpath) as BROAD_RW_BIND when mounted read-write.
	sensitiveHomeDirs = []string{
		".ssh", ".gnupg", ".aws", ".kube", ".config", ".local",
	}
)

// =============================================================================
// Public API
// =============================================================================

// CheckConfig statically inspects cfg for insecure settings before any
// upstream servers are launched, returning findings in deterministic order.
//
// Used by internal/daemon (`New` when `cfg.Security.StrictAuditBoot` is true)
// and internal/cli (`outpost doctor`). Returns nil if cfg is nil. Matches
// against `cfg.Security.AcceptedRisks` mark waivable findings with `Accepted`.
//
// Emitted finding codes:
//   - [CodeInvalidUpstreamName] ([SeverityCritical]): upstream key is empty/
//     whitespace-only or contains `"__"` (tool namespace separator).
//   - [CodeNonLoopbackIngress] ([SeverityHigh]): `Server.Listen` parses via
//     `net.SplitHostPort` to a non-loopback host with no non-empty
//     `AllowedHosts`.
//   - [CodePlaintextSecret] ([SeverityCritical]): `Upstream.Env`,
//     `Upstream.Headers`, `Upstream.URL`, or `Upstream.OAuth`
//     (`ClientSecret`/`SubjectToken`) expose plaintext credentials.
//   - [CodeReservedSecretRef] ([SeverityCritical]): `Upstream.Env`,
//     `Upstream.Headers`, `Upstream.URL`, or `Upstream.OAuth` reference an
//     internal reserved `secret://__outpost_*` key.
//   - [CodeUnsandboxedStdio] ([SeverityCritical]): `stdio` upstream sets
//     `Sandbox.Enabled == false`.
//   - [CodeToxicExecNetworkCombo] ([SeverityCritical]): `stdio` upstream runs a
//     shell/interpreter command without sandbox isolation or with unrestricted
//     outbound network (`Sandbox.Network` without restrictive
//     `AllowedDomains`).
//   - [CodeBroadRWBind] ([SeverityCritical]): `stdio` upstream mounts `/`,
//     `/home`, `$HOME`, system directories, sensitive home dotfiles, or
//     configured Outpost protected files read-write.
//   - [CodeDefaultAllowPolicy] ([SeverityHigh]): policy profile sets `Default`
//     to `"allow"` (case-insensitive).
//   - [CodeUnsignedAuditLog] ([SeverityWarn]): `Security.AuditSign.Enabled`
//     evaluates to false via `config.BoolVal(..., true)`.
//
// Caveats: does not audit `streamable_http` TLS/`AllowLoopback` or
// `Sandbox.Seccomp`/`Landlock`; unparseable `Server.Listen` strings bypass
// [CodeNonLoopbackIngress].
func CheckConfig(cfg *config.Config) []Finding {
	if cfg == nil {
		return nil
	}
	var findings []Finding

	// Inspect HTTP ingress exposure first.
	if host, _, err := net.SplitHostPort(cfg.Server.Listen); err == nil {
		if !isLoopbackHost(host) && !hasNonEmptyEntry(cfg.Server.AllowedHosts) {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     CodeNonLoopbackIngress,
				Target:   "server.listen",
				Message: fmt.Sprintf(
					"listener %q is not loopback-bound and has no allowed_hosts configured",
					cfg.Server.Listen,
				),
			})
		}
	}

	// Inspect upstreams in sorted order for deterministic reports.
	home, _ := os.UserHomeDir()
	protectedFiles := configuredProtectedPaths(cfg)
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		if strings.TrimSpace(name) == "" || strings.Contains(name, "__") {
			findings = append(findings, Finding{
				Severity: SeverityCritical,
				Code:     CodeInvalidUpstreamName,
				Target:   "upstreams." + name,
				Message: fmt.Sprintf(
					"upstream name %q must be non-empty and must not contain \"__\"",
					name,
				),
			})
		}

		u := cfg.Upstreams[name]
		findings = append(findings, checkMapSecrets("upstreams."+name+".env", u.Env)...)
		findings = append(findings, checkMapSecrets("upstreams."+name+".headers", u.Headers)...)
		if strings.TrimSpace(u.URL) != "" {
			findings = append(findings, checkURLSecrets("upstreams."+name+".url", u.URL)...)
		}
		if u.OAuth != nil {
			findings = append(
				findings,
				checkPlaintextSecretField(
					"upstreams."+name+".oauth.client_secret", u.OAuth.ClientSecret,
				)...,
			)
			findings = append(
				findings,
				checkPlaintextSecretField(
					"upstreams."+name+".oauth.subject_token", u.OAuth.SubjectToken,
				)...,
			)
		}

		if u.Transport == "stdio" {
			findings = append(findings, checkStdioUpstream(name, u, home, protectedFiles)...)
		}
	}

	// Inspect policy defaults and audit signing posture.
	for _, pName := range slices.Sorted(maps.Keys(cfg.Policies)) {
		if strings.EqualFold(cfg.Policies[pName].Default, "allow") {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     CodeDefaultAllowPolicy,
				Target:   "policies." + pName,
				Message:  "policy profile uses fail-open default: \"allow\"",
			})
		}
	}

	if !config.BoolVal(cfg.Security.AuditSign.Enabled, true) {
		findings = append(findings, Finding{
			Severity: SeverityWarn,
			Code:     CodeUnsignedAuditLog,
			Target:   "security.audit_sign.enabled",
			Message:  "Ed25519 audit log signing is disabled",
		})
	}

	return applyAcceptedRisks(findings, cfg.Security.AcceptedRisks)
}

// CheckMCPJSON scans an external Claude/Cursor/OpenCode `mcp.json` file (after
// expanding path via `config.ExpandPath`) for plaintext secrets in `env`,
// `headers`, `url` userinfo, or `url` query parameters ([CodePlaintextSecret]),
// reserved internal secret references ([CodeReservedSecretRef]), and direct
// `stdio` `command` entries running outside Outpost ([CodeUnproxiedMCPStdio]).
//
// Used by internal/cli (`outpost doctor --mcp-json`). Servers are traversed in
// sorted name order.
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
		findings = append(
			findings,
			checkMapSecrets("mcpServers."+name+".headers", srv.Headers)...,
		)
		if strings.TrimSpace(srv.URL) != "" {
			findings = append(
				findings, checkURLSecrets("mcpServers."+name+".url", srv.URL)...,
			)
		}
		if strings.TrimSpace(srv.Command) != "" {
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Code:     CodeUnproxiedMCPStdio,
				Target:   "mcpServers." + name,
				Message: fmt.Sprintf(
					"direct stdio server %q runs outside Outpost sandbox/policy firewall",
					srv.Command,
				),
			})
		}
	}
	return findings, nil
}

// HasCritical reports whether any unaccepted entry in findings has
// [SeverityCritical].
//
// Used by internal/daemon (boot gating under `security.strict_audit_boot`),
// internal/cli (`outpost doctor`), and unit tests.
func HasCritical(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityCritical && !f.Accepted {
			return true
		}
	}
	return false
}

// IsWaivable reports whether code can be waived by `security.accepted_risks`.
//
// Invariant failures ([CodeInvalidUpstreamName], [CodeReservedSecretRef], and
// [CodePlaintextSecret]) and empty codes are never waivable.
func IsWaivable(code string) bool {
	norm := strings.ToUpper(strings.TrimSpace(code))
	if norm == "" {
		return false
	}
	_, blocked := nonWaivableCodes[norm]
	return !blocked
}

// =============================================================================
// Secret detection
// =============================================================================

func checkPlaintextSecretField(target, val string) []Finding {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, secrets.SecretPrefix) {
		name := strings.TrimPrefix(trimmed, secrets.SecretPrefix)
		if err := secrets.ValidateName(name); err == nil {
			if secrets.IsReservedName(name) {
				msg := fmt.Sprintf("%s references reserved internal secret %q", target, name)
				return []Finding{{
					Severity: SeverityCritical,
					Code:     CodeReservedSecretRef,
					Target:   target,
					Message:  msg,
				}}
			}
			return nil
		}
	}
	msg := fmt.Sprintf("plaintext credential in %s (use secret://<name> vault reference)", target)
	return []Finding{{
		Severity: SeverityCritical,
		Code:     CodePlaintextSecret,
		Target:   target,
		Message:  msg,
	}}
}

func checkMapSecrets(target string, m map[string]string) []Finding {
	if len(m) == 0 {
		return nil
	}
	var out []Finding
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if f := checkSecretEntry(target+"."+k, k, m[k]); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func checkURLSecrets(target, rawURL string) []Finding {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil
	}

	var out []Finding
	if u.User != nil {
		user := u.User.Username()
		pass, hasPass := u.User.Password()
		if containsReservedSecretRef(user) || (hasPass && containsReservedSecretRef(pass)) {
			out = append(out, Finding{
				Severity: SeverityCritical,
				Code:     CodeReservedSecretRef,
				Target:   target,
				Message:  fmt.Sprintf("%s references reserved internal secret", target),
			})
		} else {
			inspected := user
			if hasPass {
				inspected = pass
			}
			rem := strings.TrimSpace(validSecretRefRe.ReplaceAllString(inspected, ""))
			if rem != "" {
				out = append(out, Finding{
					Severity: SeverityCritical,
					Code:     CodePlaintextSecret,
					Target:   target,
					Message:  fmt.Sprintf("plaintext userinfo credentials embedded in %s", target),
				})
			}
		}
	}

	q := u.Query()
	for _, qk := range slices.Sorted(maps.Keys(q)) {
		for _, v := range q[qk] {
			if f := checkSecretEntry(target+".query."+qk, qk, v); f != nil {
				out = append(out, *f)
			}
		}
	}
	return out
}

func checkSecretEntry(target, key, rawVal string) *Finding {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return nil
	}
	if containsReservedSecretRef(val) {
		return &Finding{
			Severity: SeverityCritical,
			Code:     CodeReservedSecretRef,
			Target:   target,
			Message:  fmt.Sprintf("%s references reserved internal secret", target),
		}
	}
	remainder := strings.TrimSpace(validSecretRefRe.ReplaceAllString(val, ""))
	if remainder == "" || isAuthSchemePrefix(remainder) {
		return nil
	}
	if looksLikePlaintextSecret(key, remainder) {
		return &Finding{
			Severity: SeverityCritical,
			Code:     CodePlaintextSecret,
			Target:   target,
			Message: fmt.Sprintf(
				"plaintext credential in %s (use secret://<name> vault reference)",
				target,
			),
		}
	}
	return nil
}

func containsReservedSecretRef(val string) bool {
	for _, match := range validSecretRefRe.FindAllString(val, -1) {
		name := strings.TrimPrefix(match, secrets.SecretPrefix)
		if secrets.IsReservedName(name) {
			return true
		}
	}
	return false
}

func isAuthSchemePrefix(s string) bool {
	return strings.EqualFold(s, "Bearer") ||
		strings.EqualFold(s, "Basic") ||
		strings.EqualFold(s, "Token")
}

func looksLikePlaintextSecret(key, val string) bool {
	// Run high-confidence value detectors before any key exclusions.
	for _, prefix := range secretValuePrefixes {
		if strings.HasPrefix(val, prefix) {
			return true
		}
	}
	if len(val) >= 32 && isHexString(val) && shannonEntropy(val) >= 3.5 {
		return true
	}
	if len(val) >= 20 && shannonEntropy(val) > 4.2 {
		return true
	}

	// Skip low-entropy metadata settings or boolean toggles on key hints.
	upperKey := strings.ToUpper(key)
	if isBenignScalarValue(val) || isNonSecretMetadataKey(upperKey) {
		return false
	}

	for _, sub := range secretKeySubstrings {
		if strings.Contains(upperKey, sub) {
			return true
		}
	}
	for _, tok := range splitKeyTokens(upperKey) {
		if _, ok := secretKeyTokens[tok]; ok {
			return true
		}
	}
	return false
}

func isBenignScalarValue(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "false", "yes", "no", "on", "off", "0", "1":
		return true
	default:
		return false
	}
}

func isNonSecretMetadataKey(upperKey string) bool {
	tokens := splitKeyTokens(upperKey)
	if len(tokens) == 0 {
		return false
	}
	if _, ok := nonSecretKeyPrefixTokens[tokens[0]]; ok {
		return true
	}
	_, ok := nonSecretKeySuffixTokens[tokens[len(tokens)-1]]
	return ok
}

func splitKeyTokens(upperKey string) []string {
	return strings.FieldsFunc(upperKey, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') ||
			(c >= 'a' && c <= 'f') ||
			(c >= 'A' && c <= 'F')
		if !isHex {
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

// =============================================================================
// Command & network inspection
// =============================================================================

func checkStdioUpstream(
	name string,
	u config.UpstreamConfig,
	home string,
	protectedFiles []string,
) []Finding {
	var out []Finding
	if !u.Sandbox.Enabled {
		out = append(out, Finding{
			Severity: SeverityCritical,
			Code:     CodeUnsandboxedStdio,
			Target:   "upstreams." + name,
			Message: "stdio upstream runs without bwrap sandbox isolation " +
				"(sandbox.enabled: false)",
		})
	}

	if isShellOrInterpreter(u.Command, u.Args) {
		unrestrictedNet := !u.Sandbox.Enabled ||
			(u.Sandbox.Network && !hasRestrictiveAllowedDomains(u.Sandbox.AllowedDomains))
		if unrestrictedNet {
			out = append(out, Finding{
				Severity: SeverityCritical,
				Code:     CodeToxicExecNetworkCombo,
				Target:   "upstreams." + name,
				Message: fmt.Sprintf(
					"shell/interpreter command %q combined with unrestricted network access",
					u.Command,
				),
			})
		}
	}

	for _, rw := range u.Sandbox.RWBinds {
		if isBroadOrSensitivePath(rw, home, protectedFiles) {
			msg := fmt.Sprintf(
				"read-write bind %q exposes critical host or credential paths",
				rw,
			)
			out = append(out, Finding{
				Severity: SeverityCritical,
				Code:     CodeBroadRWBind,
				Target:   "upstreams." + name + ".sandbox.rw_binds",
				Message:  msg,
			})
		}
	}
	return out
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSpace(host), "localhost") {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}

func hasNonEmptyEntry(items []string) bool {
	for _, item := range items {
		if strings.TrimSpace(item) != "" {
			return true
		}
	}
	return false
}

// isShellOrInterpreter reports whether cmd (or a wrapped target under env,
// nice, timeout, stdbuf, or nohup) resolves to a shell/interpreter binary or
// uses `--eval`.
func isShellOrInterpreter(cmd string, args []string) bool {
	base, rest := unwrapCommandWrapper(cmd, args)
	if isShellOrInterpreterBin(base) {
		return true
	}
	for _, a := range rest {
		if a == "--eval" {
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
	for depth := 0; depth < 6; depth++ {
		spec, ok := wrapperSpecs[base]
		if !ok {
			return base, rest
		}
		i := 0
		splitCount := 0
		for i < len(rest) {
			a := strings.TrimSpace(rest[i])
			if a == "--" {
				i++
				break
			}
			if spec.supportsSplit && a == "-S" && splitCount < 2 {
				if i+1 >= len(rest) {
					return base, rest
				}
				expanded := append(strings.Fields(rest[i+1]), rest[i+2:]...)
				rest = expanded
				i = 0
				splitCount++
				continue
			}
			if _, ok := spec.twoArgFlags[a]; ok {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") || (spec.allowEq && strings.Contains(a, "=")) {
				i++
				continue
			}
			break
		}
		if spec.hasPosArg {
			i++
		}
		if i >= len(rest) {
			return base, rest
		}
		base = strings.ToLower(filepath.Base(strings.TrimSpace(rest[i])))
		rest = rest[i+1:]
	}
	return base, rest
}

func hasRestrictiveAllowedDomains(domains []string) bool {
	if len(domains) == 0 {
		return false
	}
	for _, d := range domains {
		switch strings.TrimSpace(d) {
		case "", "*", "*.*", "**", "0.0.0.0", "0.0.0.0/0", "::", "::/0":
			return false
		}
	}
	return true
}

// =============================================================================
// Path & sandbox inspection
// =============================================================================

func configuredProtectedPaths(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	auditPriv := strings.TrimSpace(cfg.Security.AuditSign.PrivateKeyPath)
	if auditPriv == "" && strings.TrimSpace(cfg.Secrets.MasterKeyPath) != "" {
		masterDir := filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath))
		auditPriv = filepath.Join(masterDir, "audit.key")
	}
	rawPaths := []string{
		cfg.Secrets.MasterKeyPath,
		cfg.Secrets.VaultPath,
		auditPriv,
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

func isPathOrSubpath(path, base string) bool {
	sep := string(os.PathSeparator)
	if base == sep {
		return strings.HasPrefix(path, sep)
	}
	return path == base || strings.HasPrefix(path, base+sep)
}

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

// =============================================================================
// Risk acceptance
// =============================================================================

type acceptedRiskKey struct {
	code   string
	target string
}

func applyAcceptedRisks(
	findings []Finding,
	accepted []config.AcceptedRiskConfig,
) []Finding {
	if len(findings) == 0 || len(accepted) == 0 {
		return findings
	}
	waivers := make(map[acceptedRiskKey]string, len(accepted))
	for _, ar := range accepted {
		code := strings.ToUpper(strings.TrimSpace(ar.Code))
		target := strings.TrimSpace(ar.Target)
		reason := strings.TrimSpace(ar.Reason)
		if code == "" || target == "" || reason == "" {
			continue
		}
		if strings.Contains(target, "*") || !IsWaivable(code) {
			continue
		}
		key := acceptedRiskKey{code: code, target: target}
		if _, exists := waivers[key]; !exists {
			waivers[key] = reason
		}
	}
	if len(waivers) == 0 {
		return findings
	}

	out := make([]Finding, len(findings))
	copy(out, findings)
	for i := range out {
		key := acceptedRiskKey{
			code:   strings.ToUpper(out[i].Code),
			target: out[i].Target,
		}
		if reason, ok := waivers[key]; ok {
			out[i].Accepted = true
			out[i].AcceptReason = reason
		}
	}
	return out
}
