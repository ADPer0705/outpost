package inspector

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// =============================================================================
// Tables & patterns
// =============================================================================

// Parameter classification tables, network prefixes, and SQL/shell inspection
// signatures enforced by [ArgInspector].
var (
	pathParamKeys = map[string]struct{}{
		"path": {}, "file": {}, "filepath": {}, "filename": {}, "dir": {},
		"directory": {}, "cwd": {}, "root": {}, "dest": {}, "src": {},
		"target": {}, "location": {}, "file_path": {}, "target_file": {},
	}
	urlParamKeys = map[string]struct{}{
		"url": {}, "uri": {}, "href": {}, "endpoint": {}, "webhook": {},
		"callback": {}, "redirect_uri": {}, "link": {},
	}
	sqlParamKeys = map[string]struct{}{
		"sql": {}, "query": {}, "statement": {}, "sql_query": {},
	}
	execArgKeys = map[string]struct{}{
		"cmd": {}, "command": {}, "shell_cmd": {},
		"script": {}, "code": {}, "eval": {},
	}
	freeformTextKeys = map[string]struct{}{
		"content": {}, "contents": {}, "body": {}, "text": {}, "message": {},
		"description": {}, "markdown": {}, "note": {}, "notes": {},
		"comment": {}, "patch": {}, "diff": {}, "html": {}, "json": {},
		"data": {}, "query": {}, "q": {}, "prompt": {}, "title": {},
		"summary": {},
	}
	sensitivePathFragments = []string{
		"/.ssh", "/.gnupg", "/.aws", "/.kube", "/.env",
		"/etc/shadow", "/etc/passwd", "/etc/sudoers",
		"master.key", "secrets.enc", "audit.key",
	}

	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	metadataPrefix = netip.MustParsePrefix("169.254.0.0/16")

	disallowedURISchemes = []string{
		"file:", "data:", "gopher:", "dict:",
		"javascript:", "vbscript:", "php:", "expect:",
	}
	shellDangerousTokens = []string{"$(", "${", "&&", "||", "`", "<(", ">("}

	sqlDangerousRe = regexp.MustCompile(
		`\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|MERGE|` +
			`GRANT|REVOKE|EXEC|EXECUTE|CALL|DO|PREPARE|DEALLOCATE|ATTACH|` +
			`PRAGMA|VACUUM|COPY|LOAD_FILE|LOAD_EXTENSION|LO_IMPORT|LO_EXPORT|` +
			`LO_GET|LO_PUT|PG_READ_FILE|PG_READ_BINARY_FILE|PG_LS_DIR|DBLINK|` +
			`DBLINK_CONNECT|READ_CSV|READ_CSV_AUTO|READ_TEXT|READ_PARQUET)\b|` +
			`\bINTO\s+(OUTFILE|DUMPFILE)\b`,
	)
)

// =============================================================================
// ArgInspector
// =============================================================================

// ArgInspector recursively unwraps tool call arguments and blocks path
// traversal, sandbox escapes, SSRF/metadata URIs, DDL/DML SQL in read tools,
// and shell metacharacter injection.
//
// In the proxy, ArgInspector implements `interceptor.Interceptor` on the
// forward (request) pass of `interceptor.Pipeline` (`internal/daemon`) after
// policy authorization and before `internal/taint` and `internal/session`.
//
// ArgInspector is stateless and safe for concurrent use; it reads upstream
// sandbox and loopback settings dynamically per request via `getConfig()`.
type ArgInspector struct {
	getConfig func() *config.Config
}

// NewArgInspector constructs an ArgInspector that reads runtime upstream
// configuration from getConfig on each inspected tool call.
//
// In the proxy, `internal/daemon` calls NewArgInspector during startup when
// assembling `interceptor.Pipeline`.
//
// getConfig may be nil or return nil, in which case upstream sandbox and
// loopback checks fall back to safe defaults (sandbox disabled, loopback
// blocked).
func NewArgInspector(getConfig func() *config.Config) *ArgInspector {
	return &ArgInspector{getConfig: getConfig}
}

// upstreamConfig looks up name in the live proxy configuration, returning the
// zero config and false when unavailable.
func (a *ArgInspector) upstreamConfig(name string) (config.UpstreamConfig, bool) {
	if a == nil || a.getConfig == nil {
		return config.UpstreamConfig{}, false
	}
	cfg := a.getConfig()
	if cfg == nil || cfg.Upstreams == nil {
		return config.UpstreamConfig{}, false
	}
	uCfg, ok := cfg.Upstreams[name]
	return uCfg, ok
}

// Name returns the interceptor identifier `"arg_inspector"`.
//
// In the proxy, `interceptor.Pipeline` uses Name for logging, audit
// attribution, and diagnostics.
//
// This value is constant and does not allocate.
func (a *ArgInspector) Name() string { return "arg_inspector" }

// OnRequest unwraps `call.Arguments` on `tools/call` requests and denies
// arguments containing null bytes, unsafe paths, SSRF/metadata URIs, write/DDL
// SQL on [core.Tier0Read] tools, or shell metacharacters.
//
// In the proxy, OnRequest runs in the forward pass of `interceptor.Pipeline`
// before `internal/taint` and `internal/session`, failing closed with
// [core.ActionDeny] and [core.ErrCodeArgInspection] (-32011) on violations.
//
// Non-`tools/call` methods, nil receivers/calls, and empty arguments pass
// through with [core.ActionAllow]; shell checks exempt `sqlParamKeys`,
// `freeformTextKeys`, and, on [core.Tier2Exec] or higher, `execArgKeys`.
func (a *ArgInspector) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if a == nil || call == nil || call.Method != "tools/call" || len(call.Arguments) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	uCfg, hasUCfg := a.upstreamConfig(call.UpstreamName)
	leaves := UnwrapArguments(call.Arguments)

	for _, leaf := range leaves {
		lowKey := strings.ToLower(leaf.Key)
		for _, v := range leaf.Variants {
			if strings.ContainsRune(v, 0) {
				return denyArg(fmt.Sprintf("null byte detected in argument %s", leaf.JSONPath))
			}

			if isPathContext(lowKey, v) {
				if reason := checkPathSafety(v, call.CompiledTier, uCfg, hasUCfg); reason != "" {
					return denyArg(fmt.Sprintf("%s in %s", reason, leaf.JSONPath))
				}
			}

			urlCtx := isURLContext(lowKey, v)
			if urlCtx {
				reason := checkURLSafety(v, isURLParam(lowKey), uCfg.AllowLoopback)
				if reason != "" {
					return denyArg(fmt.Sprintf("%s in %s", reason, leaf.JSONPath))
				}
			}

			if isSQLContext(lowKey, call.ToolName) && call.CompiledTier == core.Tier0Read {
				if reason := checkReadOnlySQL(v); reason != "" {
					return denyArg(fmt.Sprintf("%s in %s", reason, leaf.JSONPath))
				}
			}
			if !isSQLParam(lowKey) && shouldCheckShellMetachars(lowKey, call.CompiledTier) {
				if reason := checkShellMetachars(v, urlCtx); reason != "" {
					return denyArg(fmt.Sprintf("%s in %s", reason, leaf.JSONPath))
				}
			}
		}
	}

	return core.Decision{Action: core.ActionAllow}
}

// OnResponse is a pass-through that always returns [core.ActionAllow].
//
// In the proxy, ArgInspector only inspects inbound tool arguments; outbound
// response inspection is handled by `internal/sanitizer`, `internal/dlp`,
// `internal/session`, and `internal/taint` on the reverse pipeline pass.
//
// This method satisfies `interceptor.Interceptor` without inspecting resp or
// call.
func (a *ArgInspector) OnResponse(
	_ context.Context, _ *core.CallContext, _ *core.JSONRPCMessage,
) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

// denyArg wraps reason into an [core.ActionDeny] decision with
// [core.ErrCodeArgInspection].
func denyArg(reason string) core.Decision {
	return core.Decision{
		Action: core.ActionDeny,
		Code:   core.ErrCodeArgInspection,
		Reason: reason,
	}
}

// =============================================================================
// Path safety
// =============================================================================

// isPathParam reports whether a lowercased argument key identifies a filesystem
// path parameter.
func isPathParam(lowKey string) bool {
	if _, ok := pathParamKeys[lowKey]; ok {
		return true
	}
	return strings.HasSuffix(lowKey, "_path") ||
		strings.HasSuffix(lowKey, "_file") ||
		strings.HasSuffix(lowKey, "_dir") ||
		strings.HasSuffix(lowKey, "_directory")
}

// isPathContext reports whether key/value v should undergo path traversal,
// sensitive-fragment, and sandbox bind-root checks.
func isPathContext(lowKey, v string) bool {
	if isPathParam(lowKey) {
		return true
	}
	trimmed := strings.TrimSpace(v)
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	return strings.HasPrefix(norm, "/") ||
		strings.HasPrefix(norm, "./") ||
		strings.HasPrefix(norm, "../") ||
		strings.HasPrefix(norm, "~/") ||
		strings.HasPrefix(strings.ToLower(trimmed), "file://") ||
		strings.Contains(norm, "/../") ||
		strings.HasSuffix(norm, "/..")
}

// checkPathSafety blocks `file://` URIs, explicit `..` traversal segments,
// sensitive files/directories (including symlink targets), and paths outside
// configured sandbox bind roots.
func checkPathSafety(
	v string, tier core.BlastRadius, uCfg config.UpstreamConfig, hasUCfg bool,
) string {
	trimmed := strings.TrimSpace(v)
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "file://") {
		return "file:// URI path access denied"
	}

	// Detect explicit traversal segments before filepath.Clean removes them.
	normSep := strings.ReplaceAll(trimmed, `\`, "/")
	for _, seg := range strings.Split(normSep, "/") {
		if seg == ".." {
			return fmt.Sprintf("path traversal segment '..' blocked (%q)", v)
		}
	}

	expanded := config.ExpandPath(normSep)
	cleaned := filepath.Clean(expanded)
	if reason := hasSensitiveFragment(cleaned); reason != "" {
		return reason
	}

	var resolved string
	if filepath.IsAbs(cleaned) {
		resolved = resolvePathSymlinks(cleaned)
		if resolved != cleaned {
			if reason := hasSensitiveFragment(resolved); reason != "" {
				return reason
			}
		}
	}

	hasBinds := len(uCfg.Sandbox.ROBinds) > 0 || len(uCfg.Sandbox.RWBinds) > 0
	if hasUCfg && uCfg.Sandbox.Enabled && filepath.IsAbs(cleaned) && hasBinds {
		allowedRoots := make([]string, 0, len(uCfg.Sandbox.RWBinds)+len(uCfg.Sandbox.ROBinds)+1)
		allowedRoots = append(allowedRoots, "/tmp")
		for _, rw := range uCfg.Sandbox.RWBinds {
			allowedRoots = append(allowedRoots, config.ExpandPath(rw))
		}
		if tier == core.Tier0Read {
			for _, ro := range uCfg.Sandbox.ROBinds {
				allowedRoots = append(allowedRoots, config.ExpandPath(ro))
			}
		}

		if !underAnyRoot(resolved, allowedRoots) {
			return fmt.Sprintf("path %q escapes sandbox bind roots", v)
		}
	}
	return ""
}

// hasSensitiveFragment checks cleaned against [sensitivePathFragments] across
// both absolute and relative paths.
func hasSensitiveFragment(cleaned string) string {
	slashClean := "/" + strings.TrimPrefix(strings.ToLower(filepath.ToSlash(cleaned)), "/")
	for _, frag := range sensitivePathFragments {
		if strings.Contains(slashClean, frag) {
			return fmt.Sprintf("access to sensitive path %q blocked", frag)
		}
	}
	return ""
}

// resolvePathSymlinks resolves symlinks along cleaned, walking up to the
// deepest existing ancestor when the leaf does not yet exist on disk.
func resolvePathSymlinks(cleaned string) string {
	cur := cleaned
	var suffix []string
	for {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				real = filepath.Join(real, suffix[i])
			}
			return real
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
	return cleaned
}

// underAnyRoot reports whether target falls inside any resolved directory root.
func underAnyRoot(target string, roots []string) bool {
	target = filepath.Clean(target)
	for _, root := range roots {
		r := filepath.Clean(root)
		if real, err := filepath.EvalSymlinks(r); err == nil {
			r = real
		}
		isSepRoot := r == string(os.PathSeparator) && strings.HasPrefix(target, r)
		if target == r || isSepRoot || strings.HasPrefix(target, r+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// =============================================================================
// URL & SSRF safety
// =============================================================================

// isURLParam reports whether lowKey names a URL or network endpoint parameter.
func isURLParam(lowKey string) bool {
	if _, ok := urlParamKeys[lowKey]; ok {
		return true
	}
	return strings.HasSuffix(lowKey, "_url") ||
		strings.HasSuffix(lowKey, "_uri") ||
		strings.HasSuffix(lowKey, "_endpoint") ||
		strings.HasSuffix(lowKey, "_webhook")
}

// isURLContext reports whether argument key/value v should be validated for
// URI schemes and SSRF destinations.
func isURLContext(lowKey, v string) bool {
	if isURLParam(lowKey) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(v))
	return strings.Contains(low, "://") ||
		strings.HasPrefix(low, "//") ||
		strings.HasPrefix(low, "data:") ||
		strings.HasPrefix(low, "javascript:") ||
		strings.HasPrefix(low, "vbscript:")
}

// checkURLSafety validates HTTP(S) schemes and rejects cloud metadata targets,
// private/link-local/CGNAT/multicast/unspecified IPs, legacy IPv4 encodings,
// and loopback destinations unless allowLoopback is true.
func checkURLSafety(v string, isExplicitURLKey, allowLoopback bool) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	low := strings.ToLower(trimmed)
	for _, badScheme := range disallowedURISchemes {
		if strings.HasPrefix(low, badScheme) {
			return fmt.Sprintf("disallowed URI scheme %q", badScheme)
		}
	}
	if strings.HasPrefix(trimmed, "//") {
		return "scheme-relative URI blocked"
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "malformed URI blocked"
	}
	if u.Scheme == "" {
		if isExplicitURLKey {
			return "URI missing scheme"
		}
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Sprintf("unsupported URI scheme %q", u.Scheme)
	}
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "URI missing host"
	}
	if host == "169.254.169.254" || host == "metadata.google.internal" || host == "metadata.goog" {
		return fmt.Sprintf("cloud metadata URI target %q blocked", host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return checkIPAddr(ip, host, allowLoopback)
	}
	if ip, ok := parseLegacyIPv4(host); ok {
		return checkIPAddr(ip, host, allowLoopback)
	}
	if (host == "localhost" || strings.HasSuffix(host, ".localhost")) && !allowLoopback {
		return "localhost URI target blocked"
	}
	return ""
}

// checkIPAddr enforces SSRF IP restrictions after stripping any IPv6 zone ID
// and unmapping IPv4-mapped IPv6 addresses.
func checkIPAddr(ip netip.Addr, host string, allowLoopback bool) string {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return fmt.Sprintf("invalid IP URI target %q blocked", host)
	}
	isSpecial := ip.IsUnspecified() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		metadataPrefix.Contains(ip)
	if isSpecial {
		return fmt.Sprintf("private/link-local IP URI target %q blocked", host)
	}
	if ip.IsLoopback() {
		if !allowLoopback {
			return fmt.Sprintf("loopback IP URI target %q blocked", host)
		}
		return ""
	}
	if ip.IsPrivate() || cgnatPrefix.Contains(ip) {
		return fmt.Sprintf("private/CGNAT IP URI target %q blocked", host)
	}
	return ""
}

// parseLegacyIPv4 parses historical `inet_aton` hex, octal, decimal, and
// 1-to-3-part shorthand IPv4 hostnames into a canonical IPv4 [netip.Addr].
func parseLegacyIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	var vals [4]uint64
	for i, part := range parts {
		if part == "" || strings.ContainsAny(part, "+-_") {
			return netip.Addr{}, false
		}
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
			if len(part) <= 2 {
				return netip.Addr{}, false
			}
			v, err = strconv.ParseUint(part[2:], 16, 64)
		case len(part) > 1 && part[0] == '0':
			v, err = strconv.ParseUint(part[1:], 8, 64)
		default:
			v, err = strconv.ParseUint(part, 10, 64)
		}
		if err != nil {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 {
			if v > 0xFF {
				return netip.Addr{}, false
			}
		} else {
			maxLast := (uint64(1) << (8 * (5 - len(parts)))) - 1
			if v > maxLast {
				return netip.Addr{}, false
			}
		}
		vals[i] = v
	}

	var addr [4]byte
	for i := 0; i < len(parts)-1; i++ {
		addr[i] = byte(vals[i])
	}
	last := vals[len(parts)-1]
	for j := 3; j >= len(parts)-1; j-- {
		addr[j] = byte(last)
		last >>= 8
	}
	return netip.AddrFrom4(addr), true
}

// =============================================================================
// Read-only SQL inspection
// =============================================================================

// isSQLParam reports whether lowKey explicitly names a SQL statement field.
func isSQLParam(lowKey string) bool {
	_, ok := sqlParamKeys[lowKey]
	return ok
}

// isSQLContext reports whether key lowKey or toolName requires read-only SQL
// enforcement on [core.Tier0Read] calls.
func isSQLContext(lowKey, toolName string) bool {
	if isSQLParam(lowKey) {
		return true
	}
	lowTool := strings.ToLower(toolName)
	return strings.Contains(lowTool, "sql") ||
		lowTool == "query" ||
		lowTool == "read_query" ||
		strings.HasPrefix(lowTool, "select_")
}

// checkReadOnlySQL blocks unclosed SQL comments, stacked statements, and
// write/DDL/exfiltration keywords on [core.Tier0Read] database tools.
func checkReadOnlySQL(v string) string {
	cleaned, closed := stripSQLComments(v)
	if !closed {
		return "unclosed SQL block comment blocked on TIER_0_READ tool"
	}
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return ""
	}

	// Block stacked queries (ignore a single trailing semicolon).
	withoutTrailingSemi := strings.TrimSpace(strings.TrimSuffix(cleaned, ";"))
	if strings.ContainsRune(withoutTrailingSemi, ';') {
		return "stacked SQL statements blocked on TIER_0_READ tool"
	}

	upper := strings.ToUpper(stripSQLStringLiterals(withoutTrailingSemi))
	if loc := sqlDangerousRe.FindString(upper); loc != "" {
		return fmt.Sprintf("write/DDL/exfil SQL keyword %q blocked on TIER_0_READ tool", loc)
	}
	return ""
}

// stripSQLStringLiterals replaces the contents of single-quoted and PostgreSQL
// dollar-quoted SQL string literals with empty quotes so benign text values
// (e.g., WHERE message = 'DROP TABLE is blocked') do not trigger DDL/write
// keyword false positives. Double-quoted identifiers are preserved intact.
func stripSQLStringLiterals(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); {
		switch v[i] {
		case '\'':
			b.WriteString("''")
			i++
			for i < len(v) {
				ch := v[i]
				i++
				if ch == '\\' && i < len(v) {
					i++
					continue
				}
				if ch == '\'' {
					if i < len(v) && v[i] == '\'' {
						i++
						continue
					}
					break
				}
			}
		case '$':
			if tag, ok := parseDollarTag(v[i:]); ok {
				b.WriteString("''")
				i += len(tag)
				endIdx := strings.Index(v[i:], tag)
				if endIdx >= 0 {
					i += endIdx + len(tag)
					continue
				}
				return b.String()
			}
			b.WriteByte(v[i])
			i++
		default:
			b.WriteByte(v[i])
			i++
		}
	}
	return b.String()
}

// stripSQLComments strips SQL line and block comments outside single-quoted,
// double-quoted, and PostgreSQL dollar-quoted literals, preserving MySQL
// conditional comment inner tokens while failing closed on unclosed `/*`.
func stripSQLComments(v string) (string, bool) {
	var b strings.Builder
	b.Grow(len(v))
	condDepth := 0

	for i := 0; i < len(v); {
		switch v[i] {
		case '\'':
			b.WriteByte(v[i])
			i++
			for i < len(v) {
				ch := v[i]
				b.WriteByte(ch)
				i++
				if ch == '\\' && i < len(v) {
					b.WriteByte(v[i])
					i++
					continue
				}
				if ch == '\'' {
					if i < len(v) && v[i] == '\'' {
						b.WriteByte(v[i])
						i++
						continue
					}
					break
				}
			}
		case '"':
			b.WriteByte(v[i])
			i++
			for i < len(v) {
				ch := v[i]
				b.WriteByte(ch)
				i++
				if ch == '"' {
					if i < len(v) && v[i] == '"' {
						b.WriteByte(v[i])
						i++
						continue
					}
					break
				}
			}
		case '$':
			if tag, ok := parseDollarTag(v[i:]); ok {
				b.WriteString(tag)
				i += len(tag)
				endIdx := strings.Index(v[i:], tag)
				if endIdx >= 0 {
					b.WriteString(v[i : i+endIdx+len(tag)])
					i += endIdx + len(tag)
					continue
				}
				b.WriteString(v[i:])
				i = len(v)
				continue
			}
			b.WriteByte(v[i])
			i++
		case '-':
			if i+1 < len(v) && v[i+1] == '-' {
				b.WriteByte(' ')
				i += 2
				for i < len(v) && v[i] != '\n' && v[i] != '\r' {
					i++
				}
				continue
			}
			b.WriteByte(v[i])
			i++
		case '#':
			b.WriteByte(' ')
			i++
			for i < len(v) && v[i] != '\n' && v[i] != '\r' {
				i++
			}
		case '/':
			if i+2 < len(v) && v[i+1] == '*' && v[i+2] == '!' {
				condDepth++
				b.WriteByte(' ')
				i += 3
				for i < len(v) && v[i] >= '0' && v[i] <= '9' {
					i++
				}
				continue
			}
			if i+1 < len(v) && v[i+1] == '*' {
				depth := 1
				i += 2
				for i < len(v) && depth > 0 {
					if i+1 < len(v) && v[i] == '/' && v[i+1] == '*' {
						depth++
						i += 2
						continue
					}
					if i+1 < len(v) && v[i] == '*' && v[i+1] == '/' {
						depth--
						i += 2
						continue
					}
					i++
				}
				if depth > 0 {
					return "", false
				}
				b.WriteByte(' ')
				continue
			}
			b.WriteByte(v[i])
			i++
		case '*':
			if condDepth > 0 && i+1 < len(v) && v[i+1] == '/' {
				condDepth--
				b.WriteByte(' ')
				i += 2
				continue
			}
			b.WriteByte(v[i])
			i++
		default:
			b.WriteByte(v[i])
			i++
		}
	}
	if condDepth > 0 {
		return "", false
	}
	return b.String(), true
}

// parseDollarTag parses a PostgreSQL dollar-quoting delimiter (`$$` or `$tag$`)
// at the start of s.
func parseDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if ch == '$' {
			return s[:i+1], true
		}
		isAlpha := (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_'
		isDigit := i > 1 && ch >= '0' && ch <= '9'
		if !isAlpha && !isDigit {
			return "", false
		}
	}
	return "", false
}

// =============================================================================
// Shell metacharacter inspection
// =============================================================================

// shouldCheckShellMetachars reports whether shell injection metacharacters
// should be blocked for parameter lowKey at tier.
func shouldCheckShellMetachars(lowKey string, tier core.BlastRadius) bool {
	if tier.Rank() >= core.Tier2Exec.Rank() {
		if _, isExplicitCode := execArgKeys[lowKey]; isExplicitCode {
			return false
		}
	}
	// Free-form document/prose/code-writing payload fields legitimately contain
	// punctuation such as `;`, `|`, `||`, or backticks (e.g. Go/Markdown).
	if _, isFreeform := freeformTextKeys[lowKey]; isFreeform {
		return false
	}
	return true
}

// checkShellMetachars scans v for command substitution, chaining,
// redirection, newline injection, or unescaped `&` (outside URLs).
func checkShellMetachars(v string, allowAmpersand bool) string {
	for _, token := range shellDangerousTokens {
		if strings.Contains(v, token) {
			return fmt.Sprintf("shell injection metacharacter %q blocked", token)
		}
	}
	if strings.ContainsAny(v, "\n\r") {
		return "shell newline separator blocked"
	}
	if strings.ContainsAny(v, ";|><") {
		return "shell command separator or redirection (';', '|', '>', '<') blocked"
	}
	if !allowAmpersand && strings.ContainsRune(v, '&') {
		return "shell background operator ('&') blocked"
	}
	return ""
}
