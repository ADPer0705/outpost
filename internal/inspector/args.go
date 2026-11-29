package inspector

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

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
		"cmd": {}, "command": {}, "shell_cmd": {}, "script": {}, "code": {}, "eval": {},
	}
	freeformTextKeys = map[string]struct{}{
		"content": {}, "contents": {}, "body": {}, "text": {}, "message": {},
		"description": {}, "markdown": {}, "note": {}, "notes": {}, "comment": {},
		"patch": {}, "diff": {}, "html": {}, "json": {}, "data": {},
		"query": {}, "q": {}, "prompt": {}, "title": {}, "summary": {},
	}
	sensitivePathFragments = []string{
		"/.ssh", "/.gnupg", "/.aws", "/.kube", "/.env",
		"/etc/shadow", "/etc/passwd", "/etc/sudoers",
		"master.key", "secrets.enc", "audit.key",
	}

	sqlBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	sqlLineCommentRe  = regexp.MustCompile(`--[^\r\n]*`)
	sqlDangerousRe    = regexp.MustCompile(`\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|GRANT|REVOKE|EXEC|EXECUTE|CALL|ATTACH|PRAGMA|VACUUM|COPY|LOAD_FILE|PG_READ_FILE|PG_LS_DIR)\b|\bINTO\s+(OUTFILE|DUMPFILE)\b`)
)

// ArgInspector recursively unwraps tool call arguments and blocks path
// traversal, sandbox escapes, SSRF/metadata URIs, DDL/DML SQL in read tools,
// and shell metacharacter injection.
//
// In the proxy, ArgInspector implements [core.Interceptor] on the forward
// (request) pass of [interceptor.Pipeline] (`internal/daemon`) after policy
// authorization and before `internal/taint` and `internal/session`.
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
// assembling [interceptor.Pipeline].
//
// getConfig must be non-nil and return a non-nil [*config.Config] when
// [ArgInspector.OnRequest] inspects `tools/call` arguments.
func NewArgInspector(getConfig func() *config.Config) *ArgInspector {
	return &ArgInspector{getConfig: getConfig}
}

// Name returns the interceptor identifier `"arg_inspector"`.
//
// In the proxy, [interceptor.Pipeline] uses Name for logging, audit
// attribution, and diagnostics.
//
// This value is constant and does not allocate.
func (a *ArgInspector) Name() string { return "arg_inspector" }

// OnRequest unwraps `call.Arguments` on `tools/call` requests and denies
// arguments containing null bytes, unsafe paths, SSRF/metadata URIs, write/DDL
// SQL on [core.Tier0Read] tools, or shell metacharacters.
//
// In the proxy, OnRequest runs in the forward pass of [interceptor.Pipeline]
// before `internal/taint` and `internal/session`, failing closed with
// [core.ActionDeny] and [core.ErrCodeArgInspection] (-32011) on violations.
//
// Non-`tools/call` methods, nil calls, and empty arguments pass through with
// [core.ActionAllow]; shell checks exempt `freeformTextKeys` and, on
// [core.Tier2Exec] or higher, `execArgKeys`.
func (a *ArgInspector) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if call == nil || call.Method != "tools/call" || len(call.Arguments) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}

	cfg := a.getConfig()
	uCfg, hasUCfg := cfg.Upstreams[call.UpstreamName]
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

			if isURLContext(lowKey, v) {
				if reason := checkURLSafety(v, uCfg.AllowLoopback); reason != "" {
					return denyArg(fmt.Sprintf("%s in %s", reason, leaf.JSONPath))
				}
			}

			if isSQLContext(lowKey, call.ToolName) && call.CompiledTier == core.Tier0Read {
				if reason := checkReadOnlySQL(v); reason != "" {
					return denyArg(fmt.Sprintf("%s in %s", reason, leaf.JSONPath))
				}
			} else if shouldCheckShellMetachars(lowKey, call.CompiledTier) {
				if reason := checkShellMetachars(v); reason != "" {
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
// This method satisfies [core.Interceptor] without inspecting resp or call.
func (a *ArgInspector) OnResponse(_ context.Context, _ *core.CallContext, _ *core.JSONRPCMessage) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

func denyArg(reason string) core.Decision {
	return core.Decision{
		Action: core.ActionDeny,
		Code:   core.ErrCodeArgInspection,
		Reason: reason,
	}
}

func isPathContext(lowKey, v string) bool {
	if _, ok := pathParamKeys[lowKey]; ok {
		return true
	}
	return strings.HasPrefix(v, "/") ||
		strings.HasPrefix(v, "./") ||
		strings.HasPrefix(v, "../") ||
		strings.HasPrefix(v, "~/") ||
		strings.HasPrefix(strings.ToLower(v), "file://") ||
		strings.Contains(v, "/../") ||
		strings.Contains(v, `\..\`)
}

func checkPathSafety(v string, tier core.BlastRadius, uCfg config.UpstreamConfig, hasUCfg bool) string {
	low := strings.ToLower(strings.TrimSpace(v))
	if strings.HasPrefix(low, "file://") {
		return "file:// URI path access denied"
	}

	// Detect explicit traversal segments before filepath.Clean removes them.
	normSep := strings.ReplaceAll(v, `\`, "/")
	for _, seg := range strings.Split(normSep, "/") {
		if seg == ".." {
			return fmt.Sprintf("path traversal segment '..' blocked (%q)", v)
		}
	}

	expanded := config.ExpandPath(v)
	cleaned := filepath.Clean(expanded)
	lowClean := strings.ToLower(cleaned)
	for _, frag := range sensitivePathFragments {
		if strings.Contains(lowClean, frag) {
			return fmt.Sprintf("access to sensitive path %q blocked", frag)
		}
	}

	if hasUCfg && uCfg.Sandbox.Enabled && filepath.IsAbs(cleaned) && (len(uCfg.Sandbox.ROBinds) > 0 || len(uCfg.Sandbox.RWBinds) > 0) {
		resolved := cleaned
		if real, err := filepath.EvalSymlinks(cleaned); err == nil {
			resolved = real
		} else if realParent, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
			resolved = filepath.Join(realParent, filepath.Base(cleaned))
		}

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

func underAnyRoot(target string, roots []string) bool {
	target = filepath.Clean(target)
	for _, root := range roots {
		r := filepath.Clean(root)
		if real, err := filepath.EvalSymlinks(r); err == nil {
			r = real
		}
		if target == r || strings.HasPrefix(target, r+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func isURLContext(lowKey, v string) bool {
	if _, ok := urlParamKeys[lowKey]; ok {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(v))
	return strings.Contains(low, "://") ||
		strings.HasPrefix(low, "data:") ||
		strings.HasPrefix(low, "javascript:") ||
		strings.HasPrefix(low, "vbscript:")
}

func checkURLSafety(v string, allowLoopback bool) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	low := strings.ToLower(trimmed)
	for _, badScheme := range []string{"file:", "data:", "gopher:", "dict:", "javascript:", "vbscript:", "php:", "expect:"} {
		if strings.HasPrefix(low, badScheme) {
			return fmt.Sprintf("disallowed URI scheme %q", badScheme)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Sprintf("unsupported URI scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "URI missing host"
	}
	if host == "169.254.169.254" || host == "metadata.google.internal" {
		return fmt.Sprintf("cloud metadata URI target %q blocked", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsPrivate() {
			return fmt.Sprintf("private/link-local IP URI target %q blocked", host)
		}
		if ip.IsLoopback() && !allowLoopback {
			return fmt.Sprintf("loopback IP URI target %q blocked", host)
		}
	} else if host == "localhost" && !allowLoopback {
		return "localhost URI target blocked"
	}
	return ""
}

func isSQLContext(lowKey, toolName string) bool {
	if _, ok := sqlParamKeys[lowKey]; ok {
		return true
	}
	lowTool := strings.ToLower(toolName)
	return strings.Contains(lowTool, "sql") || lowTool == "query" || lowTool == "read_query"
}

func checkReadOnlySQL(v string) string {
	cleaned := sqlBlockCommentRe.ReplaceAllString(v, " ")
	cleaned = sqlLineCommentRe.ReplaceAllString(cleaned, " ")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return ""
	}

	// Block stacked queries (ignore a single trailing semicolon).
	withoutTrailingSemi := strings.TrimSpace(strings.TrimSuffix(cleaned, ";"))
	if strings.ContainsRune(withoutTrailingSemi, ';') {
		return "stacked SQL statements blocked on TIER_0_READ tool"
	}

	upper := strings.ToUpper(withoutTrailingSemi)
	if loc := sqlDangerousRe.FindString(upper); loc != "" {
		return fmt.Sprintf("write/DDL/exfil SQL keyword %q blocked on TIER_0_READ tool", loc)
	}
	return ""
}

func shouldCheckShellMetachars(lowKey string, tier core.BlastRadius) bool {
	if tier.Rank() >= core.Tier2Exec.Rank() {
		if _, isExplicitCode := execArgKeys[lowKey]; isExplicitCode {
			return false
		}
	}
	// Free-form document/prose/code-writing payload fields legitimately contain
	// punctuation such as `;`, `|`, `||`, or backticks (e.g. Go/Markdown files).
	if _, isFreeform := freeformTextKeys[lowKey]; isFreeform {
		return false
	}
	return true
}

func checkShellMetachars(v string) string {
	for _, token := range []string{"$(", "&&", "||", "`"} {
		if strings.Contains(v, token) {
			return fmt.Sprintf("shell injection metacharacter %q blocked", token)
		}
	}
	if strings.ContainsRune(v, ';') || strings.ContainsRune(v, '|') {
		return "shell command separator (';' or '|') blocked"
	}
	return ""
}
