package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

const defaultMaxResponseBytes = 512 * 1024 // 512 KiB

type regexRule struct {
	kind string
	re   *regexp.Regexp
}

var credentialRegexes = []regexRule{
	{kind: "pem_key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{kind: "aws_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{kind: "github_token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{kind: "api_key", re: regexp.MustCompile(`\bsk-(?:canary-|proj-|live-|test-)?[A-Za-z0-9_-]{14,}\b`)},
	{kind: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{kind: "google_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{kind: "uri_secret", re: regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)},
}

var hexOnlyRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)
var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Redactor enforces outbound response size ceilings and redacts vault secrets,
// standard credential patterns, and high-entropy strings.
//
// In the proxy, Redactor implements [core.Interceptor] on the response path of
// [interceptor.Pipeline] (`internal/daemon`) and supplies [Redactor.RedactText]
// as a reason scrubber to `internal/hitl` and `internal/multiplexer`.
//
// Redactor is safe for concurrent use: it reads dynamic settings via
// `getConfig()` on each response and guards its immutable [*Matcher] pointer
// with a `sync.RWMutex`.
type Redactor struct {
	getConfig func() *config.Config

	mu      sync.RWMutex
	matcher *Matcher
}

// NewRedactor creates a Redactor using getConfig for runtime DLP settings and
// optionally compiles an initial vault [Matcher] if vault is non-nil.
//
// In the proxy, `internal/daemon` calls NewRedactor during server startup
// before registering the interceptor pipeline and reason scrubbers.
//
// If vault is non-nil and `vault.Snapshot()` fails, NewRedactor returns the
// error and aborts startup; passing a nil vault leaves vault matching disabled
// until [Redactor.ReloadFromVault] succeeds.
func NewRedactor(getConfig func() *config.Config, vault *secrets.Vault) (*Redactor, error) {
	r := &Redactor{getConfig: getConfig}
	if vault != nil {
		if err := r.ReloadFromVault(vault); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// ReloadFromVault snapshots all secrets from vault, compiles a new
// Aho-Corasick [Matcher], and atomically swaps it onto r.
//
// In the proxy, `internal/daemon` calls ReloadFromVault on config/SIGHUP reload
// so newly added or rotated vault secrets are redacted without restarting.
//
// A nil vault is a no-op returning nil. If `vault.Snapshot()` fails, the
// existing matcher remains active and the error is returned.
func (r *Redactor) ReloadFromVault(vault *secrets.Vault) error {
	if vault == nil {
		return nil
	}
	snap, err := vault.Snapshot()
	if err != nil {
		return err
	}
	m := BuildMatcher(snap)
	r.mu.Lock()
	r.matcher = m
	r.mu.Unlock()
	return nil
}

// Name returns the interceptor identifier `"dlp"`.
//
// In the proxy, [interceptor.Pipeline] uses Name for logging, audit
// attribution, and diagnostics.
//
// This value is constant and does not allocate.
func (r *Redactor) Name() string { return "dlp" }

// OnRequest is a pass-through that always returns [core.ActionAllow].
//
// In the proxy, DLP inspects outbound tool responses rather than inbound
// requests, so this satisfies [core.Interceptor] on the forward pipeline pass.
//
// Inbound argument inspection and secret-reference checks are handled by
// `internal/inspector` and `internal/taint`.
func (r *Redactor) OnRequest(_ context.Context, _ *core.CallContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

// OnResponse enforces `MaxResponseBytes` and recursively redacts vault
// secrets, credential regexes, and high-entropy tokens in `resp.Result`.
//
// In the proxy, OnResponse runs in the reverse pass of [interceptor.Pipeline]
// after `internal/sanitizer` and before `internal/session` and `internal/taint`,
// allowing downstream interceptors to observe `call.DynamicSensitivity` and
// `call.Labels["dlp_redacted"]`.
//
// Oversized payloads return [core.ActionDeny] with [core.ErrCodeResponseBlocked]
// (-32004). Disabled config, empty results, or non-JSON / multi-value payloads
// fail open with [core.ActionAllow]. JSON numbers are preserved via `UseNumber`
// and HTML escaping is disabled when re-encoding mutated results.
func (r *Redactor) OnResponse(_ context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if resp == nil || len(resp.Result) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}
	cfg := r.getConfig()
	dlpCfg := cfg.Security.DLP
	if !config.BoolVal(dlpCfg.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	maxBytes := dlpCfg.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	if int64(len(resp.Result)) > maxBytes {
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeResponseBlocked,
			Reason: fmt.Sprintf("response size %d exceeds max_response_bytes (%d)", len(resp.Result), maxBytes),
		}
	}

	threshold := dlpCfg.EntropyThreshold
	if threshold <= 0 {
		threshold = 4.5
	}

	dec := json.NewDecoder(bytes.NewReader(resp.Result))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return core.Decision{Action: core.ActionAllow}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return core.Decision{Action: core.ActionAllow}
	}

	r.mu.RLock()
	m := r.matcher
	r.mu.RUnlock()

	hits := make(map[string]struct{})
	redactedVal, changed := redactJSONValue(val, m, threshold, hits)
	if !changed {
		return core.Decision{Action: core.ActionAllow}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redactedVal); err != nil {
		return core.Decision{Action: core.ActionAllow}
	}
	resp.Result = json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))

	if call != nil {
		call.DynamicSensitivity = core.SensitivitySecret
		var list []string
		for k := range hits {
			list = append(list, k)
		}
		sort.Strings(list)
		if call.Labels != nil {
			call.Labels["dlp_redacted"] = strings.Join(list, ",")
		}
	}

	return core.Decision{
		Action: core.ActionMutate,
		Reason: fmt.Sprintf("DLP redacted %d secret pattern(s)", len(hits)),
	}
}

// RedactText applies vault Aho-Corasick, credential regex, and high-entropy
// token redaction to a plain string.
//
// In the proxy, `internal/daemon` passes RedactText as a scrubber callback to
// `internal/hitl` and `internal/multiplexer` so error and denial reasons do not
// expose secrets to clients or audit logs.
//
// RedactText is safe to call on a nil receiver or empty string and uses a
// fixed entropy threshold of 4.5 bits/char without reading `getConfig`.
func (r *Redactor) RedactText(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	m := r.matcher
	r.mu.RUnlock()

	hits := make(map[string]struct{})
	out, _ := redactString(s, m, 4.5, hits)
	return out
}

func redactJSONValue(v any, m *Matcher, threshold float64, hits map[string]struct{}) (any, bool) {
	switch x := v.(type) {
	case string:
		return redactString(x, m, threshold, hits)
	case []any:
		changed := false
		for i := range x {
			nv, c := redactJSONValue(x[i], m, threshold, hits)
			if c {
				x[i] = nv
				changed = true
			}
		}
		return x, changed
	case map[string]any:
		changed := false
		for k, val := range x {
			nv, c := redactJSONValue(val, m, threshold, hits)
			if c {
				x[k] = nv
				changed = true
			}
		}
		return x, changed
	default:
		return v, false
	}
}

func redactString(s string, m *Matcher, entropyThresh float64, hits map[string]struct{}) (string, bool) {
	orig := s
	if m != nil {
		red, keys := m.Redact(s)
		if len(keys) > 0 {
			s = red
			for _, k := range keys {
				hits["vault:"+k] = struct{}{}
			}
		}
	}

	for _, rule := range credentialRegexes {
		if rule.kind == "uri_secret" {
			next := rule.re.ReplaceAllString(s, "${1}[REDACTED:uri_secret]${3}")
			if next != s {
				s = next
				hits["regex:"+rule.kind] = struct{}{}
			}
			continue
		}
		next := rule.re.ReplaceAllString(s, "[REDACTED:"+rule.kind+"]")
		if next != s {
			s = next
			hits["regex:"+rule.kind] = struct{}{}
		}
	}

	s = redactHighEntropyTokens(s, entropyThresh, hits)
	return s, s != orig
}

func redactHighEntropyTokens(s string, threshold float64, hits map[string]struct{}) string {
	if len(s) < 24 {
		return s
	}
	tokens := strings.Fields(s)
	changed := false
	for i, tok := range tokens {
		trimmed := strings.Trim(tok, `"'`)
		trimmed = strings.Trim(trimmed, ",;()[]{}")
		if len(trimmed) < 24 || strings.HasPrefix(trimmed, "[REDACTED:") {
			continue
		}
		if strings.Contains(trimmed, "://") || strings.HasPrefix(trimmed, "/") || uuidRe.MatchString(trimmed) || hexOnlyRe.MatchString(trimmed) {
			continue
		}
		if !hasMixedClasses(trimmed) {
			continue
		}
		if shannonEntropy(trimmed) > threshold {
			tokens[i] = strings.Replace(tok, trimmed, "[REDACTED:high_entropy]", 1)
			hits["high_entropy"] = struct{}{}
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(tokens, " ")
}

func hasMixedClasses(s string) bool {
	var hasLower, hasUpper, hasDigit int
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = 1
		case r >= 'A' && r <= 'Z':
			hasUpper = 1
		case r >= '0' && r <= '9':
			hasDigit = 1
		}
	}
	return hasLower+hasUpper+hasDigit >= 3
}

func shannonEntropy(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
