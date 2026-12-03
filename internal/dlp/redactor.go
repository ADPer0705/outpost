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
	"unicode"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

const (
	defaultMaxResponseBytes = 512 * 1024 // 512 KiB
	defaultEntropyThreshold = 4.5
	minHighEntropyTokenLen  = 24
	entropyTrimCutset       = "\"',;()[]{}"
)

type regexRule struct {
	kind        string
	re          *regexp.Regexp
	replacement string
}

var credentialRegexes = []regexRule{
	{kind: "pem_key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), replacement: "[REDACTED:pem_key]"},
	{kind: "aws_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), replacement: "[REDACTED:aws_key]"},
	{kind: "github_token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b`), replacement: "[REDACTED:github_token]"},
	{kind: "api_key", re: regexp.MustCompile(`\bsk-(?:canary-|proj-|live-|test-)?[A-Za-z0-9_-]{14,}\b`), replacement: "[REDACTED:api_key]"},
	{kind: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), replacement: "[REDACTED:slack_token]"},
	{kind: "google_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), replacement: "[REDACTED:google_key]"},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), replacement: "[REDACTED:jwt]"},
	{kind: "outpost_token", re: regexp.MustCompile(`\bop_live_[0-9a-fA-F]{32,}\b`), replacement: "[REDACTED:outpost_token]"},
	{kind: "uri_secret", re: regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)},
}

var hexOnlyRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)
var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Redactor enforces outbound response size ceilings and redacts vault secrets,
// standard credential patterns, and high-entropy strings.
//
// In the proxy, Redactor implements `interceptor.Interceptor` on the response
// path of `interceptor.Pipeline` (`internal/daemon`) and supplies
// [Redactor.RedactText] as a reason scrubber to `internal/hitl` and
// `internal/multiplexer`.
//
// Redactor is safe for concurrent use: it reads dynamic settings via
// `getConfig()` on each response and guards its immutable *[Matcher] pointer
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
// A nil receiver or nil vault is a no-op returning nil. If `vault.Snapshot()`
// fails, the existing matcher remains active and the error is returned.
func (r *Redactor) ReloadFromVault(vault *secrets.Vault) error {
	if r == nil || vault == nil {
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

func (r *Redactor) dlpConfig() config.DLPConfig {
	if r == nil || r.getConfig == nil {
		return config.DLPConfig{}
	}
	if cfg := r.getConfig(); cfg != nil {
		return cfg.Security.DLP
	}
	return config.DLPConfig{}
}

func (r *Redactor) entropyThreshold(dlpCfg config.DLPConfig) float64 {
	if dlpCfg.EntropyThreshold > 0 {
		return dlpCfg.EntropyThreshold
	}
	return defaultEntropyThreshold
}

// Name returns the interceptor identifier `"dlp"`.
//
// In the proxy, `interceptor.Pipeline` uses Name for logging, audit
// attribution, and diagnostics.
//
// This value is constant and does not allocate.
func (r *Redactor) Name() string { return "dlp" }

// OnRequest is a pass-through that always returns [core.ActionAllow].
//
// In the proxy, DLP inspects outbound tool responses rather than inbound
// requests, so this satisfies `interceptor.Interceptor` on the forward pipeline pass.
//
// Inbound argument inspection and secret-reference checks are handled by
// `internal/inspector` and `internal/taint`.
func (r *Redactor) OnRequest(_ context.Context, _ *core.CallContext) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

// OnResponse enforces `MaxResponseBytes` and recursively redacts vault
// secrets, credential regexes, and high-entropy tokens in `resp.Result` and
// `resp.Error` (`Message` and `Data`).
//
// In the proxy, OnResponse runs in the reverse pass of `interceptor.Pipeline`
// after `internal/sanitizer` and before `internal/session` and `internal/taint`,
// allowing downstream interceptors to observe `call.DynamicSensitivity` and
// `call.Labels["dlp_redacted"]`.
//
// Oversized payloads return [core.ActionDeny] with [core.ErrCodeResponseBlocked]
// (-32004). Disabled config, nil receiver/response, or empty payloads pass
// through with [core.ActionAllow]; malformed or multi-value JSON payloads fall
// back to raw-text redaction (re-encoded as a JSON string, returning
// [core.ActionMutate] when redacted). JSON numbers are preserved via
// `UseNumber` and HTML escaping is disabled when re-encoding.
func (r *Redactor) OnResponse(_ context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if r == nil || resp == nil || (len(resp.Result) == 0 && resp.Error == nil) {
		return core.Decision{Action: core.ActionAllow}
	}
	dlpCfg := r.dlpConfig()
	if !config.BoolVal(dlpCfg.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	maxBytes := dlpCfg.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	totalBytes := int64(len(resp.Result))
	if resp.Error != nil {
		totalBytes += int64(len(resp.Error.Message)) + int64(len(resp.Error.Data))
	}
	if totalBytes > maxBytes {
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeResponseBlocked,
			Reason: fmt.Sprintf("response size %d exceeds max_response_bytes (%d)", totalBytes, maxBytes),
		}
	}

	threshold := r.entropyThreshold(dlpCfg)

	r.mu.RLock()
	m := r.matcher
	r.mu.RUnlock()

	hits := make(map[string]struct{})
	changed := false

	if len(resp.Result) > 0 {
		if next, ok := redactRawJSON(resp.Result, m, threshold, hits); ok {
			resp.Result = next
			changed = true
		}
	}
	if resp.Error != nil {
		if resp.Error.Message != "" {
			if next, ok := redactString(resp.Error.Message, m, threshold, hits); ok {
				resp.Error.Message = next
				changed = true
			}
		}
		if len(resp.Error.Data) > 0 {
			if next, ok := redactRawJSON(resp.Error.Data, m, threshold, hits); ok {
				resp.Error.Data = next
				changed = true
			}
		}
	}
	if !changed {
		return core.Decision{Action: core.ActionAllow}
	}

	if call != nil {
		call.DynamicSensitivity = core.SensitivitySecret
		if call.Labels != nil {
			list := make([]string, 0, len(hits))
			for k := range hits {
				list = append(list, k)
			}
			sort.Strings(list)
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
// RedactText is safe to call on a nil receiver or empty string and reads
// `EntropyThreshold` from `getConfig()` when available (falling back to 4.5
// bits/char).
func (r *Redactor) RedactText(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	m := r.matcher
	r.mu.RUnlock()

	hits := make(map[string]struct{})
	out, _ := redactString(s, m, r.entropyThreshold(r.dlpConfig()), hits)
	return out
}

func redactRawJSON(raw json.RawMessage, m *Matcher, threshold float64, hits map[string]struct{}) (json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return scrubMalformedJSON(raw, m, threshold, hits)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return scrubMalformedJSON(raw, m, threshold, hits)
	}

	redactedVal, changed := redactJSONValue(val, m, threshold, hits)
	if !changed {
		return raw, false
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redactedVal); err != nil {
		return raw, false
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})), true
}

func scrubMalformedJSON(raw json.RawMessage, m *Matcher, threshold float64, hits map[string]struct{}) (json.RawMessage, bool) {
	scrubbed, ok := redactString(string(raw), m, threshold, hits)
	if !ok {
		return raw, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(scrubbed); err != nil {
		return raw, false
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})), true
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
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		keyChanged := false
		valChanged := false
		redactedKeys := make([]string, len(keys))
		redactedVals := make([]any, len(keys))
		for i, k := range keys {
			rk, kc := redactString(k, m, threshold, hits)
			nv, vc := redactJSONValue(x[k], m, threshold, hits)
			redactedKeys[i] = rk
			redactedVals[i] = nv
			if kc {
				keyChanged = true
			}
			if vc {
				valChanged = true
			}
		}
		if !keyChanged {
			if valChanged {
				for i, k := range keys {
					x[k] = redactedVals[i]
				}
			}
			return x, valChanged
		}
		rebuilt := make(map[string]any, len(keys))
		for i, rk := range redactedKeys {
			destKey := rk
			if _, exists := rebuilt[destKey]; exists {
				for n := 1; ; n++ {
					cand := fmt.Sprintf("%s_%d", rk, n)
					if _, taken := rebuilt[cand]; !taken {
						destKey = cand
						break
					}
				}
			}
			rebuilt[destKey] = redactedVals[i]
		}
		return rebuilt, true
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
			s = redactURISecrets(s, rule, hits)
			continue
		}
		next := rule.re.ReplaceAllString(s, rule.replacement)
		if next != s {
			s = next
			hits["regex:"+rule.kind] = struct{}{}
		}
	}

	s = redactHighEntropyTokens(s, entropyThresh, hits)
	return s, s != orig
}

func redactURISecrets(s string, rule regexRule, hits map[string]struct{}) string {
	matches := rule.re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	cursor := 0
	changed := false
	for _, idx := range matches {
		pwStart, pwEnd := idx[4], idx[5]
		pw := s[pwStart:pwEnd]
		if strings.HasPrefix(pw, "[REDACTED:") && strings.HasSuffix(pw, "]") {
			continue
		}
		if !changed {
			b.Grow(len(s))
		}
		b.WriteString(s[cursor:pwStart])
		b.WriteString("[REDACTED:uri_secret]")
		cursor = pwEnd
		hits["regex:"+rule.kind] = struct{}{}
		changed = true
	}
	if !changed {
		return s
	}
	b.WriteString(s[cursor:])
	return b.String()
}

func redactHighEntropyTokens(s string, threshold float64, hits map[string]struct{}) string {
	if len(s) < minHighEntropyTokenLen {
		return s
	}
	var b strings.Builder
	cursor := 0
	changed := false

	i := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.IsSpace(r) {
			i += size
			continue
		}
		tokStart := i
		i += size
		for i < len(s) {
			r, size = utf8.DecodeRuneInString(s[i:])
			if unicode.IsSpace(r) {
				break
			}
			i += size
		}
		tokEnd := i
		tok := s[tokStart:tokEnd]

		if strings.HasPrefix(strings.Trim(tok, "\"',;(){}"), "[REDACTED:") {
			continue
		}
		leftTrimmed := strings.TrimLeft(tok, entropyTrimCutset)
		lead := len(tok) - len(leftTrimmed)
		trimmed := strings.TrimRight(leftTrimmed, entropyTrimCutset)
		if len(trimmed) < minHighEntropyTokenLen {
			continue
		}
		if strings.Contains(trimmed, "://") || strings.HasPrefix(trimmed, "/") {
			if sub, ok := redactStructuredToken(trimmed, threshold, hits); ok {
				if !changed {
					b.Grow(len(s))
				}
				b.WriteString(s[cursor : tokStart+lead])
				b.WriteString(sub)
				cursor = tokStart + lead + len(trimmed)
				changed = true
			}
			continue
		}
		if uuidRe.MatchString(trimmed) || hexOnlyRe.MatchString(trimmed) {
			continue
		}
		if !hasMixedClasses(trimmed) {
			continue
		}
		if shannonEntropy(trimmed) > threshold {
			if !changed {
				b.Grow(len(s))
			}
			b.WriteString(s[cursor : tokStart+lead])
			b.WriteString("[REDACTED:high_entropy]")
			cursor = tokStart + lead + len(trimmed)
			hits["high_entropy"] = struct{}{}
			changed = true
		}
	}
	if !changed {
		return s
	}
	b.WriteString(s[cursor:])
	return b.String()
}

func redactStructuredToken(tok string, threshold float64, hits map[string]struct{}) (string, bool) {
	pos := 0
	if schemeIdx := strings.Index(tok, "://"); schemeIdx >= 0 {
		rest := tok[schemeIdx+3:]
		delimOffset := strings.IndexAny(rest, "/?#")
		if delimOffset < 0 {
			return tok, false
		}
		pos = schemeIdx + 3 + delimOffset
	}

	var b strings.Builder
	changed := false
	cursor := 0
	for pos < len(tok) {
		if isStructuredDelim(tok[pos]) {
			pos++
			continue
		}
		segStart := pos
		for pos < len(tok) && !isStructuredDelim(tok[pos]) {
			pos++
		}
		seg := tok[segStart:pos]
		if strings.HasPrefix(seg, "[REDACTED:") && strings.HasSuffix(seg, "]") {
			continue
		}
		if len(seg) < minHighEntropyTokenLen || uuidRe.MatchString(seg) || hexOnlyRe.MatchString(seg) || !hasMixedClasses(seg) {
			continue
		}
		if shannonEntropy(seg) > threshold {
			if !changed {
				b.Grow(len(tok))
			}
			b.WriteString(tok[cursor:segStart])
			b.WriteString("[REDACTED:high_entropy]")
			cursor = pos
			hits["high_entropy"] = struct{}{}
			changed = true
		}
	}
	if !changed {
		return tok, false
	}
	b.WriteString(tok[cursor:])
	return b.String(), true
}

func isStructuredDelim(c byte) bool {
	return c == '/' || c == '?' || c == '&' || c == '=' || c == '#'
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
		if hasLower+hasUpper+hasDigit >= 2 {
			return true
		}
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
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
