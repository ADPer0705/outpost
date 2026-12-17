package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/inspector"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// === Redactor ================================================================

// Redactor enforces outbound response size ceilings, blocks high-confidence
// secrets sent to untrusted upstreams or exfiltration sinks, and redacts
// vault secrets, standard credential patterns, and high-entropy strings.
//
// In the proxy, Redactor implements `interceptor.Interceptor` inside
// `interceptor.Pipeline` (`internal/daemon`) and supplies [Redactor.RedactText]
// as a reason scrubber to `internal/hitl`, `internal/daemon`, and
// `internal/multiplexer`.
//
// Redactor is safe for concurrent use: it reads dynamic settings via
// `getConfig()` on each call and guards its immutable *[Matcher] pointer with a
// `sync.RWMutex`.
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
// so newly added or rotated vault secrets are enforced without restarting.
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

// RedactText applies vault Aho-Corasick, structural credential regex, bounded
// Base64, and high-entropy token redaction to a plain string.
//
// In the proxy, `internal/daemon` passes RedactText as a scrubber callback to
// `internal/hitl` and `internal/multiplexer` so error and denial reasons do not
// expose secrets to clients or audit logs.
//
// RedactText is safe to call on a nil receiver or empty string, honors
// `DLPConfig.Enabled` (default true), and reads `EntropyThreshold` from
// `getConfig()` when available (falling back to 4.5 bits/char).
func (r *Redactor) RedactText(s string) string {
	if r == nil || s == "" {
		return s
	}
	dlpCfg := r.dlpConfig()
	if !config.BoolVal(dlpCfg.Enabled, true) {
		return s
	}
	r.mu.RLock()
	m := r.matcher
	r.mu.RUnlock()

	hits := make(map[string]struct{})
	out, _ := redactString(s, m, r.entropyThreshold(dlpCfg), hits)
	return out
}

// dlpConfig returns the latest [config.DLPConfig] from getConfig, or the zero
// config when r or getConfig is nil.
func (r *Redactor) dlpConfig() config.DLPConfig {
	if r == nil || r.getConfig == nil {
		return config.DLPConfig{}
	}
	if cfg := r.getConfig(); cfg != nil {
		return cfg.Security.DLP
	}
	return config.DLPConfig{}
}

// entropyThreshold returns the configured Shannon entropy cutoff or the 4.5
// bits/char default.
func (r *Redactor) entropyThreshold(dlpCfg config.DLPConfig) float64 {
	if dlpCfg.EntropyThreshold > 0 {
		return dlpCfg.EntropyThreshold
	}
	return defaultEntropyThreshold
}

// === Interceptor =============================================================

// Name returns the interceptor identifier `"dlp"`.
//
// In the proxy, `interceptor.Pipeline` uses Name for logging, audit
// attribution, and diagnostics. This value is constant and does not allocate.
func (r *Redactor) Name() string { return "dlp" }

// OnRequest inspects unwrapped `tools/call` arguments headed to untrusted
// upstreams or marked exfiltration sinks (`ExfilSink`) and blocks
// high-confidence outbound secrets (vault entries, `op_live_` tokens, or PEM
// private keys) with [core.ActionDeny] and [core.ErrCodeTaintExfil].
//
// Unlike [Redactor.OnResponse], high-entropy unknown strings are not blocked on
// requests to prevent false positives on code, hashes, or URLs. Disabled DLP
// config, trusted non-sink upstreams, non-`tools/call` methods, or empty
// arguments pass through with [core.ActionAllow].
func (r *Redactor) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if r == nil || call == nil || call.Method != "tools/call" || len(call.Arguments) == 0 {
		return core.Decision{Action: core.ActionAllow}
	}
	if call.UpstreamTrust != core.TrustUntrusted && !call.ExfilSink {
		return core.Decision{Action: core.ActionAllow}
	}
	if !config.BoolVal(r.dlpConfig().Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	r.mu.RLock()
	m := r.matcher
	r.mu.RUnlock()

	leaves := inspector.UnwrapArguments(call.Arguments)
	if len(leaves) == 0 {
		if kind, ok := detectHighConfidenceSecret(string(call.Arguments), m); ok {
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeTaintExfil,
				Reason: fmt.Sprintf("DLP blocked outbound %s secret in tool arguments", kind),
			}
		}
		return core.Decision{Action: core.ActionAllow}
	}
	for _, leaf := range leaves {
		for _, variant := range leaf.Variants {
			if kind, ok := detectHighConfidenceSecret(variant, m); ok {
				return core.Decision{
					Action: core.ActionDeny,
					Code:   core.ErrCodeTaintExfil,
					Reason: fmt.Sprintf(
						"DLP blocked outbound %s secret in tool arguments",
						kind,
					),
				}
			}
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

// OnResponse enforces `MaxResponseBytes` and recursively redacts vault
// secrets, credential regexes, bounded Base64 blobs, and high-entropy tokens
// in `resp.Result` and `resp.Error` (`Message` and `Data`).
//
// In the proxy, OnResponse runs on the reverse pass of `interceptor.Pipeline`
// after `internal/sanitizer` and before `internal/session` and
// `internal/taint`, letting downstream interceptors inspect
// `call.DynamicSensitivity` and `call.Labels["dlp_redacted"]`.
//
// Oversized payloads return [core.ActionDeny], [core.ErrCodeResponseBlocked]
// (-32004). Disabled config, nil receiver/response, or empty payloads pass
// through with [core.ActionAllow]; malformed or multi-value JSON payloads fall
// back to raw-text redaction (re-encoded as a JSON string, returning
// [core.ActionMutate] when redacted). JSON numbers are preserved via
// `UseNumber` and HTML escaping is disabled when re-encoding.
func (r *Redactor) OnResponse(
	_ context.Context,
	call *core.CallContext,
	resp *core.JSONRPCMessage,
) core.Decision {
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
			Reason: fmt.Sprintf(
				"response size %d exceeds max_response_bytes (%d)",
				totalBytes, maxBytes,
			),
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

// === JSON redaction ==========================================================

// redactRawJSON decodes raw JSON (preserving numbers) and recursively scrubs
// strings and keys, falling back to plain-text scrubbing for malformed or
// multi-value payloads.
func redactRawJSON(
	raw json.RawMessage,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
) (json.RawMessage, bool) {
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

// scrubMalformedJSON scrubs non-JSON or multi-value raw bytes as text and
// re-encodes the redacted result as a JSON string when secrets matched.
func scrubMalformedJSON(
	raw json.RawMessage,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
) (json.RawMessage, bool) {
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

// redactJSONValue traverses parsed JSON nodes deterministically and scrubs both
// object keys (resolving collisions suffixes safely) and scalar strings.
func redactJSONValue(
	v any,
	m *Matcher,
	threshold float64,
	hits map[string]struct{},
) (any, bool) {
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
