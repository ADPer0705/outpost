package config

import (
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// =============================================================================
// Validation
// =============================================================================

// Validate checks structural, enum, duration, and cross-reference invariants
// across c without making security-severity judgments (which belong in
// internal/preflight).
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}

	if strings.TrimSpace(c.Server.Listen) != "" {
		if err := validateHostPort("server.listen", c.Server.Listen); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.Server.UIListen) != "" {
		if err := validateLoopbackHostPort("server.ui_listen", c.Server.UIListen); err != nil {
			return err
		}
	}
	if c.Server.MaxBodyBytes < 0 {
		return fmt.Errorf("server.max_body_bytes must be >= 0")
	}
	if err := validateNonEmptySliceEntries(
		"server.allowed_hosts", c.Server.AllowedHosts,
	); err != nil {
		return err
	}
	if err := validateNonEmptySliceEntries(
		"server.allowed_origins", c.Server.AllowedOrigins,
	); err != nil {
		return err
	}

	for _, name := range slices.Sorted(maps.Keys(c.Upstreams)) {
		if strings.TrimSpace(name) == "" ||
			name != strings.TrimSpace(name) ||
			strings.Contains(name, "__") {
			return fmt.Errorf(
				"invalid upstream name %q: must be trimmed, non-empty, without \"__\"",
				name,
			)
		}
		if err := validateUpstream(name, c.Upstreams[name]); err != nil {
			return err
		}
	}

	seenClients := make(map[string]struct{}, len(c.Auth.Clients))
	for i, cl := range c.Auth.Clients {
		if strings.TrimSpace(cl.ID) == "" || cl.ID != strings.TrimSpace(cl.ID) {
			return fmt.Errorf(
				"auth.clients[%d].id must be non-empty without surrounding whitespace",
				i,
			)
		}
		if _, dup := seenClients[cl.ID]; dup {
			return fmt.Errorf("duplicate client id %q", cl.ID)
		}
		seenClients[cl.ID] = struct{}{}
		if !strings.HasPrefix(cl.TokenHash, "sha256:") {
			return fmt.Errorf("client %q token_hash must have \"sha256:\" prefix", cl.ID)
		}
		rawHex := strings.TrimPrefix(cl.TokenHash, "sha256:")
		if len(rawHex) != 64 {
			return fmt.Errorf("client %q token_hash must be sha256:<64-hex-chars>", cl.ID)
		}
		for _, ch := range rawHex {
			if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
				return fmt.Errorf(
					"client %q token_hash must be lowercase hex sha256 digest",
					cl.ID,
				)
			}
		}
		if _, ok := c.Policies[cl.PolicyProfile]; !ok {
			return fmt.Errorf(
				"client %q references unknown policy_profile %q",
				cl.ID, cl.PolicyProfile,
			)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(c.Policies)) {
		if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
			return fmt.Errorf(
				"policy profile name %q must be non-empty without surrounding whitespace",
				name,
			)
		}
		prof := c.Policies[name]
		if err := validateEnum(
			"policies."+name+".default", prof.Default, false, "allow", "deny", "ask",
		); err != nil {
			return err
		}
		for i, rule := range prof.Rules {
			rulePrefix := fmt.Sprintf("policies.%s.rules[%d]", name, i)
			if strings.TrimSpace(rule.Upstream) == "" {
				return fmt.Errorf("%s.upstream must not be empty", rulePrefix)
			}
			if len(rule.Tools) == 0 {
				return fmt.Errorf("%s.tools must contain at least one pattern", rulePrefix)
			}
			for j, pat := range rule.Tools {
				if strings.TrimSpace(pat) == "" {
					return fmt.Errorf("%s.tools[%d] must not be empty", rulePrefix, j)
				}
			}
			if err := validateEnum(
				rulePrefix+".action", rule.Action, false, "allow", "deny", "ask",
			); err != nil {
				return err
			}
			if strings.TrimSpace(rule.MaxTier) != "" {
				if err := validateEnum(
					rulePrefix+".max_tier",
					strings.ToUpper(strings.TrimSpace(rule.MaxTier)),
					false,
					"TIER_0_READ", "TIER_1_WRITE", "TIER_2_EXEC", "TIER_3_DESTRUCTIVE",
				); err != nil {
					return err
				}
			}
		}
	}

	if c.Security.DLP.MaxResponseBytes < 0 {
		return fmt.Errorf("security.dlp.max_response_bytes must be >= 0")
	}
	if err := validateFiniteFloat(
		"security.dlp.entropy_threshold", c.Security.DLP.EntropyThreshold,
	); err != nil {
		return err
	}
	if c.Security.DLP.EntropyThreshold < 0 {
		return fmt.Errorf("security.dlp.entropy_threshold must be >= 0")
	}
	if err := validateFiniteFloat(
		"security.rate_limit.requests_per_sec", c.Security.RateLimit.RequestsPerSec,
	); err != nil {
		return err
	}
	if c.Security.RateLimit.RequestsPerSec < 0 {
		return fmt.Errorf("security.rate_limit.requests_per_sec must be >= 0")
	}
	if c.Security.RateLimit.Burst < 0 {
		return fmt.Errorf("security.rate_limit.burst must be >= 0")
	}
	if c.Security.RateLimit.LoopThreshold < 0 {
		return fmt.Errorf("security.rate_limit.loop_threshold must be >= 0")
	}
	if c.Security.Taint.PostUntrustedSinkCallBudget < 0 {
		return fmt.Errorf("security.taint.post_untrusted_sink_call_budget must be >= 0")
	}
	if err := validateFiniteFloat(
		"security.taint.semantic_suspend_threshold", c.Security.Taint.SemanticSuspendThreshold,
	); err != nil {
		return err
	}
	if c.Security.Taint.SemanticSuspendThreshold < 0 ||
		c.Security.Taint.SemanticSuspendThreshold > 1 {
		return fmt.Errorf("security.taint.semantic_suspend_threshold must be between 0 and 1")
	}
	if err := validateFiniteFloat(
		"security.taint.semantic_block_threshold", c.Security.Taint.SemanticBlockThreshold,
	); err != nil {
		return err
	}
	if c.Security.Taint.SemanticBlockThreshold < 0 ||
		c.Security.Taint.SemanticBlockThreshold > 1 {
		return fmt.Errorf("security.taint.semantic_block_threshold must be between 0 and 1")
	}
	if c.Security.Taint.SemanticSuspendThreshold > 0 &&
		c.Security.Taint.SemanticBlockThreshold > 0 &&
		c.Security.Taint.SemanticSuspendThreshold > c.Security.Taint.SemanticBlockThreshold {
		return fmt.Errorf(
			"security.taint.semantic_suspend_threshold must be <= semantic_block_threshold",
		)
	}

	for i, ar := range c.Security.AcceptedRisks {
		if strings.TrimSpace(ar.Code) == "" {
			return fmt.Errorf("security.accepted_risks[%d].code must not be empty", i)
		}
		target := strings.TrimSpace(ar.Target)
		if target == "" || strings.Contains(target, "*") {
			return fmt.Errorf(
				"security.accepted_risks[%d].target must be an exact path without wildcards",
				i,
			)
		}
		if strings.TrimSpace(ar.Reason) == "" {
			return fmt.Errorf("security.accepted_risks[%d].reason must not be empty", i)
		}
	}

	if err := validateEnum(
		"security.detector.fail_mode",
		c.Security.Detector.FailMode,
		true,
		"escalate", "closed", "open",
	); err != nil {
		return err
	}
	for _, d := range []struct {
		field string
		raw   string
	}{
		{"security.hitl.timeout", c.Security.HITL.Timeout},
		{"security.rate_limit.loop_window", c.Security.RateLimit.LoopWindow},
		{"security.rate_limit.idempotency_ttl", c.Security.RateLimit.IdempotencyTTL},
	} {
		if err := validatePositiveDuration(d.field, d.raw); err != nil {
			return err
		}
	}
	return nil
}

// validateUpstream validates transport, TLS, sandbox, lifecycle, and OAuth
// fields for a single named upstream configuration.
func validateUpstream(name string, u UpstreamConfig) error {
	prefix := "upstreams." + name
	for _, e := range []struct {
		field      string
		val        string
		allowEmpty bool
		allowed    []string
	}{
		{prefix + ".transport", u.Transport, false, []string{"stdio", "streamable_http"}},
		{prefix + ".trust", u.Trust, true, []string{"trusted", "semi_trusted", "untrusted"}},
		{
			prefix + ".sensitivity",
			u.Sensitivity,
			true,
			[]string{"public", "internal", "confidential", "secret"},
		},
		{prefix + ".lifecycle.mode", u.Lifecycle.Mode, true, []string{"eager", "on_demand"}},
	} {
		if err := validateEnum(e.field, e.val, e.allowEmpty, e.allowed...); err != nil {
			return err
		}
	}
	if u.Transport == "stdio" && strings.TrimSpace(u.Command) == "" {
		return fmt.Errorf("%s.command must not be empty for stdio transport", prefix)
	}
	if u.Transport == "streamable_http" {
		if strings.TrimSpace(u.URL) == "" {
			return fmt.Errorf("%s.url must not be empty for streamable_http transport", prefix)
		}
		if err := validateHTTPURL(prefix+".url", u.URL); err != nil {
			return err
		}
	}
	if (strings.TrimSpace(u.TLS.ClientCert) != "") != (strings.TrimSpace(u.TLS.ClientKey) != "") {
		return fmt.Errorf(
			"%s.tls.client_cert and %s.tls.client_key must both be set when configuring mTLS",
			prefix, prefix,
		)
	}
	if err := validateNonEmptySliceEntries(
		prefix+".sandbox.ro_binds", u.Sandbox.ROBinds,
	); err != nil {
		return err
	}
	if err := validateNonEmptySliceEntries(
		prefix+".sandbox.rw_binds", u.Sandbox.RWBinds,
	); err != nil {
		return err
	}
	if err := validateNonEmptySliceEntries(
		prefix+".sandbox.allowed_domains", u.Sandbox.AllowedDomains,
	); err != nil {
		return err
	}
	if u.Lifecycle.MaxRestarts < 0 {
		return fmt.Errorf("%s.lifecycle.max_restarts must be >= 0", prefix)
	}
	if u.Sandbox.MemoryMaxMB < 0 {
		return fmt.Errorf("%s.sandbox.memory_max_mb must be >= 0", prefix)
	}
	if u.Sandbox.MaxOpenFiles < 0 {
		return fmt.Errorf("%s.sandbox.max_open_files must be >= 0", prefix)
	}
	if u.OAuth != nil {
		if err := validateEnum(
			prefix+".oauth.grant_type",
			u.OAuth.GrantType,
			true,
			"client_credentials", "token_exchange",
		); err != nil {
			return err
		}
		if err := validateHTTPURL(prefix+".oauth.token_url", u.OAuth.TokenURL); err != nil {
			return err
		}
		if err := validateNonEmptySliceEntries(
			prefix+".oauth.scopes", u.OAuth.Scopes,
		); err != nil {
			return err
		}
		if u.OAuth.GrantType == "token_exchange" &&
			strings.TrimSpace(u.OAuth.SubjectToken) == "" {
			return fmt.Errorf(
				"%s.oauth.subject_token must not be empty for token_exchange", prefix,
			)
		}
	}
	if err := validatePositiveDuration(
		prefix+".lifecycle.idle_timeout", u.Lifecycle.IdleTimeout,
	); err != nil {
		return err
	}
	return validatePositiveDuration(prefix+".lifecycle.restart_window", u.Lifecycle.RestartWindow)
}

// validateHostPort ensures raw splits cleanly into host and a valid 0..65535
// TCP port number.
func validateHostPort(field, raw string) error {
	_, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid %s %q: port must be an integer between 0 and 65535", field, raw)
	}
	return nil
}

// validateLoopbackHostPort ensures raw is a valid host:port bound strictly to a
// loopback host (127.0.0.1, ::1, or localhost).
func validateLoopbackHostPort(field, raw string) error {
	if err := validateHostPort(field, raw); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(raw)
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" {
		return nil
	}
	return fmt.Errorf(
		"invalid %s %q: ui_listen host must be loopback (127.0.0.1, ::1, or localhost)",
		field, raw,
	)
}

// validateHTTPURL ensures raw parses as an http or https URL with a non-empty
// host component.
func validateHTTPURL(field, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid %s %q: must be an http or https URL with a host", field, raw)
	}
	return nil
}

// validateFiniteFloat rejects NaN and +/-Inf floating-point configuration
// values.
func validateFiniteFloat(field string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%s must be a finite number", field)
	}
	return nil
}

// validateNonEmptySliceEntries ensures every element in items contains
// non-whitespace text.
func validateNonEmptySliceEntries(field string, items []string) error {
	for i, item := range items {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("%s[%d] must not be empty", field, i)
		}
	}
	return nil
}

// validateEnum verifies val matches one of allowed (or is empty when
// allowEmpty is true).
func validateEnum(field, val string, allowEmpty bool, allowed ...string) error {
	if val == "" && allowEmpty {
		return nil
	}
	if slices.Contains(allowed, val) {
		return nil
	}
	return fmt.Errorf("invalid %s %q (allowed: %s)", field, val, strings.Join(allowed, ", "))
}

// validatePositiveDuration verifies an optional duration string parses via
// [time.ParseDuration] and is strictly positive when non-empty.
func validatePositiveDuration(field, raw string) error {
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	if d <= 0 {
		return fmt.Errorf("invalid %s %q: must be positive", field, raw)
	}
	return nil
}
