// Package authorization compiles Outpost's per-principal capability policy
// and evaluates allow/deny decisions.
//
// Policy matching is deny-overrides: if any matching deny rule applies, the
// capability is denied, regardless of allow rules. Otherwise any matching
// allow rule permits it. If no rule matches, the principal default (when set)
// decides, then the global default. The zero-value policy is deny.
package authorization

import (
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
)

// Subject identifies the principal making a request. Name is the verified
// agent name, or the fixed "stdio"/"anonymous" transport principal.
type Subject struct {
	Kind string
	Name string
}

// Subject kinds.
const (
	SubjectAgent     = "agent"
	SubjectStdio     = "stdio"
	SubjectAnonymous = "anonymous"
	SubjectUnknown   = "unknown"
)

// Agent returns an authenticated agent subject.
func Agent(name string) Subject { return Subject{Kind: SubjectAgent, Name: name} }

// Stdio returns the local stdio transport subject.
func Stdio() Subject { return Subject{Kind: SubjectStdio, Name: "stdio"} }

// Anonymous returns the unauthenticated HTTP subject.
func Anonymous() Subject { return Subject{Kind: SubjectAnonymous, Name: "anonymous"} }

// Unknown returns a fail-closed subject for an identity that cannot be mapped
// to a configured view. It is never populated with upstream capabilities.
func Unknown() Subject { return Subject{Kind: SubjectUnknown, Name: "unknown"} }

// Key is a stable map key that cannot collide with another subject kind.
func (s Subject) Key() string { return s.Kind + ":" + s.Name }

// Decision is the result of evaluating one capability.
type Decision struct {
	Allowed bool
	// Source describes which part of the policy decided: deny, allow,
	// principal-default or global-default.
	Source string
}

// Policy is a compiled authorization policy.
type Policy struct {
	defaultDecision string
	agents          map[string]compiledPrincipal
	stdio           compiledPrincipal
	anonymous       compiledPrincipal
}

type compiledPrincipal struct {
	defaultDecision string
	allow           []compiledRule
	deny            []compiledRule
}

type compiledRule struct {
	server string
	kinds  map[string]bool // nil means every kind
	names  []string
}

// New compiles a validated config policy. Invalid values are treated as deny.
func New(cfg config.Authorization) *Policy {
	p := &Policy{
		defaultDecision: cfg.Default,
		agents:          make(map[string]compiledPrincipal, len(cfg.Agents)),
	}
	if p.defaultDecision != config.AuthorizationAllow {
		p.defaultDecision = config.AuthorizationDeny
	}
	for name, principal := range cfg.Agents {
		p.agents[name] = compilePrincipal(cfg, principal)
	}
	p.stdio = compilePrincipal(cfg, cfg.Stdio)
	p.anonymous = compilePrincipal(cfg, cfg.Anonymous)
	return p
}

func compilePrincipal(cfg config.Authorization, p *config.AuthorizationPrincipal) compiledPrincipal {
	out := compiledPrincipal{}
	if p == nil {
		return out
	}
	switch p.Default {
	case config.AuthorizationAllow, config.AuthorizationDeny:
		out.defaultDecision = p.Default
	case "":
		// No principal default: fall back to the global default.
	default:
		// No validated config reaches this branch; an invalid value must
		// still fail closed rather than inherit an allow default.
		out.defaultDecision = config.AuthorizationDeny
	}
	for _, roleName := range p.Roles {
		role := cfg.Roles[roleName]
		if role == nil {
			continue
		}
		out.allow = append(out.allow, compileRules(role.Allow)...)
		out.deny = append(out.deny, compileRules(role.Deny)...)
	}
	out.allow = append(out.allow, compileRules(p.Allow)...)
	out.deny = append(out.deny, compileRules(p.Deny)...)
	return out
}

func compileRules(rules []config.AuthorizationRule) []compiledRule {
	out := make([]compiledRule, 0, len(rules))
	for _, rule := range rules {
		cr := compiledRule{
			server: rule.Server,
			names:  append([]string(nil), rule.Names...),
		}
		if len(rule.Kinds) > 0 {
			cr.kinds = make(map[string]bool, len(rule.Kinds))
			for _, kind := range rule.Kinds {
				cr.kinds[kind] = true
			}
		}
		out = append(out, cr)
	}
	return out
}

// Decide evaluates kind/server/name for subject. Name is the exposed item name
// for tools and prompts, the exposed URI for resources and templates, and
// empty for the server kind.
func (p *Policy) Decide(subject Subject, kind, server, name string) Decision {
	if p == nil || subject.Kind == SubjectUnknown {
		return Decision{Allowed: false, Source: "deny"}
	}
	principal := p.principal(subject)
	for _, rule := range principal.deny {
		if rule.matches(kind, server, name) {
			return Decision{Allowed: false, Source: "deny"}
		}
	}
	for _, rule := range principal.allow {
		if rule.matches(kind, server, name) {
			return Decision{Allowed: true, Source: "allow"}
		}
	}
	if principal.defaultDecision != "" {
		return Decision{
			Allowed: principal.defaultDecision == config.AuthorizationAllow,
			Source:  "principal-default",
		}
	}
	return Decision{
		Allowed: p.defaultDecision == config.AuthorizationAllow,
		Source:  "global-default",
	}
}

// Allowed is a shorthand for Decide(...).Allowed.
func (p *Policy) Allowed(subject Subject, kind, server, name string) bool {
	return p.Decide(subject, kind, server, name).Allowed
}

func (p *Policy) principal(subject Subject) compiledPrincipal {
	switch subject.Kind {
	case SubjectAgent:
		return p.agents[subject.Name]
	case SubjectStdio:
		return p.stdio
	case SubjectAnonymous:
		return p.anonymous
	default:
		return compiledPrincipal{}
	}
}

func (r compiledRule) matches(kind, server, name string) bool {
	if r.server == "*" {
		// A wildcard grants upstream servers, never Outpost's own
		// capabilities. Built-ins must be granted explicitly.
		if server == config.AuthorizationServerOutpost {
			return false
		}
	} else if r.server != server {
		return false
	}
	if r.kinds != nil && !r.kinds[kind] {
		return false
	}
	if kind == config.AuthorizationKindServer {
		// A named rule is a grant for specific exposed capabilities, not for
		// server-level metadata. Requiring an unnamed rule keeps a narrow tool
		// grant from widening into instructions, errors and integrity state.
		return len(r.names) == 0
	}
	if len(r.names) == 0 {
		return true
	}
	for _, pattern := range r.names {
		if Match(pattern, name) {
			return true
		}
	}
	return false
}

// Match reports whether value matches pattern. Only "*" is special; it matches
// any sequence, including the empty string. All other characters are literal.
func Match(pattern, value string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == value
	}
	// Iterative wildcard matching with backtracking to the most recent "*".
	var (
		p, v       int
		star       = -1
		starMatch  int
		patternLen = len(pattern)
		valueLen   = len(value)
	)
	for v < valueLen {
		switch {
		case p < patternLen && pattern[p] == '*':
			star = p
			starMatch = v
			p++
		case p < patternLen && pattern[p] == value[v]:
			p++
			v++
		case star >= 0:
			p = star + 1
			starMatch++
			v = starMatch
		default:
			return false
		}
	}
	for p < patternLen && pattern[p] == '*' {
		p++
	}
	return p == patternLen
}
