package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// MaxSecretBytes bounds secret values written to the vault to 1 MiB.
const MaxSecretBytes = 1024 * 1024

var secretRefExtractRe = regexp.MustCompile(regexp.QuoteMeta(secrets.SecretPrefix) + `([A-Za-z0-9_.-]+)`)

// =============================================================================
// Access Types
// =============================================================================

// PolicyDetail describes a policy profile, its bound clients, and ordered rules.
type PolicyDetail struct {
	Name    string              `json:"name"`
	Default string              `json:"default"`
	Clients []string            `json:"clients"`
	Rules   []config.PolicyRule `json:"rules"`
}

// PolicyCheckResult extends control.PolicyCheckResponse with config-level
// diagnostic hints used by CLI warnings and the Web UI Policy Simulator.
type PolicyCheckResult struct {
	control.PolicyCheckResponse
	UnknownUpstream    bool   `json:"unknown_upstream,omitempty"`
	MatchedRuleMaxTier string `json:"matched_rule_max_tier,omitempty"`
}

// ClientCredentialResult returns a newly minted one-time Bearer token alongside
// the client's ID, policy binding, and live reload state.
type ClientCredentialResult struct {
	ID       string `json:"id"`
	Policy   string `json:"policy"`
	Token    string `json:"token"`
	Reloaded bool   `json:"reloaded"`
}

// SecretEntry describes a write-only vault secret name, its secret:// URI, and
// all upstream config paths referencing it. Plaintext values are never exposed.
type SecretEntry struct {
	Name         string   `json:"name"`
	Ref          string   `json:"ref"`
	ReferencedBy []string `json:"referenced_by"`
}

// =============================================================================
// Policy Operations
// =============================================================================

// ListPolicies returns all configured policy profiles sorted by name.
func (s *Service) ListPolicies() ([]PolicyDetail, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	bound := policyClientsMap(cfg)
	out := make([]PolicyDetail, 0, len(cfg.Policies))
	for _, name := range slices.Sorted(maps.Keys(cfg.Policies)) {
		prof := cfg.Policies[name]
		clients := bound[name]
		if clients == nil {
			clients = []string{}
		}
		rules := slices.Clone(prof.Rules)
		if rules == nil {
			rules = []config.PolicyRule{}
		}
		out = append(out, PolicyDetail{
			Name:    name,
			Default: prof.Default,
			Clients: clients,
			Rules:   rules,
		})
	}
	return out, nil
}

// GetPolicy returns full details for a single policy profile.
func (s *Service) GetPolicy(name string) (*PolicyDetail, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, errors.New("policy name must not be empty")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	prof, ok := cfg.Policies[trimmed]
	if !ok {
		return nil, fmt.Errorf("policy %q not found", trimmed)
	}
	rules := slices.Clone(prof.Rules)
	if rules == nil {
		rules = []config.PolicyRule{}
	}
	clients := policyClientsMap(cfg)[trimmed]
	if clients == nil {
		clients = []string{}
	}
	return &PolicyDetail{
		Name:    trimmed,
		Default: prof.Default,
		Clients: clients,
		Rules:   rules,
	}, nil
}

// UpsertPolicy creates (isNew=true) or updates (isNew=false) a policy profile's
// default fallback verdict.
func (s *Service) UpsertPolicy(name, defaultAction string, isNew, noReload bool) (ApplyResult, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ApplyResult{}, errors.New("policy name must not be empty")
	}
	def := strings.ToLower(strings.TrimSpace(defaultAction))
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		prof, exists := cfg.Policies[trimmed]
		if isNew {
			if exists {
				return fmt.Errorf("policy %q already exists", trimmed)
			}
			if cfg.Policies == nil {
				cfg.Policies = make(map[string]config.PolicyProfile)
			}
			cfg.Policies[trimmed] = config.PolicyProfile{
				Default: def,
				Rules:   []config.PolicyRule{},
			}
			return nil
		}
		if !exists {
			return fmt.Errorf("policy %q not found", trimmed)
		}
		prof.Default = def
		cfg.Policies[trimmed] = prof
		return nil
	})
}

// DeletePolicy deletes an unbound policy profile, refusing when clients still
// reference it.
func (s *Service) DeletePolicy(name string, noReload bool) (ApplyResult, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ApplyResult{}, errors.New("policy name must not be empty")
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		if _, exists := cfg.Policies[trimmed]; !exists {
			return fmt.Errorf("policy %q not found", trimmed)
		}
		if clients := policyClientsMap(cfg)[trimmed]; len(clients) > 0 {
			return fmt.Errorf(
				"cannot remove policy %q: still bound to client(s): %s",
				trimmed, strings.Join(clients, ", "),
			)
		}
		delete(cfg.Policies, trimmed)
		return nil
	})
}

// AddRule inserts rule at atIdx (or appends when atIdx == -1) into policyName.
func (s *Service) AddRule(policyName string, rule config.PolicyRule, atIdx int, noReload bool) (int, ApplyResult, error) {
	trimmed := strings.TrimSpace(policyName)
	if trimmed == "" {
		return 0, ApplyResult{}, errors.New("policy name must not be empty")
	}
	normRule, err := normalizePolicyRule(rule)
	if err != nil {
		return 0, ApplyResult{}, err
	}
	var insertedIdx int
	res, err := s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		prof, exists := cfg.Policies[trimmed]
		if !exists {
			return fmt.Errorf("policy %q not found", trimmed)
		}
		if atIdx == -1 {
			insertedIdx = len(prof.Rules)
			prof.Rules = append(prof.Rules, normRule)
		} else {
			if atIdx < 0 || atIdx > len(prof.Rules) {
				return fmt.Errorf("--at index %d out of range [0..%d]", atIdx, len(prof.Rules))
			}
			insertedIdx = atIdx
			prof.Rules = slices.Insert(prof.Rules, atIdx, normRule)
		}
		cfg.Policies[trimmed] = prof
		return nil
	})
	return insertedIdx, res, err
}

// UpdateRule replaces rule[index] on policyName.
func (s *Service) UpdateRule(policyName string, index int, rule config.PolicyRule, noReload bool) (ApplyResult, error) {
	trimmed := strings.TrimSpace(policyName)
	if trimmed == "" {
		return ApplyResult{}, errors.New("policy name must not be empty")
	}
	normRule, err := normalizePolicyRule(rule)
	if err != nil {
		return ApplyResult{}, err
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		prof, exists := cfg.Policies[trimmed]
		if !exists {
			return fmt.Errorf("policy %q not found", trimmed)
		}
		if index < 0 || index >= len(prof.Rules) {
			return fmt.Errorf(
				"rule index %d out of range for policy %q (len=%d)",
				index, trimmed, len(prof.Rules),
			)
		}
		prof.Rules[index] = normRule
		cfg.Policies[trimmed] = prof
		return nil
	})
}

// ReorderRules reorders rules in policyName according to order, which must be a
// valid permutation of 0..len(rules)-1.
func (s *Service) ReorderRules(policyName string, order []int, noReload bool) (ApplyResult, error) {
	trimmed := strings.TrimSpace(policyName)
	if trimmed == "" {
		return ApplyResult{}, errors.New("policy name must not be empty")
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		prof, exists := cfg.Policies[trimmed]
		if !exists {
			return fmt.Errorf("policy %q not found", trimmed)
		}
		if len(order) != len(prof.Rules) {
			return fmt.Errorf(
				"reorder length %d does not match rule count %d for policy %q",
				len(order), len(prof.Rules), trimmed,
			)
		}
		seen := make([]bool, len(order))
		reordered := make([]config.PolicyRule, len(order))
		for i, srcIdx := range order {
			if srcIdx < 0 || srcIdx >= len(prof.Rules) || seen[srcIdx] {
				return fmt.Errorf("invalid reorder permutation at position %d (index=%d)", i, srcIdx)
			}
			seen[srcIdx] = true
			reordered[i] = prof.Rules[srcIdx]
		}
		prof.Rules = reordered
		cfg.Policies[trimmed] = prof
		return nil
	})
}

// DeleteRule removes rule[index] from policyName.
func (s *Service) DeleteRule(policyName string, index int, noReload bool) (ApplyResult, error) {
	trimmed := strings.TrimSpace(policyName)
	if trimmed == "" {
		return ApplyResult{}, errors.New("policy name must not be empty")
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		prof, exists := cfg.Policies[trimmed]
		if !exists {
			return fmt.Errorf("policy %q not found", trimmed)
		}
		if index < 0 || index >= len(prof.Rules) {
			return fmt.Errorf(
				"rule index %d out of range for policy %q (len=%d)",
				index, trimmed, len(prof.Rules),
			)
		}
		prof.Rules = slices.Delete(prof.Rules, index, index+1)
		cfg.Policies[trimmed] = prof
		return nil
	})
}

// CheckPolicy dry-runs a tool invocation against configured policy rules.
func (s *Service) CheckPolicy(clientID, upstream, tool string) (*PolicyCheckResult, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	c := strings.TrimSpace(clientID)
	u := strings.TrimSpace(upstream)
	t := strings.TrimSpace(tool)
	if c == "" || u == "" || t == "" {
		return nil, errors.New("client-id, upstream, and tool must not be empty")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	_, knownUpstream := cfg.Upstreams[u]
	res := interceptor.EvaluatePolicy(cfg, c, u, t)
	var maxTier string
	if res.Allowed {
		maxTier = findRuleMaxTier(cfg, res.Profile, res.Rule)
	}
	return &PolicyCheckResult{
		PolicyCheckResponse: res,
		UnknownUpstream:     !knownUpstream,
		MatchedRuleMaxTier:  maxTier,
	}, nil
}

// =============================================================================
// Client Operations
// =============================================================================

// ListClients returns registered clients sorted by ID (TokenHash omitted via
// json:"-").
func (s *Service) ListClients() ([]config.ClientConfig, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	clients := slices.Clone(cfg.Auth.Clients)
	if clients == nil {
		clients = []config.ClientConfig{}
	}
	slices.SortFunc(clients, func(a, b config.ClientConfig) int {
		return strings.Compare(a.ID, b.ID)
	})
	return clients, nil
}

// AddClient registers clientID bound to policy and mints a one-time Bearer
// token (op_live_...).
func (s *Service) AddClient(clientID, policy string, noReload bool) (*ClientCredentialResult, error) {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		return nil, errors.New("client id must not be empty")
	}
	pol := strings.TrimSpace(policy)
	if pol == "" {
		return nil, errors.New("policy must not be empty")
	}

	var token string
	res, err := s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		if err := ensurePolicyExists(cfg, pol); err != nil {
			return err
		}
		if findClientIndex(cfg.Auth.Clients, cid) >= 0 {
			return fmt.Errorf("client %q already exists", cid)
		}
		var hashStr string
		var mintErr error
		token, hashStr, mintErr = mintBearerToken()
		if mintErr != nil {
			return mintErr
		}
		cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
			ID:            cid,
			TokenHash:     hashStr,
			PolicyProfile: pol,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &ClientCredentialResult{
		ID:       cid,
		Policy:   pol,
		Token:    token,
		Reloaded: res.Reloaded,
	}, nil
}

// SetClientPolicy rebinds an existing client to policy.
func (s *Service) SetClientPolicy(clientID, policy string, noReload bool) (ApplyResult, error) {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		return ApplyResult{}, errors.New("client id must not be empty")
	}
	pol := strings.TrimSpace(policy)
	if pol == "" {
		return ApplyResult{}, errors.New("--policy must not be empty")
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		idx := findClientIndex(cfg.Auth.Clients, cid)
		if idx < 0 {
			return fmt.Errorf("client %q not found", cid)
		}
		if err := ensurePolicyExists(cfg, pol); err != nil {
			return err
		}
		cfg.Auth.Clients[idx].PolicyProfile = pol
		return nil
	})
}

// RotateClientToken mints a fresh Bearer token for clientID while preserving
// its policy binding.
func (s *Service) RotateClientToken(clientID string, noReload bool) (*ClientCredentialResult, error) {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		return nil, errors.New("client id must not be empty")
	}
	var token, pol string
	res, err := s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		idx := findClientIndex(cfg.Auth.Clients, cid)
		if idx < 0 {
			return fmt.Errorf("client %q not found", cid)
		}
		var hashStr string
		var mintErr error
		token, hashStr, mintErr = mintBearerToken()
		if mintErr != nil {
			return mintErr
		}
		cfg.Auth.Clients[idx].TokenHash = hashStr
		pol = cfg.Auth.Clients[idx].PolicyProfile
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &ClientCredentialResult{
		ID:       cid,
		Policy:   pol,
		Token:    token,
		Reloaded: res.Reloaded,
	}, nil
}

// DeleteClient revokes clientID from auth.clients.
func (s *Service) DeleteClient(clientID string, noReload bool) (ApplyResult, error) {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		return ApplyResult{}, errors.New("client id must not be empty")
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		idx := findClientIndex(cfg.Auth.Clients, cid)
		if idx < 0 {
			return fmt.Errorf("client %q not found", cid)
		}
		cfg.Auth.Clients = slices.Delete(cfg.Auth.Clients, idx, idx+1)
		return nil
	})
}

// =============================================================================
// Vault Operations (Write-Only)
// =============================================================================

// ValidateUserSecretName verifies that name is valid and not reserved
// (__outpost_*).
func ValidateUserSecretName(name string) error {
	if err := secrets.ValidateName(name); err != nil {
		return err
	}
	if secrets.IsReservedName(name) {
		return fmt.Errorf("secret name %q is reserved for internal Outpost use", name)
	}
	return nil
}

// ListSecrets returns sorted user-managed secret names and their config
// references without ever reading or decrypting secret values.
func (s *Service) ListSecrets() ([]SecretEntry, error) {
	vault, cfg, err := s.OpenVault()
	if err != nil {
		return nil, err
	}
	keys, err := vault.List()
	if err != nil {
		return nil, err
	}
	refs := discoverSecretReferences(cfg)

	visible := make([]string, 0, len(keys))
	for _, k := range keys {
		if !secrets.IsReservedName(k) {
			visible = append(visible, k)
		}
	}
	slices.Sort(visible)

	entries := make([]SecretEntry, 0, len(visible))
	for _, k := range visible {
		r := refs[k]
		if r == nil {
			r = []string{}
		}
		entries = append(entries, SecretEntry{
			Name:         k,
			Ref:          secrets.SecretPrefix + k,
			ReferencedBy: r,
		})
	}
	return entries, nil
}

// SetSecret validates name and value and stores the secret in the vault. Unless
// noReload is true, it also triggers TryReloadDaemon so a running daemon's DLP
// redactor picks up the new secret immediately.
func (s *Service) SetSecret(name, value string, noReload bool) (ApplyResult, error) {
	var res ApplyResult
	if err := ValidateUserSecretName(name); err != nil {
		return res, err
	}
	if value == "" {
		return res, errors.New("secret value must not be empty")
	}
	if len(value) > MaxSecretBytes {
		return res, errors.New("secret value exceeds 1 MiB limit")
	}
	vault, _, err := s.OpenVault()
	if err != nil {
		return res, err
	}
	if err := vault.Set(name, value); err != nil {
		return res, err
	}
	if noReload {
		return res, nil
	}
	reloaded, reloadErr := s.TryReloadDaemon()
	res.Reloaded = reloaded
	if reloadErr != nil {
		return res, fmt.Errorf("secret stored, but live reload failed: %w", reloadErr)
	}
	return res, nil
}

// DeleteSecret validates that name is a non-reserved user key and deletes it
// from the configured vault.
func (s *Service) DeleteSecret(name string) error {
	if err := ValidateUserSecretName(name); err != nil {
		return err
	}
	vault, _, err := s.OpenVault()
	if err != nil {
		return err
	}
	return vault.Delete(name)
}

// =============================================================================
// Helpers
// =============================================================================

// PolicyClientsMap groups sorted client IDs by trimmed policy profile name.
func PolicyClientsMap(cfg *config.Config) map[string][]string {
	return policyClientsMap(cfg)
}

func policyClientsMap(cfg *config.Config) map[string][]string {
	out := make(map[string][]string)
	for _, cl := range cfg.Auth.Clients {
		prof := strings.TrimSpace(cl.PolicyProfile)
		out[prof] = append(out[prof], cl.ID)
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out
}

func normalizePolicyRule(rule config.PolicyRule) (config.PolicyRule, error) {
	trimmedTools := make([]string, 0, len(rule.Tools))
	for i, rawPat := range rule.Tools {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			return config.PolicyRule{}, fmt.Errorf("--tool pattern at index %d must not be empty", i)
		}
		trimmedTools = append(trimmedTools, pat)
	}
	return config.PolicyRule{
		Upstream: strings.TrimSpace(rule.Upstream),
		Tools:    trimmedTools,
		Action:   strings.ToLower(strings.TrimSpace(rule.Action)),
		MaxTier:  strings.ToUpper(strings.TrimSpace(rule.MaxTier)),
	}, nil
}

// FindRuleMaxTier extracts the configured MaxTier for a "rule[N] (...)"
// match descriptor returned by interceptor.EvaluatePolicy, or "" if none.
func FindRuleMaxTier(cfg *config.Config, profileName, ruleDesc string) string {
	return findRuleMaxTier(cfg, profileName, ruleDesc)
}

// MintBearerToken generates a 24-byte CSPRNG op_live_<hex> Bearer token
// alongside its lowercase sha256:<hex> digest.
func MintBearerToken() (token, tokenHash string, err error) {
	return mintBearerToken()
}

// EnsurePolicyExists verifies that policy is present in cfg.Policies.
func EnsurePolicyExists(cfg *config.Config, policy string) error {
	return ensurePolicyExists(cfg, policy)
}

// FindClientIndex returns the index of clientID inside clients, or -1 if absent.
func FindClientIndex(clients []config.ClientConfig, clientID string) int {
	return findClientIndex(clients, clientID)
}

func findRuleMaxTier(cfg *config.Config, profileName, ruleDesc string) string {
	if cfg == nil || profileName == "" || !strings.HasPrefix(ruleDesc, "rule[") {
		return ""
	}
	prof, ok := cfg.Policies[profileName]
	if !ok {
		return ""
	}
	endIdx := strings.IndexByte(ruleDesc, ']')
	if endIdx <= len("rule[") {
		return ""
	}
	idx, err := strconv.Atoi(ruleDesc[len("rule["):endIdx])
	if err != nil || idx < 0 || idx >= len(prof.Rules) {
		return ""
	}
	return strings.TrimSpace(prof.Rules[idx].MaxTier)
}

func mintBearerToken() (token, tokenHash string, err error) {
	raw := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", "", err
	}
	token = "op_live_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	tokenHash = "sha256:" + hex.EncodeToString(sum[:])
	return token, tokenHash, nil
}

func ensurePolicyExists(cfg *config.Config, policy string) error {
	if _, ok := cfg.Policies[policy]; ok {
		return nil
	}
	available := slices.Sorted(maps.Keys(cfg.Policies))
	if len(available) == 0 {
		return fmt.Errorf("unknown policy %q (no policies defined in config)", policy)
	}
	return fmt.Errorf("unknown policy %q (available: %s)", policy, strings.Join(available, ", "))
}

func findClientIndex(clients []config.ClientConfig, clientID string) int {
	for i, c := range clients {
		if c.ID == clientID {
			return i
		}
	}
	return -1
}

func discoverSecretReferences(cfg *config.Config) map[string][]string {
	refs := make(map[string][]string)
	if cfg == nil {
		return refs
	}
	addRefs := func(path, val string) {
		for _, match := range secretRefExtractRe.FindAllStringSubmatch(val, -1) {
			if len(match) == 2 {
				name := match[1]
				if !slices.Contains(refs[name], path) {
					refs[name] = append(refs[name], path)
				}
			}
		}
	}
	for _, uName := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		u := cfg.Upstreams[uName]
		for _, k := range slices.Sorted(maps.Keys(u.Env)) {
			addRefs("upstreams."+uName+".env."+k, u.Env[k])
		}
		for _, k := range slices.Sorted(maps.Keys(u.Headers)) {
			addRefs("upstreams."+uName+".headers."+k, u.Headers[k])
		}
		if u.OAuth != nil {
			addRefs("upstreams."+uName+".oauth.client_secret", u.OAuth.ClientSecret)
			addRefs("upstreams."+uName+".oauth.subject_token", u.OAuth.SubjectToken)
		}
	}
	for name := range refs {
		slices.Sort(refs[name])
	}
	return refs
}
