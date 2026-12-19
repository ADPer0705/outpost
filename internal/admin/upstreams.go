package admin

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

// =============================================================================
// Upstream Types
// =============================================================================

// UpstreamView combines declared UpstreamConfig from outpost.yaml with live
// supervisor status when the daemon is running.
type UpstreamView struct {
	Name   string                 `json:"name"`
	Config *config.UpstreamConfig `json:"config,omitempty"`
	Status control.UpstreamStatus `json:"status"`
}

// DeleteUpstreamResult reports the deleted upstream, live reload state, and
// any policy rules that still reference the removed upstream name.
type DeleteUpstreamResult struct {
	Name     string   `json:"name"`
	Reloaded bool     `json:"reloaded"`
	Warnings []string `json:"warnings"`
}

// =============================================================================
// Upstream Operations
// =============================================================================

// ValidateUpstreamName trims raw and verifies that it is non-empty and does
// not contain the MCP namespace separator "__".
func ValidateUpstreamName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || strings.Contains(name, "__") {
		return "", fmt.Errorf(
			"invalid upstream name %q: must be non-empty and must not contain \"__\"",
			raw,
		)
	}
	return name, nil
}

// ListUpstreams merges configured upstreams from outpost.yaml with live
// supervisor state when the daemon is reachable.
func (s *Service) ListUpstreams() ([]UpstreamView, bool, error) {
	if s == nil {
		return nil, false, errors.New("admin service is nil")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, false, err
	}

	liveByName, daemonOnline, err := s.fetchLiveUpstreams()
	if err != nil {
		return nil, false, err
	}

	seen := make(map[string]struct{}, len(cfg.Upstreams))
	list := make([]UpstreamView, 0, len(cfg.Upstreams))
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		seen[name] = struct{}{}
		uCfg := cfg.Upstreams[name]
		st, ok := liveByName[name]
		if !ok {
			st = control.UpstreamStatus{
				Name:      name,
				Transport: uCfg.Transport,
				State:     "offline",
			}
		}
		list = append(list, UpstreamView{
			Name:   name,
			Config: &uCfg,
			Status: st,
		})
	}
	for _, name := range slices.Sorted(maps.Keys(liveByName)) {
		if _, ok := seen[name]; !ok {
			list = append(list, UpstreamView{
				Name:   name,
				Status: liveByName[name],
			})
		}
	}
	return list, daemonOnline, nil
}

// GetUpstream returns the configured upstream and live supervisor status when
// available.
func (s *Service) GetUpstream(name string) (*UpstreamView, bool, error) {
	if s == nil {
		return nil, false, errors.New("admin service is nil")
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, false, errors.New("upstream name must not be empty")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, false, err
	}
	uCfg, ok := cfg.Upstreams[trimmed]
	if !ok {
		return nil, false, fmt.Errorf("upstream %q not found", trimmed)
	}

	liveByName, daemonOnline, err := s.fetchLiveUpstreams()
	if err != nil {
		return nil, false, err
	}
	st, exists := liveByName[trimmed]
	if !exists {
		st = control.UpstreamStatus{
			Name:      trimmed,
			Transport: uCfg.Transport,
			State:     "offline",
		}
	}
	return &UpstreamView{
		Name:   trimmed,
		Config: &uCfg,
		Status: st,
	}, daemonOnline, nil
}

// UpsertUpstream adds or replaces an upstream configuration under lock and
// reloads the running daemon unless noReload is true.
func (s *Service) UpsertUpstream(name string, u config.UpstreamConfig, isNew, noReload bool) (ApplyResult, error) {
	trimmed, err := ValidateUpstreamName(name)
	if err != nil {
		return ApplyResult{}, err
	}
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		_, exists := cfg.Upstreams[trimmed]
		if isNew && exists {
			return fmt.Errorf("upstream %q already exists", trimmed)
		}
		if !isNew && !exists {
			return fmt.Errorf("upstream %q not found", trimmed)
		}
		if cfg.Upstreams == nil {
			cfg.Upstreams = make(map[string]config.UpstreamConfig)
		}
		cfg.Upstreams[trimmed] = u
		return nil
	})
}

// DeleteUpstream removes name from outpost.yaml and collects warnings for any
// policy rules still referencing it.
func (s *Service) DeleteUpstream(name string, noReload bool) (*DeleteUpstreamResult, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, errors.New("upstream name must not be empty")
	}
	warnings := []string{}
	res, err := s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		if _, exists := cfg.Upstreams[trimmed]; !exists {
			return fmt.Errorf("upstream %q not found", trimmed)
		}
		delete(cfg.Upstreams, trimmed)

		for _, pName := range slices.Sorted(maps.Keys(cfg.Policies)) {
			for idx, rule := range cfg.Policies[pName].Rules {
				if strings.TrimSpace(rule.Upstream) == trimmed {
					warnings = append(warnings, fmt.Sprintf(
						"policy %q rule[%d] still references removed upstream %q",
						pName, idx, trimmed,
					))
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &DeleteUpstreamResult{
		Name:     trimmed,
		Reloaded: res.Reloaded,
		Warnings: warnings,
	}, nil
}

// UpstreamAction issues start, stop, or restart for name over the control socket.
func (s *Service) UpstreamAction(_ context.Context, name, action string) error {
	if s == nil {
		return errors.New("admin service is nil")
	}
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return errors.New("upstream name must not be empty")
	}
	trimmedAction := strings.ToLower(strings.TrimSpace(action))
	switch trimmedAction {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("unknown upstream action %q (allowed: start, stop, restart)", action)
	}
	client, err := s.ControlClient()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.UpstreamAction(trimmedName, trimmedAction)
}

func (s *Service) fetchLiveUpstreams() (map[string]control.UpstreamStatus, bool, error) {
	client, err := s.ControlClient()
	if err != nil {
		return nil, false, err
	}
	defer client.Close()

	live, err := client.Upstreams()
	if err != nil {
		if s.ExplicitSocket || !s.IsDaemonUnreachable(err) {
			return nil, false, err
		}
		return map[string]control.UpstreamStatus{}, false, nil
	}
	byName := make(map[string]control.UpstreamStatus, len(live))
	for _, u := range live {
		byName[u.Name] = u
	}
	return byName, true, nil
}
