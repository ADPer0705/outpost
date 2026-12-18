package cli

import (
	"slices"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// completionFunc is Cobra's ValidArgsFunction signature for positional CLI
// tab-completion callbacks.
type completionFunc func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective)

// firstArgCompletion wraps fn so Cobra completes only the first positional
// argument without falling back to filename completion.
func firstArgCompletion(fn func() []string) completionFunc {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return fn(), cobra.ShellCompDirectiveNoFileComp
	}
}

// sortedUpstreamNames loads [GlobalOpts].ConfigPath and returns sorted
// configured upstream names for shell completion.
func sortedUpstreamNames() []string {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// sortedClientIDs loads [GlobalOpts].ConfigPath and returns sorted configured
// client IDs for shell completion.
func sortedClientIDs() []string {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(cfg.Auth.Clients))
	for _, cl := range cfg.Auth.Clients {
		ids = append(ids, cl.ID)
	}
	slices.Sort(ids)
	return ids
}

// sortedPolicyNames loads [GlobalOpts].ConfigPath and returns sorted policy
// profile names for shell completion.
func sortedPolicyNames() []string {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Policies))
	for name := range cfg.Policies {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// sortedSecretNames opens the configured vault and returns sorted secret names
// for shell completion.
func sortedSecretNames() []string {
	v, err := openConfiguredVault()
	if err != nil {
		return nil
	}
	names, err := v.List()
	if err != nil {
		return nil
	}
	slices.Sort(names)
	return names
}

// Reusable positional first-argument completion callbacks for CLI subcommands.
var (
	completeUpstreamNames = firstArgCompletion(sortedUpstreamNames)
	completeClientIDs     = firstArgCompletion(sortedClientIDs)
	completePolicyNames   = firstArgCompletion(sortedPolicyNames)
	completeSecretNames   = firstArgCompletion(sortedSecretNames)
)
