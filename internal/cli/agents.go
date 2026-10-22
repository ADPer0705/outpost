// ============================================================================
// File: agents.go
// Purpose: Implement the "outpost agent" command group.
// ============================================================================

package cli

import (
	"fmt"
	"slices"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

// ============================================================================
// Section: Command group
// ============================================================================

// agentCommands is the subcommand registry for "outpost agent".
var agentCommands = []subcommand{
	{name: "add", summary: "add an agent identity", usage: "outpost agent add <name>", run: (*App).agentAdd},
	{name: "list", aliases: []string{"ls"}, summary: "list agent identities", usage: "outpost agent list [--config FILE]", run: (*App).agentList},
	{name: "rotate", summary: "replace an agent token", usage: "outpost agent rotate <name>", run: (*App).agentRotate},
	{name: "remove", aliases: []string{"rm"}, summary: "remove an agent identity", usage: "outpost agent remove <name>", run: (*App).agentRemove},
}

// agent dispatches the "outpost agent" subcommands.
func (a *App) agent(args []string) error {
	return a.runSubcommands("agent", args, agentCommands)
}

// ============================================================================
// Section: Subcommands
// ============================================================================

// agentAdd creates an agent identity, stores only the token hash, and prints
// the generated token once.
func (a *App) agentAdd(args []string) error {
	fs := newFlagSet("agent add")
	var common commonFlags
	common.register(fs)
	name, err := parseOne(fs, args, "agent name", "outpost agent add <name>")
	if err != nil {
		return err
	}

	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	for _, existing := range cfg.Agents {
		if existing.Name == name {
			return fmt.Errorf("agent %q already exists", name)
		}
	}

	token, err := credential.NewToken(name)
	if err != nil {
		return err
	}
	hash, err := credential.HashToken(token)
	if err != nil {
		return err
	}
	cfg.Agents = append(cfg.Agents, config.Agent{Name: name, TokenHash: hash})
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(a.out, "added agent %q\ntoken: %s\n", name, token); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(a.out, "store this token securely; it cannot be recovered."); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(a.out, "agent %q has no upstream capabilities until authorization grants them\n", name); err != nil {
		return err
	}
	return nil
}

// agentList prints the configured agent names and token storage type.
func (a *App) agentList(args []string) error {
	fs := newFlagSet("agent list")
	var common commonFlags
	common.register(fs)
	if err := parseFlags(fs, args, "outpost agent list [--config FILE]"); err != nil {
		return err
	}
	cfg, _, err := common.load(false)
	if err != nil {
		return err
	}
	w := newTable(a.out)
	if _, err := fmt.Fprintln(w, "NAME\tTOKEN"); err != nil {
		return err
	}
	for _, agent := range cfg.Agents {
		if _, err := fmt.Fprintf(w, "%s\targon2id\n", agent.Name); err != nil {
			return err
		}
	}
	return w.Flush()
}

// agentRotate generates a new token for the named agent and invalidates the
// previous token.
func (a *App) agentRotate(args []string) error {
	fs := newFlagSet("agent rotate")
	var common commonFlags
	common.register(fs)
	name, err := parseOne(fs, args, "agent name", "outpost agent rotate <name>")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(cfg.Agents, func(agent config.Agent) bool {
		return agent.Name == name
	})
	if idx < 0 {
		return fmt.Errorf("unknown agent %q", name)
	}

	token, err := credential.NewToken(name)
	if err != nil {
		return err
	}
	hash, err := credential.HashToken(token)
	if err != nil {
		return err
	}
	cfg.Agents[idx].TokenHash = hash
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(a.out, "rotated token for agent %q\ntoken: %s\n", name, token); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(a.out, "store this token securely; it cannot be recovered."); err != nil {
		return err
	}
	return nil
}

// agentRemove removes the named agent from the config.
func (a *App) agentRemove(args []string) error {
	fs := newFlagSet("agent remove")
	var common commonFlags
	common.register(fs)
	name, err := parseOne(fs, args, "agent name", "outpost agent remove <name>")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(cfg.Agents, func(agent config.Agent) bool {
		return agent.Name == name
	})
	if idx < 0 {
		return fmt.Errorf("unknown agent %q", name)
	}
	cfg.Agents = slices.DeleteFunc(cfg.Agents, func(agent config.Agent) bool {
		return agent.Name == name
	})
	if cfg.Authorization.Agents != nil {
		delete(cfg.Authorization.Agents, name)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "removed agent %q\n", name)
	return err
}
