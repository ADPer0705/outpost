// ============================================================================
// File: credentials.go
// Purpose: Implement the "outpost credential" command group.
// ============================================================================

package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

// ============================================================================
// Section: Command group
// ============================================================================

// credentialCommands is the subcommand registry for "outpost credential".
var credentialCommands = []subcommand{
	{
		name:    "add",
		summary: "declare an environment or file credential",
		usage:   "outpost credential add [flags] <name>",
		run:     (*App).credentialAdd,
	},
	{
		name:    "list",
		aliases: []string{"ls"},
		summary: "list declared credentials",
		usage:   "outpost credential list [--config FILE]",
		run:     (*App).credentialList,
	},
	{
		name:    "remove",
		aliases: []string{"rm"},
		summary: "remove a credential declaration",
		usage:   "outpost credential remove <name>",
		run:     (*App).credentialRemove,
	},
}

// credential dispatches the "outpost credential" subcommands.
func (a *App) credential(args []string) error {
	return a.runSubcommands("credential", args, credentialCommands)
}

// ============================================================================
// Section: Subcommands
// ============================================================================

// credentialAdd declares where a secret lives. It never reads or prints the
// secret value.
func (a *App) credentialAdd(args []string) error {
	fs := newFlagSet("credential add")
	var common commonFlags
	common.register(fs)
	envName := fs.String("env", "", "environment variable that holds the secret")
	filePath := fs.String("file", "", "file that holds the secret (absolute path)")
	force := fs.Bool("force", false, "replace an existing declaration")
	name, err := parseOne(fs, args, "credential name", "outpost credential add [--env VAR|--file PATH] <name>")
	if err != nil {
		return err
	}
	if (*envName == "") == (*filePath == "") {
		return usageErrorf("credential add: supply exactly one of --env or --file")
	}
	if !credential.ValidName(name) {
		return fmt.Errorf("invalid credential name %q (allowed: letters, digits, _, . and -, starting with a letter or digit)", name)
	}

	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	if _, exists := cfg.Credentials[name]; exists && !*force {
		return fmt.Errorf("credential %q already exists (use --force to replace it)", name)
	}
	decl := &config.Credential{}
	if *envName != "" {
		decl.Source = config.CredentialSourceEnv
		decl.Name = *envName
	} else {
		if !filepath.IsAbs(*filePath) {
			return usageErrorf("credential add: --file must be an absolute path")
		}
		decl.Source = config.CredentialSourceFile
		decl.Path = filepath.Clean(*filePath)
	}
	cfg.Credentials[name] = decl
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	if decl.Source == config.CredentialSourceEnv {
		if value, ok := os.LookupEnv(decl.Name); !ok || value == "" {
			fmt.Fprintf(a.err, "warning: environment variable %s is not set; Outpost resolves it when connecting.\n", decl.Name)
		}
		fmt.Fprintf(a.out, "added credential %q (environment variable %s)\n", name, decl.Name)
	} else {
		if info, statErr := os.Stat(decl.Path); statErr != nil {
			fmt.Fprintf(a.err, "warning: credential file %s does not exist yet; Outpost resolves it when connecting.\n", decl.Path)
		} else if info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(a.err, "warning: credential file %s is accessible by group or others; chmod 600 is recommended.\n", decl.Path)
		}
		fmt.Fprintf(a.out, "added credential %q (file %s)\n", name, decl.Path)
	}
	return nil
}

// credentialList prints source locations and whether each source is currently
// available. Secret values are never read into the output.
func (a *App) credentialList(args []string) error {
	fs := newFlagSet("credential list")
	var common commonFlags
	common.register(fs)
	if err := parseFlags(fs, args, "outpost credential list [--config FILE]"); err != nil {
		return err
	}
	cfg, _, err := common.load(false)
	if err != nil {
		return err
	}
	expanded := cfg.Expanded()
	w := newTable(a.out)
	if _, err := fmt.Fprintln(w, "NAME\tSOURCE\tREFERENCE\tSTATUS"); err != nil {
		return err
	}
	for _, name := range cfg.CredentialNames() {
		decl := cfg.Credentials[name]
		if decl == nil {
			continue
		}
		source := decl.Source
		reference := decl.Name
		status := ""
		switch decl.Source {
		case config.CredentialSourceEnv:
			if value, ok := os.LookupEnv(decl.Name); ok && value != "" {
				status = "ok"
			} else {
				status = "missing"
			}
		case config.CredentialSourceFile:
			path := decl.Path
			ec := expanded.Credentials[name]
			if ec != nil {
				path = ec.Path
			}
			if ec == nil || path == "" {
				status = "unresolved"
			} else if info, statErr := os.Stat(path); statErr != nil {
				status = "missing"
			} else if !info.Mode().IsRegular() {
				status = "not a file"
			} else {
				status = "ok"
			}
			reference = path
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, source, reference, status); err != nil {
			return err
		}
	}
	return w.Flush()
}

// credentialRemove removes a declaration. The config is validated before it is
// saved, so a still-referenced credential cannot be deleted accidentally.
func (a *App) credentialRemove(args []string) error {
	fs := newFlagSet("credential remove")
	var common commonFlags
	common.register(fs)
	name, err := parseOne(fs, args, "credential name", "outpost credential remove <name>")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	if _, ok := cfg.Credentials[name]; !ok {
		return fmt.Errorf("unknown credential %q", name)
	}
	delete(cfg.Credentials, name)
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "removed credential %q\n", name)
	return nil
}
