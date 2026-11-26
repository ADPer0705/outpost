// Every subcommand checks `GlobalOpts.JSON`.
// Humans get clean tables; agents and UIs gets deterministic JSON
package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

type Options struct {
	ConfigPath string
	SocketPath string
	JSON       bool
}

var GlobalOpts Options

func defaultConfigPath() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "outpost.yaml"
	}
	return filepath.Join(cfgDir, "outpost", "outpost.yaml")
}

func defaultSocketPath() string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(runtimeDir, "outpost", "admin.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d.sock", os.Getuid()))
}

func NewRootCmd(version string) *cobra.Command {
	root := &cobra.Command{
		Use:           "outpost",
		Short:         "Sandboxed MCP proxy, policy firewall, and secret broker",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVarP(&GlobalOpts.ConfigPath, "config", "c", defaultConfigPath(), "path to outpost.yaml")
	root.PersistentFlags().StringVarP(&GlobalOpts.SocketPath, "socket", "s", defaultSocketPath(), "path to control plane unix socket")
	root.PersistentFlags().BoolVar(&GlobalOpts.JSON, "json", false, "output machine-readable JSON")

	root.AddCommand(
		newVersionCmd(),
		newInitCmd(),
		newDoctorCmd(),
		newAuditConfigCmd(),
		newReloadCmd(),
		newServeCmd(version),
		newStatusCmd(),
		newUpstreamCmd(),
		newSecretCmd(),
		newClientCmd(),
		newPolicyCmd(),
		newTOFUCmd(),
		newApprovalsCmd(),
		newApproveCmd(),
		newDenyCmd(),
		newTOTPCmd(),
		newSessionCmd(),
		newModelsCmd(),
		newAuditCmd(),
		newSandboxShimCmd(),
	)

	return root
}

// PrintJSON writes any struct as formatted JSON to stdout.
func PrintJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
