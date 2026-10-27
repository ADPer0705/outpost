package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/version"
)

// ============================================================================
// Version
// ============================================================================

// version implements "outpost version". It accepts no arguments beyond help.
func (a *App) version(args []string) error {
	fs := newFlagSet("version")
	if err := parseFlags(fs, args, "outpost version"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(a.out, version.String())
	return err
}
