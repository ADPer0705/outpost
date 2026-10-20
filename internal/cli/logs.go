// ============================================================================
// File: logs.go
// Purpose: Print or follow the Outpost audit trail.
// ============================================================================

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ADPer0705/outpost/internal/telemetry"
)

// ============================================================================
// Section: Logs command
// ============================================================================

// logs prints the audit trail, optionally following new entries or limiting
// output to the last N entries. The two modes are mutually exclusive.
func (a *App) logs(args []string) error {
	fs := newFlagSet("logs")
	var common commonFlags
	common.register(fs)
	follow := fs.Bool("follow", false, "follow the audit trail")
	lines := fs.Int("lines", 0, "print only the last N entries (0 = all)")
	if err := parseFlags(fs, args, "outpost logs [--config FILE] [--follow] [--lines N]"); err != nil {
		return err
	}
	if *follow && *lines > 0 {
		return usageErrorf("logs: --follow and --lines cannot be combined")
	}
	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	path, err := cfg.AuditPath(resolved)
	if err != nil {
		return err
	}

	if *follow {
		if _, err := os.Stat(path); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("no audit trail yet at %s", path)
			}
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err := telemetry.Tail(ctx, path, a.out, true)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no audit trail yet at %s", path)
		}
		return err
	}
	defer f.Close()

	if *lines <= 0 {
		if err := telemetry.Tail(context.Background(), path, a.out, false); err != nil {
			return err
		}
		return nil
	}
	return printLastLines(a.out, f, *lines)
}

// ============================================================================
// Section: Tail rendering
// ============================================================================

// printLastLines writes the last n lines from f, preserving their original
// order. It keeps a ring buffer so memory use does not grow with the file.
func printLastLines(w io.Writer, f *os.File, n int) error {
	ring := make([]string, n)
	count, start := 0, 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		if count < len(ring) {
			ring[count] = scanner.Text()
			count++
			continue
		}
		ring[start] = scanner.Text()
		start = (start + 1) % len(ring)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	for i := 0; i < count; i++ {
		fmt.Fprintln(w, ring[(start+i)%len(ring)])
	}
	return nil
}
