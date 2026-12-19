package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/ui"
	"github.com/ADPer0705/outpost/web"
	"github.com/spf13/cobra"
)

var openUIBrowser = func(url string) {
	c := exec.Command("xdg-open", url)
	if err := c.Start(); err == nil {
		go func() {
			_ = c.Wait()
		}()
	}
}

// newUICmd builds `outpost ui [--listen ADDR] [--no-open]`, starting the
// hardened loopback Web UI server with a single-use CSPRNG bootstrap URL and
// shutting down gracefully on SIGINT/SIGTERM. Registered in [NewRootCmd].
func newUICmd(version string) *cobra.Command {
	var (
		listen string
		noOpen bool
	)

	cmd := &cobra.Command{
		Use:     "ui",
		GroupID: "daemon",
		Short:   "Start the embedded Outpost Web UI on loopback",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			explicitSock := cmd.Flags().Changed("socket")
			if explicitSock {
				sock := config.ExpandPath(strings.TrimSpace(GlobalOpts.SocketPath))
				if sock == "" {
					return errors.New("socket path must not be empty")
				}
			}

			if err := ui.ValidateLoopbackAddr(listen); err != nil {
				return err
			}

			svc := admin.NewService(
				GlobalOpts.ConfigPath,
				GlobalOpts.SocketPath,
				explicitSock,
				version,
			)
			uiSrv, err := ui.NewServer(svc, listen, web.DistFS)
			if err != nil {
				return err
			}

			bound, err := uiSrv.Start()
			if err != nil {
				return err
			}
			url, err := uiSrv.MintBootstrapURL()
			if err != nil {
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = uiSrv.Shutdown(shutdownCtx)
				return err
			}

			out := cmd.OutOrStdout()
			if GlobalOpts.JSON {
				enc := json.NewEncoder(out)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(map[string]string{
					"event":       "listening",
					"url":         url,
					"listen_addr": bound,
				}); err != nil {
					shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_ = uiSrv.Shutdown(shutdownCtx)
					return err
				}
			} else {
				_, _ = fmt.Fprintf(out, "Outpost UI listening at %s\n", url)
			}

			if !noOpen {
				openUIBrowser(url)
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			sigCtx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			<-sigCtx.Done()

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return uiSrv.Shutdown(shutdownCtx)
		},
	}

	cmd.Flags().StringVar(
		&listen,
		"listen",
		"127.0.0.1:0",
		"loopback listen address for the Web UI",
	)
	cmd.Flags().BoolVar(
		&noOpen,
		"no-open",
		false,
		"do not open browser automatically",
	)
	return cmd
}
