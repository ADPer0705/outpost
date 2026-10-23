// ============================================================================
// File: status.go
// Purpose: Query a running Outpost's health endpoint and display upstreams.
// ============================================================================

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/health"
)

// ============================================================================
// Section: Status command
// ============================================================================

// status prints the health of a running Outpost and each upstream server.
func (a *App) status(args []string) error {
	fs := newFlagSet("status")
	var common commonFlags
	common.register(fs)
	endpoint := fs.String("endpoint", "", "base URL or MCP endpoint of a running outpost")
	if err := parseFlags(fs, args, "outpost status [--config FILE] [--endpoint URL]"); err != nil {
		return err
	}
	cfg, _, err := common.load(false)
	if err != nil {
		return err
	}
	target, err := resolveEndpoint(*endpoint, cfg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	healthEndpoint := healthURL(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthEndpoint, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("outpost does not appear to be running at %s: %w", healthEndpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status from %s: %s", healthEndpoint, resp.Status)
	}
	var healthResp health.Response
	if err := json.NewDecoder(resp.Body).Decode(&healthResp); err != nil {
		return fmt.Errorf("decoding health response: %w", err)
	}

	status := healthResp.Status
	if status == "" {
		status = "unknown"
	}
	fmt.Fprintf(a.out, "%s %s — %s (%d/%d enabled upstreams ready", healthResp.Service, healthResp.Version, status, healthResp.Ready, healthResp.Enabled)
	if healthResp.Disabled > 0 {
		fmt.Fprintf(a.out, ", %d disabled", healthResp.Disabled)
	}
	fmt.Fprintln(a.out, ")")

	if healthResp.Security != nil {
		fmt.Fprintf(a.out, "security: %s (prompt_injection: %s", healthResp.Security.Status, healthResp.Security.PromptInjection.Status)
		if healthResp.Security.OCR.Enabled {
			fmt.Fprintf(a.out, ", ocr: %s", healthResp.Security.OCR.Status)
		}
		fmt.Fprint(a.out, ")")
		sl := healthResp.Security.Sandbox
		if sl.Status != "" {
			fmt.Fprintf(a.out, " sandbox: %s", sl.Status)
			if sl.Enforced > 0 {
				fmt.Fprintf(a.out, " (%d enforced", sl.Enforced)
				if sl.Disabled > 0 {
					fmt.Fprintf(a.out, ", %d disabled", sl.Disabled)
				}
				fmt.Fprint(a.out, ")")
			}
		}
		fmt.Fprintln(a.out)
	}

	w := newTable(a.out)
	fmt.Fprintln(w, "SERVER\tSTATUS\tSANDBOX\tTOOLS\tPROMPTS\tRESOURCES\tTEMPLATES\tCAPABILITIES\tPENDING\tERROR")
	for _, upstream := range healthResp.Upstreams {
		status := upstream.Status
		if !upstream.Enabled {
			status = "disabled"
		}
		capabilities := upstream.CapabilityStatus
		if capabilities == "" {
			capabilities = "-"
		}
		sandboxValue := "-"
		if upstream.SandboxMode != "" {
			sandboxValue = upstream.SandboxMode
			if upstream.SandboxMode == config.SandboxModeEnforce && upstream.SandboxNetwork == config.SandboxNetworkHost {
				sandboxValue = "enforce:host"
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\t%d\t%s\n",
			upstream.Name, status, sandboxValue, upstream.Tools, upstream.Prompts,
			upstream.Resources, upstream.ResourceTemplates,
			capabilities, upstream.CapabilityPending, upstream.Error)
	}
	return w.Flush()
}

// ============================================================================
// Section: Endpoint resolution
// ============================================================================

// resolveEndpoint accepts a base URL or a full MCP endpoint. When the caller
// supplies no path, the configured MCP path is used.
func resolveEndpoint(raw string, cfg *config.Config) (*url.URL, error) {
	if raw == "" {
		raw = "http://" + cfg.Listen.HTTP
	} else if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid endpoint %q: scheme and host are required", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path == "" {
		u.Path = cfg.Listen.Path
	}
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

// ============================================================================
// Section: Health endpoint resolution
// ============================================================================

// healthURL returns the health endpoint corresponding to an MCP endpoint,
// discarding any path, query, or fragment from base.
func healthURL(base *url.URL) string {
	target := *base
	target.Path = health.Path
	target.RawPath = ""
	target.RawQuery = ""
	target.Fragment = ""
	return target.String()
}
