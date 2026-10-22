package oauth

import (
	"fmt"
	"os/exec"
	"runtime"
)

// openBrowser starts the platform's URL opener. It is best-effort: headless
// systems, missing desktop sessions, and restricted environments simply get the
// printed URL instead.
func openBrowser(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	default:
		if path, err := exec.LookPath("xdg-open"); err == nil {
			cmd = exec.Command(path, rawURL)
		} else {
			return fmt.Errorf("no browser opener found")
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
