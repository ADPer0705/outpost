//go:build !linux

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

func commandPlatform(CommandOptions) (*exec.Cmd, func(), error) {
	return nil, nil, ErrUnsupported
}

func preflightPlatform() (HostStatus, error) {
	return HostStatus{OS: runtime.GOOS, Arch: runtime.GOARCH}, ErrUnsupported
}

func helperMainPlatform([]string) int {
	fmt.Fprintln(os.Stderr, "outpost sandbox: sandbox helpers require Linux")
	return 1
}
