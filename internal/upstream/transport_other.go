//go:build !unix

package upstream

import "os/exec"

func configureCommand(*exec.Cmd) {}

func killProcessGroup(*exec.Cmd) {}
