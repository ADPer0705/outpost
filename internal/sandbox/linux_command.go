//go:build linux

package sandbox

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// Launch plan
// ============================================================================

type launchSpec struct {
	command         string
	dir             string
	workspace       string
	cwd             string
	prefix          string
	bindCommandFile bool
	helper          string
	readGrants      []string
	writeGrants     []string
	env             []string
	limits          config.SandboxLimits
	policy          execPolicy
}

// ============================================================================
// Launch
// ============================================================================

func commandPlatform(opts CommandOptions) (*exec.Cmd, func(), error) {
	bwrap, version, err := findBubblewrap()
	if err != nil {
		return nil, nil, err
	}
	effective := EffectiveFrom(opts.Global, &opts.Server)
	spec, err := buildLaunchSpec(opts, effective, bwrap)
	if err != nil {
		return nil, nil, err
	}
	policyPath, cleanup, err := writeExecPolicy(spec.policy)
	if err != nil {
		return nil, nil, err
	}
	args := bwrapArgs(spec, version, effective.Network, policyPath)
	args = append(args, "--", "/run/outpost/outpost", HelperExec, "/run/outpost/policy.json", "--", spec.command)
	args = append(args, opts.Server.Args...)
	argv := append([]string{bwrap}, args...)
	var cmd *exec.Cmd
	if needsCgroup(effective.Limits) {
		systemdRun, envPath, err := cgroupAvailable()
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("sandbox: %w", err)
		}
		cmd = cgroupCommand(systemdRun, envPath, argv, spec.env, effective.Limits)
		// systemd-run must see the host user-manager environment; env -i gives
		// the sandboxed command its sanitized environment.
		cmd.Env = nil
	} else {
		cmd = exec.Command(bwrap, args...)
		cmd.Env = spec.env
	}
	cmd.Dir = "/"
	if opts.Logger != nil {
		opts.Logger.Debug("prepared stdio sandbox",
			"server", opts.Name,
			"network", effective.Network,
			"readOnlyGrants", len(spec.policy.ReadOnly),
			"readWriteGrants", len(spec.policy.ReadWrite),
		)
	}
	return cmd, cleanup, nil
}

func buildLaunchSpec(opts CommandOptions, effective EffectiveConfig, bwrap string) (*launchSpec, error) {
	if effective.Mode != config.SandboxModeEnforce {
		return nil, fmt.Errorf("sandbox: server %q is not in enforce mode", opts.Name)
	}
	if effective.Network != config.SandboxNetworkNone && effective.Network != config.SandboxNetworkHost {
		return nil, fmt.Errorf("sandbox: server %q has unknown network mode %q", opts.Name, effective.Network)
	}
	server := opts.Server
	if strings.Contains(server.Command, "${") || strings.Contains(server.Dir, "${") {
		return nil, fmt.Errorf("sandbox: unexpanded reference in server command or dir")
	}
	command, err := resolveExecutable(server.Command, server.Dir)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	helper, err := helperExecutable()
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	dir, err := resolveWorkDir(server.Dir)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	workspace, err := prepareWorkspace(opts.Name, opts.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	cwd := "/home/sandbox"
	if dir != "" {
		cwd = dir
	}
	if cwd == workspace {
		return nil, fmt.Errorf("sandbox: server dir overlaps the private workspace")
	}

	readGrants, writeGrants, err := resolveGrants(effective)
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	controlConfig := opts.ConfigPath
	if controlConfig == "" {
		controlConfig, _ = config.Path("")
	}
	if err := rejectWritableControlPaths(helper, bwrap, controlConfig, dir, workspace, writeGrants); err != nil {
		return nil, fmt.Errorf("sandbox: %w", err)
	}
	prefix, bindCommandFile := runtimePrefix(command)
	if prefix != "" && homeRuntimePrefix(prefix) {
		// Do not turn a home-installed command into an implicit read grant for
		// the surrounding home directory. The operator can expose the runtime
		// prefix explicitly with sandbox.read, or use dir for a project tree.
		prefix = ""
	}
	if prefix != "" {
		if withinPath(prefix, dir) || withinPath(prefix, workspace) {
			prefix = ""
		}
	}
	if prefix == "" && (dir == "" || !withinPath(command, dir)) && (workspace == "" || !withinPath(command, workspace)) {
		bindCommandFile = true
	}

	ro := map[string]bool{}
	rw := map[string]bool{}
	addRO := func(path string) {
		if path != "" {
			ro[path] = true
		}
	}
	addRW := func(path string) {
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		delete(ro, path)
		rw[path] = true
	}
	addRO("/proc")
	addRO("/run")
	addRO("/run/outpost")
	addRO("/etc")
	for _, path := range systemReadOnlyPaths() {
		addRO(path)
	}
	if prefix != "" {
		addRO(prefix)
	}
	if bindCommandFile {
		addRO(command)
	}
	addRW("/tmp")
	addRW("/dev")
	addRW("/var")
	addRW("/var/tmp")
	addRW("/home/sandbox")
	addRW(workspace)
	if dir != "" {
		addRW(dir)
	}
	for _, path := range readGrants {
		addRO(path)
	}
	for _, path := range writeGrants {
		addRW(path)
	}

	env, err := buildEnvironment(opts, effective, cwd, prefix, command, dir)
	if err != nil {
		return nil, err
	}

	policy := execPolicy{
		Version:   1,
		Name:      opts.Name,
		Network:   effective.Network,
		ReadOnly:  sortedPaths(ro),
		ReadWrite: sortedPaths(rw),
		Limits: policyLimits{
			CPUSeconds: effective.Limits.CPUSeconds,
			FileSizeMB: effective.Limits.FileSizeMB,
			OpenFiles:  effective.Limits.OpenFiles,
		},
	}
	return &launchSpec{
		command:         command,
		dir:             dir,
		workspace:       workspace,
		cwd:             cwd,
		prefix:          prefix,
		bindCommandFile: bindCommandFile,
		helper:          helper,
		readGrants:      readGrants,
		writeGrants:     writeGrants,
		env:             env,
		limits:          effective.Limits,
		policy:          policy,
	}, nil
}

// ============================================================================
// Bubblewrap arguments
// ============================================================================

func bwrapArgs(spec *launchSpec, version, network, policyPath string) []string {
	args := namespaceArgs(version, network)
	args = append(args,
		"--new-session",
		"--die-with-parent",
		"--cap-drop", "ALL",
		"--hostname", "outpost",
		"--proc", "/proc",
		"--dev", "/dev",
	)
	args = append(args, tmpfsArgs(spec.limits.TmpfsMB, spec.limits.ShmMB)...)
	args = append(args, "--dir", "/home")
	// System files are read-only and optional; NixOS and unusual distros do not
	// have all of them. The probe and the server's own error make missing
	// runtime pieces visible.
	for _, path := range systemReadOnlyPaths() {
		args = append(args, "--ro-bind-try", path, path)
	}
	args = append(args,
		"--dir", "/run/outpost",
		"--ro-bind", spec.helper, "/run/outpost/outpost",
		"--ro-bind", policyPath, "/run/outpost/policy.json",
		"--bind", spec.workspace, "/home/sandbox",
	)
	if spec.prefix != "" {
		args = append(args, "--ro-bind", spec.prefix, spec.prefix)
	}
	if spec.bindCommandFile {
		args = append(args, "--ro-bind", spec.command, spec.command)
	}
	if spec.dir != "" {
		args = append(args, "--bind", spec.dir, spec.dir)
	}
	for _, path := range sortByDepth(spec.readGrants) {
		args = append(args, "--ro-bind", path, path)
	}
	for _, path := range sortByDepth(spec.writeGrants) {
		args = append(args, "--bind", path, path)
	}
	args = append(args, "--chdir", spec.cwd)
	return args
}

// tmpfsArgs sizes the writable in-memory mounts. Sizes precede each --tmpfs,
// which is how Bubblewrap applies --size.
func tmpfsArgs(tmpfsMB, shmMB int64) []string {
	const runMB = 16
	if tmpfsMB <= 0 {
		tmpfsMB = config.DefaultSandboxTmpfsMB
	}
	if shmMB <= 0 {
		shmMB = config.DefaultSandboxShmMB
	}
	size := func(mb int64) string { return strconv.FormatInt(mb<<20, 10) }
	return []string{
		"--size", size(tmpfsMB), "--tmpfs", "/tmp",
		"--size", size(runMB), "--tmpfs", "/run",
		"--dir", "/var",
		"--size", size(tmpfsMB), "--tmpfs", "/var/tmp",
		"--size", size(shmMB), "--tmpfs", "/dev/shm",
	}
}

func namespaceArgs(version, network string) []string {
	args := []string{
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup-try",
	}
	if network == config.SandboxNetworkNone {
		args = append(args, "--unshare-net")
	}
	if versionAtLeast(version, "0.8.0") {
		args = append(args, "--disable-userns", "--assert-userns-disabled")
	}
	return args
}
