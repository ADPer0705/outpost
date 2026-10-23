//go:build linux

package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
)

type commandPlan struct {
	args      []string
	env       []string
	command   string
	policy    execPolicy
	policyDir string
	cleanup   func()
	bwrap     string
}

func commandPlatform(opts CommandOptions) (*exec.Cmd, func(), error) {
	bwrap, version, err := findBubblewrap()
	if err != nil {
		return nil, nil, err
	}
	effective := EffectiveFrom(opts.Global, &opts.Server)
	plan, err := buildCommandPlan(opts, effective, bwrap, version)
	if err != nil {
		return nil, nil, err
	}
	args := append(plan.args, "--", "/run/outpost/outpost", HelperExec, "/run/outpost/policy.json", "--", plan.command)
	args = append(args, opts.Server.Args...)
	cmd := exec.Command(bwrap, args...)
	cmd.Dir = "/"
	cmd.Env = plan.env
	if opts.Logger != nil {
		opts.Logger.Debug("prepared stdio sandbox",
			"server", opts.Name,
			"network", effective.Network,
			"readOnlyGrants", len(plan.policy.ReadOnly),
			"readWriteGrants", len(plan.policy.ReadWrite),
		)
	}
	return cmd, plan.cleanup, nil
}

func buildCommandPlan(opts CommandOptions, effective EffectiveConfig, bwrap, version string) (*commandPlan, error) {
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
			ro[filepath.Clean(path)] = true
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

	policyDir, err := os.MkdirTemp("", "outpost-sandbox-")
	if err != nil {
		return nil, fmt.Errorf("creating policy directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(policyDir) }
	if err := os.Chmod(policyDir, 0o700); err != nil {
		cleanup()
		return nil, fmt.Errorf("securing policy directory: %w", err)
	}
	readOnly := sortedPaths(ro)
	readWrite := sortedPaths(rw)
	policy := execPolicy{
		Version:   1,
		Name:      opts.Name,
		Network:   effective.Network,
		ReadOnly:  readOnly,
		ReadWrite: readWrite,
		Limits: policyLimits{
			CPUSeconds: effective.Limits.CPUSeconds,
			FileSizeMB: effective.Limits.FileSizeMB,
			OpenFiles:  effective.Limits.OpenFiles,
			MemoryMB:   effective.Limits.MemoryMB,
			Processes:  effective.Limits.Processes,
		},
	}
	data, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("serializing policy: %w", err)
	}
	policyPath := filepath.Join(policyDir, "policy.json")
	if err := os.WriteFile(policyPath, data, 0o600); err != nil {
		cleanup()
		return nil, fmt.Errorf("writing policy: %w", err)
	}

	args := namespaceArgs(version, effective.Network)
	args = append(args,
		"--new-session",
		"--die-with-parent",
		"--cap-drop", "ALL",
		"--hostname", "outpost",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--tmpfs", "/run",
		"--dir", "/var",
		"--tmpfs", "/var/tmp",
		"--tmpfs", "/dev/shm",
		"--dir", "/home",
	)
	// System files are read-only and optional; NixOS and unusual distros do not
	// have all of them. The probe and the server's own error make missing
	// runtime pieces visible.
	for _, path := range systemReadOnlyPaths() {
		args = append(args, "--ro-bind-try", path, path)
	}
	args = append(args,
		"--dir", "/run/outpost",
		"--ro-bind", helper, "/run/outpost/outpost",
		"--ro-bind", policyPath, "/run/outpost/policy.json",
		"--bind", workspace, "/home/sandbox",
	)
	if prefix != "" {
		args = append(args, "--ro-bind", prefix, prefix)
	}
	if bindCommandFile {
		args = append(args, "--ro-bind", command, command)
	}
	if dir != "" {
		args = append(args, "--bind", dir, dir)
	}
	for _, path := range sortByDepth(readGrants) {
		args = append(args, "--ro-bind", path, path)
	}
	for _, path := range sortByDepth(writeGrants) {
		args = append(args, "--bind", path, path)
	}
	args = append(args, "--chdir", cwd)

	return &commandPlan{
		args:      args,
		env:       env,
		command:   command,
		policy:    policy,
		policyDir: policyDir,
		cleanup:   cleanup,
		bwrap:     bwrap,
	}, nil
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

func resolveExecutable(command, dir string) (string, error) {
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("empty command")
	}
	var candidate string
	if strings.ContainsRune(command, os.PathSeparator) {
		candidate = command
		if !filepath.IsAbs(candidate) {
			if dir != "" {
				candidate = filepath.Join(dir, candidate)
			} else {
				var err error
				candidate, err = filepath.Abs(candidate)
				if err != nil {
					return "", err
				}
			}
		}
	} else {
		path, err := exec.LookPath(command)
		if err != nil {
			return "", fmt.Errorf("finding command %q: %w", command, err)
		}
		candidate = path
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolving command %q: %w", command, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat command %q: %w", command, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("command %q is not a regular file", command)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("command %q is not executable", command)
	}
	return resolved, nil
}

func resolveWorkDir(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolving dir: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", fmt.Errorf("resolving dir: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat dir: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("dir %q is not a directory", dir)
	}
	if err := rejectWorkDir(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

func rejectWorkDir(dir string) error {
	clean := filepath.Clean(dir)
	for _, root := range []string{"/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/root", "/usr"} {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return fmt.Errorf("refusing to use %s as a writable working directory", clean)
		}
	}
	switch clean {
	case "/", "/var", "/tmp", "/var/tmp":
		return fmt.Errorf("refusing to use %s as a writable working directory", clean)
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == clean {
		return fmt.Errorf("refusing to use the home directory itself as dir; use a project subdirectory")
	}
	return nil
}

func prepareWorkspace(name, configPath string) (string, error) {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return "", fmt.Errorf("invalid server name for workspace")
	}
	base := ""
	if configPath != "" {
		resolved, err := filepath.Abs(configPath)
		if err != nil {
			return "", err
		}
		base = filepath.Dir(resolved)
	} else {
		defaultPath, err := config.Path("")
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(defaultPath) {
			defaultPath, err = filepath.Abs(defaultPath)
			if err != nil {
				return "", err
			}
		}
		base = filepath.Dir(defaultPath)
	}
	workspace := filepath.Join(base, "sandboxes", name)
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		return "", fmt.Errorf("creating workspace: %w", err)
	}
	if info, err := os.Lstat(workspace); err != nil {
		return "", err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("workspace %s is not a directory", workspace)
	}
	if err := os.Chmod(workspace, 0o700); err != nil {
		return "", fmt.Errorf("securing workspace: %w", err)
	}
	for _, sub := range []string{".cache", ".config", ".local/share", ".local/state", ".run"} {
		if err := os.MkdirAll(filepath.Join(workspace, sub), 0o700); err != nil {
			return "", fmt.Errorf("creating workspace directory: %w", err)
		}
	}
	resolved, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return "", fmt.Errorf("resolving workspace: %w", err)
	}
	return resolved, nil
}

// rejectWritableControlPaths prevents a server with an explicit writable grant
// from replacing Outpost's executable, config or Bubblewrap launcher for a
// future launch. These are control-plane inputs, not server data.
func rejectWritableControlPaths(helper, bwrap, configPath, dir, workspace string, writes []string) error {
	protected := []struct {
		name string
		path string
	}{
		{name: "outpost executable", path: helper},
	}
	if bwrap != "" {
		protected = append(protected, struct {
			name string
			path string
		}{name: "bubblewrap", path: normalizeControlPath(bwrap)})
	}
	if configPath != "" {
		protected = append(protected, struct {
			name string
			path string
		}{name: "outpost config", path: normalizeControlPath(configPath)})
	}
	writable := append([]string(nil), writes...)
	if dir != "" {
		writable = append(writable, dir)
	}
	if workspace != "" {
		writable = append(writable, workspace)
	}
	for _, raw := range writable {
		path := filepath.Clean(raw)
		for _, item := range protected {
			if item.path != "" && withinPath(item.path, path) {
				return fmt.Errorf("writable path %q contains the %s", path, item.name)
			}
		}
	}
	return nil
}

func normalizeControlPath(path string) string {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		return resolved
	}
	return absolute
}

func resolveGrants(effective EffectiveConfig) ([]string, []string, error) {
	read := make([]string, 0, len(effective.Read))
	write := make([]string, 0, len(effective.Write))
	seen := map[string]string{}
	add := func(raw string, isWrite bool) error {
		path, err := canonicalGrant(raw, isWrite)
		if err != nil {
			return err
		}
		if previous, ok := seen[path]; ok {
			if previous == "write" || !isWrite {
				return nil
			}
			// A path may appear in both lists; write supersedes read.
			for i, granted := range read {
				if granted == path {
					read = append(read[:i], read[i+1:]...)
					break
				}
			}
			seen[path] = "write"
			write = append(write, path)
			return nil
		}
		if isWrite {
			seen[path] = "write"
			write = append(write, path)
		} else {
			seen[path] = "read"
			read = append(read, path)
		}
		return nil
	}
	for _, path := range effective.Read {
		if err := add(path, false); err != nil {
			return nil, nil, err
		}
	}
	for _, path := range effective.Write {
		if err := add(path, true); err != nil {
			return nil, nil, err
		}
	}
	return read, write, nil
}

func canonicalGrant(raw string, write bool) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty filesystem grant")
	}
	if strings.Contains(raw, "${") {
		return "", fmt.Errorf("unexpanded reference in filesystem grant %q", raw)
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("filesystem grant %q must be absolute", raw)
	}
	if filepath.Clean(raw) != raw {
		return "", fmt.Errorf("filesystem grant %q must be clean", raw)
	}
	if raw == "/" {
		return "", fmt.Errorf("the host root cannot be granted")
	}
	if err := rejectSandboxGrant(raw, write); err != nil {
		return "", err
	}
	if err := rejectSensitivePath(raw); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("resolving grant %q: %w", raw, err)
	}
	if resolved == "/" {
		return "", fmt.Errorf("grant %q resolves to the host root", raw)
	}
	if err := rejectSandboxGrant(resolved, write); err != nil {
		return "", err
	}
	if err := rejectSensitivePath(resolved); err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat grant %q: %w", raw, err)
	}
	if info.IsDir() || info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return resolved, nil
	}
	return "", fmt.Errorf("grant %q is not a regular file or directory", raw)
}

func rejectSandboxGrant(path string, write bool) error {
	for _, root := range []string{"/proc", "/sys", "/dev", "/run"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return fmt.Errorf("path %q is managed by the sandbox and cannot be granted", path)
		}
	}
	if !write {
		for _, root := range []string{"/etc", "/home", "/root", "/var", "/tmp", "/var/tmp"} {
			if path == root {
				return fmt.Errorf("refusing to grant the whole %s tree read-only", root)
			}
		}
		if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == path {
			return fmt.Errorf("refusing to grant the home directory itself read-only")
		}
		return nil
	}
	for _, root := range []string{"/boot", "/etc", "/home", "/root", "/usr", "/var", "/tmp", "/var/tmp"} {
		if path == root {
			return fmt.Errorf("refusing to grant the whole %s tree read-write", root)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == path {
		return fmt.Errorf("refusing to grant the home directory itself read-write")
	}
	return nil
}

func sandboxReservedEnv(name string) bool {
	upper := strings.ToUpper(name)
	switch upper {
	case "PATH", "HOME", "PWD", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME",
		"SHELL", "OUTPOST_SANDBOX":
		return true
	}
	return strings.HasPrefix(upper, "XDG_") || strings.HasPrefix(upper, "OUTPOST_") ||
		strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_")
}

func rejectSensitivePath(path string) error {
	clean := filepath.Clean(path)
	for _, prefix := range []string{"/etc/ssh", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("refusing to grant sensitive host path %s", clean)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	for _, name := range []string{".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".kube", ".docker"} {
		prefix := filepath.Join(home, name)
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("refusing to grant sensitive host path %s", clean)
		}
	}
	return nil
}

func runtimePrefix(command string) (prefix string, bindFile bool) {
	dir := filepath.Dir(command)
	for {
		base := filepath.Base(dir)
		if base == "bin" || base == "sbin" {
			prefix = filepath.Dir(dir)
			if prefix == "/" {
				return "", true
			}
			return prefix, false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", true
}

// homeRuntimePrefix reports whether an automatically inferred runtime prefix
// is inside a home tree. Auto-binding such a prefix could expose unrelated
// files under the operator's home, which is not part of the minimal host view.
func homeRuntimePrefix(prefix string) bool {
	if home, err := os.UserHomeDir(); err == nil {
		home = filepath.Clean(home)
		if home != "/" && withinPath(prefix, home) {
			return true
		}
	}
	for _, root := range []string{"/home", "/root", "/var/home"} {
		if withinPath(prefix, root) {
			return true
		}
	}
	return false
}

func systemReadOnlyPaths() []string {
	return []string{
		"/usr",
		"/bin",
		"/sbin",
		"/lib",
		"/lib32",
		"/lib64",
		"/nix/store",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
		"/etc/localtime",
		"/etc/timezone",
		"/etc/passwd",
		"/etc/group",
		"/etc/nsswitch.conf",
		"/etc/hosts",
		"/etc/resolv.conf",
		"/etc/gai.conf",
		"/etc/services",
		"/etc/protocols",
		"/etc/ssl",
		"/etc/pki",
		"/etc/ca-certificates",
		"/etc/crypto-policies",
		"/etc/alternatives",
		"/etc/fonts",
		"/etc/mime.types",
	}
}

func buildEnvironment(opts CommandOptions, effective EffectiveConfig, cwd, prefix, command, dir string) ([]string, error) {
	host := environmentMap(os.Environ())
	strip := map[string]bool{}
	for _, name := range opts.StripEnv {
		strip[name] = true
	}
	values := map[string]string{}

	copyHost := func(name string) {
		if strip[name] || sandboxReservedEnv(name) {
			return
		}
		if value, ok := host[name]; ok {
			values[name] = value
		}
	}
	for _, name := range []string{
		"LANG", "LANGUAGE", "TZ", "TERM", "COLORTERM", "NO_COLOR",
		"FORCE_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "USER", "LOGNAME",
	} {
		copyHost(name)
	}
	for name := range host {
		if strings.HasPrefix(name, "LC_") {
			copyHost(name)
		}
	}
	for _, name := range effective.Inherit {
		copyHost(name)
	}
	if values["LANG"] == "" {
		values["LANG"] = "C.UTF-8"
	}
	if values["USER"] == "" {
		values["USER"] = "sandbox"
	}
	if values["LOGNAME"] == "" {
		values["LOGNAME"] = values["USER"]
	}
	values["HOME"] = "/home/sandbox"
	values["PWD"] = cwd
	values["TMPDIR"] = "/tmp"
	values["TMP"] = "/tmp"
	values["TEMP"] = "/tmp"
	values["XDG_CONFIG_HOME"] = "/home/sandbox/.config"
	values["XDG_CACHE_HOME"] = "/home/sandbox/.cache"
	values["XDG_DATA_HOME"] = "/home/sandbox/.local/share"
	values["XDG_STATE_HOME"] = "/home/sandbox/.local/state"
	values["XDG_RUNTIME_DIR"] = "/home/sandbox/.run"
	values["SHELL"] = "/bin/sh"
	values["OUTPOST_SANDBOX"] = "1"
	values["OUTPOST_SANDBOX_NETWORK"] = effective.Network
	values["PATH"] = sandboxPath(prefix, command, dir, "/home/sandbox")

	for name, value := range opts.ExtraEnv {
		if name == "" || strings.ContainsAny(name, "=\x00") || strings.ContainsAny(value, "\x00") {
			return nil, fmt.Errorf("invalid server environment variable")
		}
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") {
			return nil, fmt.Errorf("server environment variable %s is not allowed with sandboxing", name)
		}
		values[name] = value
	}

	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	env := make([]string, 0, len(names))
	for _, name := range names {
		env = append(env, name+"="+values[name])
	}
	return env, nil
}

func sandboxPath(prefix, command, dir, workspace string) string {
	var paths []string
	add := func(path string) {
		if path == "" {
			return
		}
		for _, existing := range paths {
			if existing == path {
				return
			}
		}
		paths = append(paths, path)
	}
	if prefix != "" {
		add(filepath.Join(prefix, "bin"))
		add(filepath.Join(prefix, "sbin"))
	} else {
		add(filepath.Dir(command))
	}
	if dir != "" {
		add(filepath.Join(dir, "node_modules", ".bin"))
		add(filepath.Join(dir, ".venv", "bin"))
		add(filepath.Join(dir, "bin"))
	}
	add(filepath.Join(workspace, "bin"))
	add(filepath.Join(workspace, ".local", "bin"))
	add("/usr/local/bin")
	add("/usr/bin")
	add("/bin")
	add("/usr/sbin")
	add("/sbin")
	return strings.Join(paths, ":")
}

func environmentMap(env []string) map[string]string {
	values := make(map[string]string, len(env))
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			continue
		}
		values[name] = value
	}
	return values
}

func withinPath(path, root string) bool {
	if path == "" || root == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func sortedPaths(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for path := range values {
		out = append(out, path)
	}
	sort.Strings(out)
	return out
}

func sortByDepth(paths []string) []string {
	out := append([]string(nil), paths...)
	sort.SliceStable(out, func(i, j int) bool {
		return strings.Count(out[i], "/") < strings.Count(out[j], "/")
	})
	return out
}

func (p *commandPlan) String() string {
	return fmt.Sprintf("bwrap=%s args=%d", p.bwrap, len(p.args))
}
