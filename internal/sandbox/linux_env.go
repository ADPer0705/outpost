//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ============================================================================
// Environment assembly
// ============================================================================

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
		if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "=\x00") || strings.ContainsAny(value, "\x00") {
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

// ============================================================================
// PATH construction
// ============================================================================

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
