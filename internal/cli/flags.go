package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// Flag values and control-flow errors
// ============================================================================

// stringList collects a repeatable string flag in command-line order.
type stringList []string

// String renders the collected values for the flag package's diagnostics.
func (s *stringList) String() string { return strings.Join(*s, ",") }

// Set appends one occurrence of the flag.
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// helpError asks the root command to print a command-specific usage line and
// the command's flag descriptions.
type helpError struct {
	usage string        // usage line for the command
	flags *flag.FlagSet // flags whose defaults should be printed
}

// Error implements error. The root command handles helpError specially.
func (e *helpError) Error() string { return "help requested" }

// usageError marks an invalid invocation. The root command reports these with
// exit code 2.
type usageError struct {
	message string // diagnostic shown to the user
}

// Error implements error.
func (e *usageError) Error() string { return e.message }

// usageErrorf returns a usageError with a formatted message.
func usageErrorf(format string, args ...any) error {
	return &usageError{message: fmt.Sprintf(format, args...)}
}

// exitError requests a specific exit code after the command has written its
// own diagnostic. Root dispatch prints nothing further for it.
type exitError struct {
	code int
}

// Error implements error.
func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// ============================================================================
// FlagSet construction and parsing
// ============================================================================

// newFlagSet returns a FlagSet that reports parse errors to the caller instead
// of printing them and a usage message itself.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseArgs parses args and returns the positional arguments. Help and parse
// failures are converted to the control-flow errors the root command handles.
func parseArgs(fs *flag.FlagSet, args []string, usage string) ([]string, error) {
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, &helpError{usage: usage, flags: fs}
		}
		return nil, &usageError{message: err.Error()}
	}
	return pos, nil
}

// parseFlags parses args and rejects positional arguments.
func parseFlags(fs *flag.FlagSet, args []string, usage string) error {
	pos, err := parseArgs(fs, args, usage)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErrorf("%s: unexpected argument %q", fs.Name(), pos[0])
	}
	return nil
}

// parseOne parses args and requires exactly one positional argument. The
// positional may appear before, after, or between flags.
func parseOne(fs *flag.FlagSet, args []string, what, usage string) (string, error) {
	pos, err := parseArgs(fs, args, usage)
	if err != nil {
		return "", err
	}
	if len(pos) == 0 {
		return "", usageErrorf("%s: missing %s", fs.Name(), what)
	}
	if len(pos) > 1 {
		return "", usageErrorf("%s: unexpected argument %q", fs.Name(), pos[1])
	}
	return pos[0], nil
}

// parseAtMostOne parses args and allows zero or one positional argument.
func parseAtMostOne(fs *flag.FlagSet, args []string, usage string) (string, error) {
	pos, err := parseArgs(fs, args, usage)
	if err != nil {
		return "", err
	}
	if len(pos) > 1 {
		return "", usageErrorf("%s: unexpected argument %q", fs.Name(), pos[1])
	}
	if len(pos) == 1 {
		return pos[0], nil
	}
	return "", nil
}

// parseInterspersed separates flags from positionals so that users may write
// either "outpost command value --flag x" or "outpost command --flag x value".
// Go's flag package stops at the first positional, hence this parser.
//
// A literal "--" terminates flag parsing. "-h" and "--help" request help
// unless they are being consumed as a flag value.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positionals = append(positionals, arg)
			continue
		}

		name := strings.TrimLeft(arg, "-")
		if name == "" {
			positionals = append(positionals, arg)
			continue
		}
		key, _, hasValue := strings.Cut(name, "=")
		if !hasValue && (key == "h" || key == "help") {
			return nil, flag.ErrHelp
		}

		f := fs.Lookup(key)
		if f == nil {
			return nil, fmt.Errorf("%s: flag provided but not defined: -%s", fs.Name(), key)
		}
		flags = append(flags, arg)
		if hasValue || isBoolFlag(f) {
			continue
		}
		if i+1 >= len(args) {
			return nil, fmt.Errorf("%s: flag needs an argument: -%s", fs.Name(), key)
		}
		i++
		flags = append(flags, args[i])
	}
	if err := fs.Parse(flags); err != nil {
		return nil, err
	}
	return positionals, nil
}

// isBoolFlag reports whether f can be used without a separate value.
func isBoolFlag(f *flag.Flag) bool {
	bf, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && bf.IsBoolFlag()
}

// ============================================================================
// Shared flag groups
// ============================================================================

// commonFlags are the flags shared by every command that reads the config.
type commonFlags struct {
	config string // explicit --config path; empty means the default location
}

// register adds the common flags to fs.
func (f *commonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.config, "config", "", "path to the config file")
}

// load loads (or initializes) the config and returns it with its resolved
// path. A missing file yields defaults unless mustExist is true.
func (f *commonFlags) load(mustExist bool) (*config.Config, string, error) {
	cfg, err := config.Load(f.config, mustExist)
	if err != nil {
		return nil, "", err
	}
	resolved, err := config.Path(f.config)
	if err != nil {
		return nil, "", err
	}
	return cfg, resolved, nil
}

// ============================================================================
// Key/value arguments
// ============================================================================

// parseStringMap converts repeated KEY=VALUE flags into a map.
func parseStringMap(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		key, value, ok := splitAssignment(p)
		if !ok {
			return nil, usageErrorf("invalid KEY=VALUE entry %q", p)
		}
		out[key] = value
	}
	return out, nil
}

// splitAssignment splits "key=value" at the first equals sign. The key must be
// non-empty.
func splitAssignment(p string) (key, value string, ok bool) {
	i := strings.IndexByte(p, '=')
	if i <= 0 {
		return "", "", false
	}
	return p[:i], p[i+1:], true
}
