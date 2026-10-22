package credential

import (
	"fmt"
	"strings"
)

// ReferencePrefix introduces a reference to a named credential declared in the
// top-level credentials section of the config.
const ReferencePrefix = "${credential:"

// MaxCredentialNameLength bounds a declared credential name. Names are also
// used as map keys and in diagnostics, so keeping them short is useful.
const MaxCredentialNameLength = 128

// ValidName reports whether name is a valid credential name.
func ValidName(name string) bool {
	if name == "" || len(name) > MaxCredentialNameLength {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case i > 0 && (r == '_' || r == '.' || r == '-'):
		case r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

// Refs returns the credential names referenced in s. It returns an error when
// s contains a malformed ${credential:...} reference rather than silently
// leaving it in place. Ordinary ${VAR} references are ignored.
func Refs(s string) ([]string, error) {
	if !strings.Contains(s, ReferencePrefix) {
		return nil, nil
	}
	var names []string
	for i := 0; i < len(s); {
		if !strings.HasPrefix(s[i:], ReferencePrefix) {
			i++
			continue
		}
		start := i + len(ReferencePrefix)
		end := strings.IndexByte(s[start:], '}')
		if end < 0 {
			return nil, fmt.Errorf("malformed credential reference: missing closing brace")
		}
		name := s[start : start+end]
		if !ValidName(name) {
			return nil, fmt.Errorf("malformed credential reference: invalid name")
		}
		names = append(names, name)
		i = start + end + 1
	}
	return names, nil
}

// HasRef reports whether s contains any credential reference, including a
// malformed one. It does not validate the reference; use Refs for that.
func HasRef(s string) bool {
	return strings.Contains(s, ReferencePrefix)
}

// One returns the single credential name referenced by s when s consists solely
// of one reference. It returns ok=false when s contains no reference.
func One(s string) (name string, ok bool, err error) {
	if !HasRef(s) {
		return "", false, nil
	}
	if !strings.HasPrefix(s, ReferencePrefix) || !strings.HasSuffix(s, "}") {
		return "", false, fmt.Errorf("value must be exactly one ${credential:...} reference")
	}
	refs, err := Refs(s)
	if err != nil {
		return "", false, err
	}
	if len(refs) != 1 {
		return "", false, fmt.Errorf("value must contain exactly one credential reference")
	}
	if s != ReferencePrefix+refs[0]+"}" {
		return "", false, fmt.Errorf("value must be exactly one ${credential:...} reference")
	}
	return refs[0], true, nil
}

// Ref formats a credential reference for name. The caller must validate name.
func Ref(name string) string {
	return ReferencePrefix + name + "}"
}

// Replace resolves every credential reference in s with resolve and returns the
// substituted string. The resolver's error is wrapped with the credential name;
// the resolved value is never included in an error.
func Replace(s string, resolve func(string) (Secret, error)) (string, error) {
	refs, err := Refs(s)
	if err != nil {
		return "", err
	}
	if len(refs) == 0 {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if !strings.HasPrefix(s[i:], ReferencePrefix) {
			b.WriteByte(s[i])
			i++
			continue
		}
		start := i + len(ReferencePrefix)
		end := strings.IndexByte(s[start:], '}')
		name := s[start : start+end]
		value, err := resolve(name)
		if err != nil {
			return "", fmt.Errorf("credential %q: %w", name, err)
		}
		b.WriteString(value.Reveal())
		i = start + end + 1
	}
	return b.String(), nil
}
