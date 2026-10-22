package credential

import (
	"encoding/json"
	"fmt"
	"log/slog"
)

// Secret is a credential value that deliberately redacts itself when printed,
// logged, or serialized. Call Reveal to obtain the value for the one operation
// that needs it (for example, setting an HTTP header or child environment
// variable).
//
// Secret is a string type so callers can convert without an allocation, but
// the redaction methods make accidental disclosure through fmt, slog, or JSON
// difficult. It does not encrypt or otherwise protect the value in memory.
type Secret string

// Reveal returns the underlying secret value. Use it only at the point where
// the value is handed to a trusted consumer.
func (s Secret) Reveal() string { return string(s) }

// String implements fmt.Stringer and always redacts the value.
func (s Secret) String() string { return "[redacted]" }

// GoString implements fmt.GoStringer and always redacts the value.
func (s Secret) GoString() string { return `"[redacted]"` }

// LogValue implements slog.LogValuer and always redacts the value.
func (s Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalJSON implements json.Marshaler and always redacts the value. It is
// intentionally impossible to serialize a Secret into a token file,
// diagnostic response, or event payload by accident.
func (s Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal("[redacted]")
}

// Empty reports whether the secret has no value.
func (s Secret) Empty() bool { return s == "" }

// ErrEmptySecret is returned by a source that resolves to an empty value.
type ErrEmptySecret struct {
	Source string
}

// Error implements error without including any secret material.
func (e *ErrEmptySecret) Error() string {
	return fmt.Sprintf("credential source %s is empty", e.Source)
}
