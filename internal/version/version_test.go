package version

import "testing"

// This file tests build metadata formatting.

// TestString verifies [String] formatting across "unknown", empty, and known
// [Commit] values, restoring the package-level [Version] and [Commit] globals
// via t.Cleanup after the test completes.
func TestString(t *testing.T) {
	originalVersion, originalCommit := Version, Commit
	t.Cleanup(func() {
		Version, Commit = originalVersion, originalCommit
	})
	Version = "1.2.3"

	tests := []struct {
		name   string
		commit string
		want   string
	}{
		{name: "unknown commit", commit: "unknown", want: "1.2.3"},
		{name: "empty commit", commit: "", want: "1.2.3"},
		{name: "known commit", commit: "abc123", want: "1.2.3 (abc123)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			Commit = tt.commit
			if got := String(); got != tt.want {
				t.Fatalf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}
