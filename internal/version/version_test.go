package version

import "testing"

// TestString verifies default metadata and [String] formatting across empty,
// unknown, whitespace-padded, and known commit values, restoring the
// package-level [Version] and [Commit] globals via t.Cleanup.
func TestString(t *testing.T) {
	originalVersion, originalCommit := Version, Commit
	t.Cleanup(func() {
		Version, Commit = originalVersion, originalCommit
	})

	if originalVersion == "" {
		t.Fatal("default Version must not be empty")
	}
	if originalCommit != "unknown" {
		t.Fatalf("default Commit = %q, want %q", originalCommit, "unknown")
	}

	tests := []struct {
		name    string
		version string
		commit  string
		want    string
	}{
		{name: "unknown commit", version: "1.2.3", commit: "unknown", want: "1.2.3"},
		{name: "uppercase unknown", version: "1.2.3", commit: "UNKNOWN", want: "1.2.3"},
		{name: "empty commit", version: "1.2.3", commit: "", want: "1.2.3"},
		{name: "whitespace commit", version: "1.2.3", commit: "   ", want: "1.2.3"},
		{name: "known commit", version: "1.2.3", commit: "abc123", want: "1.2.3 (abc123)"},
		{
			name:    "trimmed version and commit",
			version: " 1.2.3 ",
			commit:  " abc123 ",
			want:    "1.2.3 (abc123)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			Version = tt.version
			Commit = tt.commit
			if got := String(); got != tt.want {
				t.Fatalf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}
