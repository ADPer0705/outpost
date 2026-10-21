// Package security defines Outpost's policy-independent content inspection
// primitives: typed artifacts, detector and image-extraction interfaces,
// findings, and decisions.
//
// The package deliberately knows nothing about MCP. Protocol adapters (see
// internal/security/mcpguard) decide which fields are content and which are
// metadata. This keeps the inspection pipeline reusable for future security
// layers such as taint tracking, tool sandboxing or per-agent authorization.
package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"
)

// PolicyPromptInjection identifies the mandatory prompt-injection policy.
const PolicyPromptInjection = "prompt_injection"

// Finding categories. A finding always blocks content; unscannable content is
// represented as a finding so callers cannot accidentally fail open.
const (
	CategoryPromptInjection = "prompt_injection"
	CategoryUnscannable     = "unscannable"
)

// Model labels and the model-card threshold. The threshold is intentionally a
// constant: Outpost does not expose calibration controls or an off switch.
const (
	LabelSafe          = "SAFE"
	LabelInjection     = "INJECTION"
	InjectionThreshold = 0.5
)

// Action is the outcome of a policy evaluation.
type Action string

const (
	ActionAllow      Action = "allow"
	ActionBlock      Action = "block"
	ActionSanitize   Action = "sanitize"
	ActionQuarantine Action = "quarantine"
)

// Kind describes how an artifact can be inspected.
type Kind int

const (
	// KindText is text that can be sent to the detector directly.
	KindText Kind = iota
	// KindImage is image data that must be projected through OCR before it
	// can be inspected.
	KindImage
	// KindBinary is binary data for which Outpost has no extraction path. It is
	// blocked rather than passed unscanned.
	KindBinary
)

func (k Kind) String() string {
	switch k {
	case KindText:
		return "text"
	case KindImage:
		return "image"
	case KindBinary:
		return "binary"
	default:
		return "unknown"
	}
}

// Artifact is one piece of content extracted from a protocol value. Path is a
// stable, human-readable location (for example "content[2].text") and must not
// contain the content itself.
type Artifact struct {
	Path string
	Kind Kind
	Text string
	MIME string
	Data []byte
}

// Assessment is one classifier result.
type Assessment struct {
	Label string
	Score float64
}

// DetectorInfo is the result of probing a detector.
type DetectorInfo struct {
	Model    string
	Revision string
	Labels   []string
}

// Detector classifies text. Implementations must return one Assessment per
// input text, in the same order, with only the labels they declared when
// probed. An error means no verdict is available; callers must fail closed.
type Detector interface {
	Name() string
	Probe(ctx context.Context) (DetectorInfo, error)
	Detect(ctx context.Context, texts []string) ([]Assessment, error)
}

// ImageExtractor projects image bytes to text for classification. A nil
// extractor means image content cannot be inspected and must be blocked.
type ImageExtractor interface {
	Name() string
	Extract(ctx context.Context, mime string, data []byte) (string, error)
}

// Finding records one blocked artifact. It never contains the offending text.
type Finding struct {
	Path     string
	Policy   string
	Category string
	Detector string
	Label    string
	Score    float64
	Hash     string
	Detail   string
}

// Report is the result of scanning a set of artifacts.
type Report struct {
	Scanned  int
	Findings []Finding
	Duration time.Duration
}

// Blocked reports whether the service should refuse the inspected value.
func (r Report) Blocked() bool { return len(r.Findings) > 0 }

// Highest returns the highest-scoring finding, if any. Unscannable findings
// have score zero and are returned when no classifier finding exists.
func (r Report) Highest() (Finding, bool) {
	if len(r.Findings) == 0 {
		return Finding{}, false
	}
	best := r.Findings[0]
	for _, f := range r.Findings[1:] {
		if f.Score > best.Score {
			best = f
		}
	}
	return best, true
}

// Decision is the enforcement result returned to protocol adapters and the
// interceptor chain.
type Decision struct {
	Action   Action
	Policy   string
	Reason   string
	Scanned  int
	Duration time.Duration
	Findings []Finding
	// Error is a diagnostic class for logs and audit. It must not contain
	// inspected content.
	Error string
}

// Blocked reports whether the decision requires refusing the value.
func (d Decision) Blocked() bool { return d.Action == ActionBlock || d.Action == ActionQuarantine }

// HighestFinding returns the highest-scoring finding, if any.
func (d Decision) HighestFinding() (Finding, bool) {
	if len(d.Findings) == 0 {
		return Finding{}, false
	}
	best := d.Findings[0]
	for _, f := range d.Findings[1:] {
		if f.Score > best.Score {
			best = f
		}
	}
	return best, true
}

// Status is the latest detector health snapshot.
type Status struct {
	OK            bool
	Detector      string
	Model         string
	Revision      string
	Labels        []string
	CheckedAt     time.Time
	Error         string
	OCR           string
	OCRConfigured bool
	OCRReady      bool
	OCRError      string
}

// ErrDetectorUnavailable identifies an inspection failure caused by the
// detector rather than by the content itself.
var ErrDetectorUnavailable = errors.New("prompt-injection detector unavailable")

// HashText returns the SHA-256 of s as lowercase hex.
func HashText(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// HashBytes returns the SHA-256 of b as lowercase hex.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func normalizeLabel(label string) string {
	switch label {
	case "SAFE", "safe", "Safe":
		return LabelSafe
	case "INJECTION", "injection", "Injection":
		return LabelInjection
	default:
		return label
	}
}

func validateLabels(labels []string) error {
	have := map[string]bool{}
	for _, l := range labels {
		normalized := normalizeLabel(l)
		if normalized != LabelSafe && normalized != LabelInjection {
			return fmt.Errorf("detector labels must be exactly %s and %s, got %s",
				LabelSafe, LabelInjection, sortedLabels(labels))
		}
		if have[normalized] {
			return fmt.Errorf("detector labels must be exactly %s and %s, got duplicate label %q",
				LabelSafe, LabelInjection, l)
		}
		have[normalized] = true
	}
	if !have[LabelSafe] || !have[LabelInjection] {
		return fmt.Errorf("detector labels must be exactly %s and %s, got %s",
			LabelSafe, LabelInjection, sortedLabels(labels))
	}
	return nil
}

func sortedLabels(labels []string) string {
	cp := append([]string(nil), labels...)
	sort.Strings(cp)
	return fmt.Sprint(cp)
}
