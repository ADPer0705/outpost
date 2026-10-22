package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEvent is one record in the append-only JSONL audit trail. The schema is
// intentionally flat and stable: later security work extends it with optional
// fields rather than reshaping it.
type AuditEvent struct {
	Time            time.Time `json:"ts"`
	Agent           string    `json:"agent,omitempty"`
	AgentKind       string    `json:"agent_kind,omitempty"`
	Client          string    `json:"client,omitempty"`
	Server          string    `json:"server,omitempty"`
	Method          string    `json:"method"`
	Tool            string    `json:"tool,omitempty"`
	Direction       string    `json:"direction"`
	DurationMS      int64     `json:"duration_ms,omitempty"`
	OK              bool      `json:"ok"`
	Error           string    `json:"error,omitempty"`
	ProtocolVersion string    `json:"protocol_version,omitempty"`
	SessionID       string    `json:"session_id,omitempty"`
	// Security records the final prompt-injection verdict. It never contains
	// inspected content, only labels, score, location and a SHA-256 hash.
	Security *SecurityEvent `json:"security,omitempty"`
	// Capability records a capability-integrity change. Definitions are never
	// copied into the audit trail; only kind, change and hashes are recorded.
	Capability *CapabilityEvent `json:"capability,omitempty"`
	// Authorization records an authorization denial. Allowed requests are
	// covered by the normal request audit record.
	Authorization *AuthorizationEvent `json:"authorization,omitempty"`
}

// AuthorizationEvent is the audit-safe portion of an authorization decision.
// The principal is on the enclosing record; this object records the decision,
// capability kind, server, item and policy source, never content.
type AuthorizationEvent struct {
	Decision string `json:"decision"`
	Source   string `json:"source,omitempty"`
	Kind     string `json:"kind"`
	Server   string `json:"server"`
	Item     string `json:"item,omitempty"`
}

// CapabilityEvent is the audit-safe portion of a capability-integrity decision.
type CapabilityEvent struct {
	Change     string `json:"change"`
	Kind       string `json:"kind"`
	ItemSHA256 string `json:"item_sha256,omitempty"`
	OldSHA256  string `json:"old_sha256,omitempty"`
	NewSHA256  string `json:"new_sha256,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Status     string `json:"status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// SecurityEvent is the audit-safe portion of a security decision.
type SecurityEvent struct {
	Decision      string  `json:"decision"` // allow or block
	Policy        string  `json:"policy"`
	Action        string  `json:"action"`
	Category      string  `json:"category,omitempty"`
	Detector      string  `json:"detector,omitempty"`
	Label         string  `json:"label,omitempty"`
	Score         float64 `json:"score,omitempty"`
	Path          string  `json:"path,omitempty"`
	ContentSHA256 string  `json:"content_sha256,omitempty"`
	Findings      int     `json:"findings,omitempty"`
	DurationMS    int64   `json:"duration_ms,omitempty"`
	Error         string  `json:"error,omitempty"`
}

// Audit directions.
const (
	DirectionClientToProxy   = "client->proxy"
	DirectionProxyToUpstream = "proxy->upstream"
	DirectionUpstreamToProxy = "upstream->proxy"
	DirectionProxyToClient   = "proxy->client"
	DirectionInternal        = "internal"
)

// Audit is a concurrency-safe append-only JSONL writer.
type Audit struct {
	mu   sync.Mutex
	path string
	f    *os.File
	enc  *json.Encoder
}

// OpenAudit opens (creating if needed) the audit trail at path.
func OpenAudit(path string) (*Audit, error) {
	if path == "" {
		return nil, errors.New("audit path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating audit directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening audit trail: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	return &Audit{path: path, f: f, enc: enc}, nil
}

// Path returns the audit file location.
func (a *Audit) Path() string { return a.path }

// Write appends one event. Callers may log the returned error, but auditing
// must never take down the proxy.
func (a *Audit) Write(ev AuditEvent) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil {
		return nil
	}
	return a.enc.Encode(ev)
}

// Close flushes and closes the trail.
func (a *Audit) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil {
		return nil
	}
	err := a.f.Close()
	a.f = nil
	return err
}

// NullAudit returns an Audit whose writes are discarded. Useful in tests.
func NullAudit() *Audit { return &Audit{} }

// Tail streams existing lines from path to w and, when follow is true, blocks
// until ctx is cancelled streaming newly appended lines.
func Tail(ctx context.Context, path string, w io.Writer, follow bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	reader := bufio.NewReader(f)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if _, werr := io.WriteString(w, line); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			if !follow {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		if err != nil {
			return err
		}
	}
}
