package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// queueCapacity bounds the buffered channel feeding Logger.loop so callers
	// of Logger.Record never stall on disk or OTLP I/O.
	queueCapacity = 256

	// ringCapacity bounds the in-memory tail window replayed to new
	// Logger.Subscribe clients and preloaded from existing logs at startup.
	ringCapacity = 100
)

// Event represents a single auditable runtime decision or security action
// emitted by Outpost.
//
// Produced via [Logger.Record] in internal/multiplexer (MCP tool/method calls
// and policy/security verdicts), internal/hitl (approval gate outcomes), and
// internal/sandbox (`EgressProxy` blocked outbound requests). Consumed by
// [Logger] (JSONL persistence and OTLP span export), internal/control and
// internal/cli (`outpost audit` streaming), and [VerifyChain].
//
// `Verdict` is expected to be `"ALLOW"`, `"DENY"`, `"ERROR"`, or `"SUSPEND"`
// (the OTLP exporter maps anything other than `"ALLOW"` to `STATUS_CODE_ERROR`).
// If `Timestamp` is zero when passed to [Logger.Record], it is populated with
// `time.Now().UTC()`. When signing is enabled, `Seq`, `PrevHash`, `Hash`, and
// `Sig` are overwritten by `Signer.signEvent` inside [Logger.loop].
type Event struct {
	Seq        uint64    `json:"seq,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
	TraceID    string    `json:"trace_id"`
	SpanID     string    `json:"span_id,omitempty"`
	ClientID   string    `json:"client_id"`
	SessionID  string    `json:"session_id,omitempty"`
	Method     string    `json:"method"`
	Upstream   string    `json:"upstream"`
	Tool       string    `json:"tool"`
	Tier       string    `json:"tier,omitempty"`
	RiskScore  int       `json:"risk_score,omitempty"`
	Mutations  []string  `json:"mutations,omitempty"`
	Verdict    string    `json:"verdict"` // "ALLOW" | "DENY" | "ERROR" | "SUSPEND"
	Reason     string    `json:"reason,omitempty"`
	DurationMs int64     `json:"duration_ms"`
	PrevHash   string    `json:"prev_hash,omitempty"`
	Hash       string    `json:"hash,omitempty"`
	Sig        string    `json:"sig,omitempty"`
}

// Logger asynchronously persists [Event] records to a JSONL file, maintains an
// in-memory ring buffer for live log tailing, and optionally exports spans to
// an OTLP/HTTP collector.
//
// Constructed by internal/daemon via [NewSignedLogger] (passing a nil [Signer]
// when signing is disabled) and shared across internal/multiplexer,
// internal/hitl, internal/sandbox, and internal/control. All exported methods
// (`Record`, `Subscribe`, `Close`) are safe for concurrent use. Internally, a
// single background goroutine serializes signing, file appends, ring updates,
// and subscriber broadcasts. Callers must call [Logger.Close] during shutdown
// to flush queued events and close the underlying file descriptor.
type Logger struct {
	ch       chan Event
	done     chan struct{}
	signer   *Signer
	lastSeq  uint64
	lastHash string

	sendMu    sync.RWMutex
	closeOnce sync.Once
	closeErr  error

	mu         sync.RWMutex
	ring       []Event
	subs       map[chan Event]struct{}
	subsClosed bool
	file       *os.File
	otel       *otlpExporter

	closed bool
}

// NewSignedLogger constructs and starts a [Logger] backed by an optional
// [Signer], an optional JSONL file at logPath, and an optional OTLP/HTTP trace
// endpoint.
//
// Used primarily by internal/daemon at startup (and in security/chain tests).
// When logPath is non-empty, it creates parent directories with `0700`
// permissions, preloads up to `ringCapacity` (100) trailing events and the
// highest signed `(Seq, Hash)` pair so hash chaining continues across restarts,
// and opens logPath for append-only writes with `0600` permissions.
//
// Caveat: assumes exclusive writer ownership of logPath; running multiple
// [Logger] instances against the same file will corrupt the sequence/hash
// chain.
func NewSignedLogger(logPath, otelEndpoint string, signer *Signer) (*Logger, error) {
	l := &Logger{
		ch:       make(chan Event, queueCapacity),
		done:     make(chan struct{}),
		signer:   signer,
		lastHash: genesisPrevHash,
		ring:     make([]Event, 0, ringCapacity),
		subs:     make(map[chan Event]struct{}),
		otel:     newOTLPExporter(otelEndpoint),
	}

	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
			return nil, err
		}
		if err := l.preloadRing(logPath); err != nil {
			return nil, err
		}

		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		l.file = f
	}

	go l.loop()
	return l, nil
}

// preloadRing reads an existing JSONL log during startup to seed the in-memory
// ring buffer and recover the latest signed `(lastSeq, lastHash)` chain head.
// Missing files return nil, malformed lines are skipped, and read or scanner
// errors (including lines exceeding 4 MiB) are returned to abort startup rather
// than silently resetting the chain head.
func (l *Logger) preloadRing(logPath string) error {
	f, err := os.Open(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if json.Unmarshal([]byte(line), &ev) == nil {
			l.appendRing(ev)
			if ev.Seq > l.lastSeq && ev.Hash != "" {
				l.lastSeq = ev.Seq
				l.lastHash = ev.Hash
			}
		}
	}
	return scanner.Err()
}

// Record enqueues ev for asynchronous signing, JSONL persistence, OTLP export,
// and live subscriber broadcast.
//
// Called on hot paths by internal/multiplexer, internal/hitl, and
// internal/sandbox (`EgressProxy`). If `ev.Timestamp` is zero, it is filled
// with `time.Now().UTC()`.
//
// Caveat: Record is strictly non-blocking and best-effort. If [Logger.Close]
// has already been called or the 256-entry internal queue is full, ev is
// dropped silently without error.
func (l *Logger) Record(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	l.sendMu.RLock()
	defer l.sendMu.RUnlock()
	if l.closed {
		return
	}
	select {
	case l.ch <- ev:
	default:
	}
}

// Subscribe returns up to `lines` most recent buffered [Event] records, a live
// stream channel for subsequent events, and an idempotent unsubscribe callback.
//
// Used by internal/daemon (`SubscribeAudit`) to back the admin Unix-socket
// streaming endpoint in internal/control (`GET /v1/audit` / `outpost audit`).
//
// Caveats:
//   - History is bounded by `ringCapacity` (100 events), even if `lines` is
//     larger.
//   - Each subscriber channel has a 64-event buffer; slow consumers lose frames
//     rather than blocking [Logger.loop].
//   - If the logger is already closed, Subscribe returns a nil slice, an
//     already-closed channel, and a no-op unsubscribe function.
//   - Callers must invoke the returned unsubscribe function when done to avoid
//     leaking subscriber entries.
func (l *Logger) Subscribe(lines int) ([]Event, <-chan Event, func()) {
	ch := make(chan Event, 64)

	l.mu.Lock()
	if l.subsClosed {
		close(ch)
		l.mu.Unlock()
		return nil, ch, func() {}
	}
	var history []Event
	if lines > 0 && len(l.ring) > 0 {
		start := len(l.ring) - lines
		if start < 0 {
			start = 0
		}
		history = append([]Event(nil), l.ring[start:]...)
	}
	l.subs[ch] = struct{}{}
	l.mu.Unlock()

	unsub := func() {
		l.mu.Lock()
		if _, ok := l.subs[ch]; ok {
			delete(l.subs, ch)
			close(ch)
		}
		l.mu.Unlock()
	}
	return history, ch, unsub
}

// Close stops accepting new events, waits for the background loop to drain
// already-queued events, closes all active subscriber channels, and closes the
// underlying log file (if any).
//
// Called by internal/daemon during graceful shutdown and in tests. Safe to
// call multiple times (`sync.Once`); returns any error from closing the log
// file. Note that Close does not wait for already-dispatched OTLP HTTP
// goroutines to finish.
func (l *Logger) Close() error {
	l.closeOnce.Do(func() {
		l.sendMu.Lock()
		l.closed = true
		close(l.ch)
		l.sendMu.Unlock()

		<-l.done

		l.mu.Lock()
		l.subsClosed = true
		for ch := range l.subs {
			delete(l.subs, ch)
			close(ch)
		}
		l.mu.Unlock()

		if l.file != nil {
			l.closeErr = l.file.Close()
		}
	})
	return l.closeErr
}

// loop is the single-writer goroutine that processes queued events in order:
// hash-chain signing, JSONL file append, OTLP dispatch, ring append, and
// non-blocking fan-out to active subscribers.
func (l *Logger) loop() {
	defer close(l.done)

	for ev := range l.ch {
		signedOK := false
		if l.signer != nil {
			nextSeq := l.lastSeq + 1
			if err := l.signer.signEvent(&ev, nextSeq, l.lastHash); err == nil {
				signedOK = true
			}
		}
		writeOK := true
		if l.file != nil {
			writeOK = false
			if raw, err := json.Marshal(ev); err == nil {
				raw = append(raw, '\n')
				if n, wErr := l.file.Write(raw); wErr == nil && n == len(raw) {
					writeOK = true
				}
			}
		}
		if signedOK && writeOK {
			l.lastSeq = ev.Seq
			l.lastHash = ev.Hash
		}
		l.otel.export(ev)

		l.mu.Lock()
		l.appendRing(ev)
		for sub := range l.subs {
			select {
			case sub <- ev:
			default:
				// Slow consumer; drop frame rather than stalling audit loop
			}
		}
		l.mu.Unlock()
	}
}

// appendRing appends ev to the bounded in-memory tail window, evicting the
// oldest entry once ringCapacity is reached. Caller must hold l.mu (or be in
// NewSignedLogger before loop starts).
func (l *Logger) appendRing(ev Event) {
	if len(l.ring) >= ringCapacity {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = ev
		return
	}
	l.ring = append(l.ring, ev)
}
