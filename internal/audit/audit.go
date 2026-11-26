package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	queueCapacity = 256
	ringCapacity  = 100
)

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

type Logger struct {
	ch       chan Event
	done     chan struct{}
	signer   *Signer
	lastSeq  uint64
	lastHash string

	sendMu    sync.RWMutex
	closeOnce sync.Once
	closeErr  error

	mu   sync.RWMutex
	ring []Event
	subs map[chan Event]struct{}
	file *os.File
	otel *otlpExporter

	closed bool
}

func NewLogger(logPath, otelEndpoint string) (*Logger, error) {
	return NewSignedLogger(logPath, otelEndpoint, nil)
}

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
		l.preloadRing(logPath)

		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		l.file = f
	}

	go l.loop()
	return l, nil
}

func (l *Logger) preloadRing(logPath string) {
	f, err := os.Open(logPath)
	if err != nil {
		return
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
}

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

func (l *Logger) Subscribe(lines int) ([]Event, <-chan Event, func()) {
	ch := make(chan Event, 64)

	l.sendMu.RLock()
	closed := l.closed
	l.sendMu.RUnlock()

	l.mu.Lock()
	if closed {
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

func (l *Logger) Close() error {
	l.closeOnce.Do(func() {
		l.sendMu.Lock()
		l.closed = true
		close(l.ch)
		l.sendMu.Unlock()

		<-l.done

		l.mu.Lock()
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

func (l *Logger) loop() {
	defer close(l.done)

	for ev := range l.ch {
		if l.signer != nil {
			nextSeq := l.lastSeq + 1
			if err := l.signer.SignEvent(&ev, nextSeq, l.lastHash); err == nil {
				l.lastSeq = nextSeq
				l.lastHash = ev.Hash
			}
		}
		if l.file != nil {
			if raw, err := json.Marshal(ev); err == nil {
				raw = append(raw, '\n')
				_, _ = l.file.Write(raw)
			}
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

func (l *Logger) appendRing(ev Event) {
	if len(l.ring) >= ringCapacity {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = ev
		return
	}
	l.ring = append(l.ring, ev)
}
