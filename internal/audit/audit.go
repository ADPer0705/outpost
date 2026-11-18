package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	queueCapacity = 256
	ringCapacity  = 100
)

type Event struct {
	Timestamp  time.Time `json:"timestamp"`
	TraceID    string    `json:"trace_id"`
	ClientID   string    `json:"client_id"`
	Method     string    `json:"method"`
	Upstream   string    `json:"upstream"`
	Tool       string    `json:"tool"`
	Verdict    string    `json:"verdict"` // "ALLOW" | "DENY" | "ERROR"
	Reason     string    `json:"reason,omitempty"`
	DurationMs int64     `json:"duration_ms"`
}

type Logger struct {
	ch      chan Event
	done    chan struct{}
	dropped atomic.Uint64

	mu   sync.RWMutex
	ring []Event
	subs map[chan Event]struct{}
	file *os.File
	otel *otlpExporter

	closed bool
}

func NewLogger(logPath, otelEndpoint string) (*Logger, error) {
	l := &Logger{
		ch:   make(chan Event, queueCapacity),
		done: make(chan struct{}),
		ring: make([]Event, 0, ringCapacity),
		subs: make(map[chan Event]struct{}),
		otel: newOTLPExporter(otelEndpoint),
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
	for scanner.Scan() {
		var ev Event
		if json.Unmarshal(scanner.Bytes(), &ev) == nil {
			l.appendRing(ev)
		}
	}
}

func (l *Logger) Record(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	select {
	case l.ch <- ev:
	default:
		l.dropped.Add(1)
	}
}

func (l *Logger) DroppedCount() uint64 {
	return l.dropped.Load()
}

func (l *Logger) Subscribe(lines int) ([]Event, <-chan Event, func()) {
	ch := make(chan Event, 64)

	l.mu.Lock()
	if l.closed {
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
	close(l.ch)
	<-l.done

	l.mu.Lock()
	l.closed = true
	for ch := range l.subs {
		delete(l.subs, ch)
		close(ch)
	}
	l.mu.Unlock()

	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func (l *Logger) loop() {
	defer close(l.done)

	for ev := range l.ch {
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
