package telemetry

import (
	"sync"
	"time"
)

// Event is a live operational event, suitable for streaming to a future GUI or
// TUI. Events are best-effort: a slow subscriber loses events rather than
// blocking the proxy.
type Event struct {
	Time time.Time      `json:"ts"`
	Kind string         `json:"kind"`
	Data map[string]any `json:"data,omitempty"`
}

// Event kinds.
const (
	EventUpstreamState    = "upstream.state"
	EventToolCall         = "tool.call"
	EventRefresh          = "registry.refresh"
	EventSecurityFinding  = "security.finding"
	EventCapabilityChange = "capability.change"
	EventAuthorization    = "authorization.decision"
)

// Bus is a minimal fan-out pub/sub hub.
type Bus struct {
	mu   sync.RWMutex
	subs map[int]chan Event
	next int
}

// NewBus returns an empty bus.
func NewBus() *Bus {
	return &Bus{subs: make(map[int]chan Event)}
}

// Subscribe registers a subscriber with the given buffer size. The returned
// cancel function must be called to release resources.
func (b *Bus) Subscribe(buffer int) (<-chan Event, func()) {
	if buffer <= 0 {
		buffer = 64
	}
	ch := make(chan Event, buffer)
	b.mu.Lock()
	id := b.next
	b.next++
	b.subs[id] = ch
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)
			close(ch)
			b.mu.Unlock()
		})
	}
	return ch, cancel
}

// Publish delivers an event to every subscriber, dropping it for any
// subscriber whose buffer is full.
func (b *Bus) Publish(kind string, data map[string]any) {
	ev := Event{Time: time.Now().UTC(), Kind: kind, Data: data}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}
