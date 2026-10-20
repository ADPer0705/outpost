// Package telemetry provides Outpost's observability primitives: structured
// logging, a small dependency-free Prometheus exposition, an append-only JSONL
// audit trail, and an in-process event bus for live monitoring.
package telemetry

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// Labels is a set of label key/value pairs attached to a metric.
type Labels map[string]string

// DefaultBuckets are the histogram buckets used for latencies in seconds.
var DefaultBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

const (
	typCounter   = "counter"
	typGauge     = "gauge"
	typHistogram = "histogram"
)

// Metrics is a minimal, concurrency-safe metric registry that renders the
// Prometheus text exposition format. It deliberately avoids a large client
// dependency: Outpost's metric surface is small and well understood.
type Metrics struct {
	mu       sync.RWMutex
	families map[string]*family
}

type family struct {
	name string
	help string
	typ  string

	mu     sync.Mutex
	series map[string]*series
	// order preserves first-seen series order for stable output.
	order []string
}

type series struct {
	mu sync.Mutex

	labels string // rendered as `{k="v",...}`

	value float64 // counter / gauge

	bounds []float64 // histogram upper bounds
	counts []uint64  // per-bucket counts, len == len(bounds)+1
	sum    float64
	count  uint64
}

// NewMetrics returns an empty registry.
func NewMetrics() *Metrics {
	return &Metrics{families: make(map[string]*family)}
}

func (m *Metrics) family(name, help, typ string) *family {
	m.mu.RLock()
	f := m.families[name]
	m.mu.RUnlock()
	if f != nil {
		return f
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.families[name]; f != nil {
		return f
	}
	f = &family{name: name, help: help, typ: typ, series: make(map[string]*series)}
	m.families[name] = f
	return f
}

func (f *family) get(labels Labels) *series {
	key, rendered := renderLabels(labels)
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.series[key]; s != nil {
		return s
	}
	s := &series{labels: rendered}
	if f.typ == typHistogram {
		s.bounds = DefaultBuckets
		s.counts = make([]uint64, len(DefaultBuckets)+1)
	}
	f.series[key] = s
	f.order = append(f.order, key)
	return s
}

// IncCounter increments a counter by one.
func (m *Metrics) IncCounter(name, help string, labels Labels) {
	m.AddCounter(name, help, labels, 1)
}

// AddCounter adds delta to a counter.
func (m *Metrics) AddCounter(name, help string, labels Labels, delta float64) {
	s := m.family(name, help, typCounter).get(labels)
	s.mu.Lock()
	s.value += delta
	s.mu.Unlock()
}

// SetGauge sets a gauge to v.
func (m *Metrics) SetGauge(name, help string, labels Labels, v float64) {
	s := m.family(name, help, typGauge).get(labels)
	s.mu.Lock()
	s.value = v
	s.mu.Unlock()
}

// ObserveHistogram records v in a histogram.
func (m *Metrics) ObserveHistogram(name, help string, labels Labels, v float64) {
	f := m.family(name, help, typHistogram)
	s := f.get(labels)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sum += v
	s.count++
	for i, b := range s.bounds {
		if v <= b {
			s.counts[i]++
		}
	}
	s.counts[len(s.bounds)]++ // +Inf bucket
}

// WritePrometheus renders all metrics in the Prometheus text exposition format.
func (m *Metrics) WritePrometheus(w io.Writer) error {
	m.mu.RLock()
	families := make([]*family, 0, len(m.families))
	for _, f := range m.families {
		families = append(families, f)
	}
	m.mu.RUnlock()

	sort.Slice(families, func(i, j int) bool { return families[i].name < families[j].name })

	var b strings.Builder
	for _, f := range families {
		f.mu.Lock()
		fmt.Fprintf(&b, "# HELP %s %s\n", f.name, escapeHelp(f.help))
		fmt.Fprintf(&b, "# TYPE %s %s\n", f.name, f.typ)
		for _, key := range f.order {
			s := f.series[key]
			s.mu.Lock()
			switch f.typ {
			case typCounter, typGauge:
				fmt.Fprintf(&b, "%s%s %s\n", f.name, s.labels, formatFloat(s.value))
			case typHistogram:
				// counts[i] already holds the cumulative count of
				// observations <= bounds[i].
				for i, bound := range s.bounds {
					fmt.Fprintf(&b, "%s_bucket%s %d\n", f.name, mergeLabel(s.labels, "le", formatFloat(bound)), s.counts[i])
				}
				fmt.Fprintf(&b, "%s_bucket%s %d\n", f.name, mergeLabel(s.labels, "le", "+Inf"), s.counts[len(s.bounds)])
				fmt.Fprintf(&b, "%s_sum%s %s\n", f.name, s.labels, formatFloat(s.sum))
				fmt.Fprintf(&b, "%s_count%s %d\n", f.name, s.labels, s.count)
			}
			s.mu.Unlock()
		}
		f.mu.Unlock()
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func renderLabels(labels Labels) (key, rendered string) {
	if len(labels) == 0 {
		return "", ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `%s="%s"`, k, escapeLabel(labels[k]))
	}
	sb.WriteByte('}')
	return sb.String(), sb.String()
}

func mergeLabel(rendered, k, v string) string {
	if rendered == "" {
		return fmt.Sprintf(`{%s="%s"}`, k, escapeLabel(v))
	}
	return rendered[:len(rendered)-1] + fmt.Sprintf(`,%s="%s"}`, k, escapeLabel(v))
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func formatFloat(f float64) string {
	if f == float64(int64(f)) {
		return fmt.Sprintf("%d", int64(f))
	}
	return fmt.Sprintf("%g", f)
}
