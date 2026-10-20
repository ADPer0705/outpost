package telemetry

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestCounterAndGauge(t *testing.T) {
	m := NewMetrics()
	m.IncCounter("requests_total", "help", Labels{"server": "a"})
	m.IncCounter("requests_total", "help", Labels{"server": "a"})
	m.SetGauge("up", "help", Labels{"server": "a"}, 1)

	var b strings.Builder
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, `requests_total{server="a"} 2`) {
		t.Errorf("counter missing or wrong:\n%s", out)
	}
	if !strings.Contains(out, `up{server="a"} 1`) {
		t.Errorf("gauge missing or wrong:\n%s", out)
	}
}

func TestHistogramBucketsAreCumulative(t *testing.T) {
	m := NewMetrics()
	// Two observations, both under the smallest (0.001s) bucket.
	m.ObserveHistogram("lat", "help", Labels{"server": "a"}, 0.0005)
	m.ObserveHistogram("lat", "help", Labels{"server": "a"}, 0.0008)

	var b strings.Builder
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()

	// Every finite bucket must equal the sample count (2), not a running sum.
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "lat_bucket") {
			if !strings.HasSuffix(line, " 2") {
				t.Errorf("bucket count should be 2 exactly once per bucket, got %q", line)
			}
		}
	}
	if !strings.Contains(out, "lat_count{server=\"a\"} 2") {
		t.Errorf("histogram count wrong:\n%s", out)
	}
	if !strings.Contains(out, "lat_bucket{server=\"a\",le=\"+Inf\"} 2") {
		t.Errorf("+Inf bucket wrong:\n%s", out)
	}
}

func TestConcurrentMetrics(t *testing.T) {
	m := NewMetrics()
	const (
		workers    = 16
		iterations = 100
	)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iterations {
				m.IncCounter("requests_total", "help", Labels{"server": "a"})
				m.SetGauge("up", "help", Labels{"server": "a"}, 1)
				m.ObserveHistogram("lat", "help", Labels{"server": "a"}, 0.001)
				var b strings.Builder
				if err := m.WritePrometheus(&b); err != nil {
					t.Errorf("WritePrometheus: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	var b strings.Builder
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`requests_total{server="a"} %d`, workers*iterations)
	if !strings.Contains(b.String(), want) {
		t.Fatalf("counter = missing %q:\n%s", want, b.String())
	}
}

func TestLabelEscaping(t *testing.T) {
	m := NewMetrics()
	m.IncCounter("c", "help", Labels{"path": `a"b\c`})
	var b strings.Builder
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `path="a\"b\\c"`) {
		t.Errorf("labels not escaped:\n%s", b.String())
	}
}
