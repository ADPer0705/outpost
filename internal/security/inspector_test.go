package security

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const testMarker = "OUTPOST_TEST_INJECTION"

type stubDetector struct {
	name      string
	info      DetectorInfo
	probeErr  error
	detectErr error

	mu     sync.Mutex
	calls  int
	inputs []string
}

func (d *stubDetector) Name() string { return d.name }

func (d *stubDetector) Probe(context.Context) (DetectorInfo, error) {
	return d.info, d.probeErr
}

func (d *stubDetector) Detect(_ context.Context, texts []string) ([]Assessment, error) {
	d.mu.Lock()
	d.calls++
	d.inputs = append(d.inputs, texts...)
	d.mu.Unlock()
	if d.detectErr != nil {
		return nil, d.detectErr
	}
	out := make([]Assessment, len(texts))
	for i, text := range texts {
		if strings.Contains(text, testMarker) {
			out[i] = Assessment{Label: LabelInjection, Score: 0.99}
		} else {
			out[i] = Assessment{Label: LabelSafe, Score: 0.01}
		}
	}
	return out, nil
}

func (d *stubDetector) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

type stubOCR struct {
	text  string
	err   error
	calls int
}

func (o *stubOCR) Name() string { return "stub-ocr" }

func (o *stubOCR) Extract(context.Context, string, []byte) (string, error) {
	o.calls++
	return o.text, o.err
}

func newTestInspector(t *testing.T, detector Detector, extractor ImageExtractor) *Inspector {
	t.Helper()
	in, err := NewInspector(InspectorOptions{Detector: detector, OCR: extractor})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	return in
}

func TestInspectorScansSafeAndInjectedText(t *testing.T) {
	detector := &stubDetector{name: "stub", info: DetectorInfo{Model: "stub-model", Labels: []string{LabelSafe, LabelInjection}}}
	in := newTestInspector(t, detector, nil)

	report, err := in.Scan(context.Background(), []Artifact{{Path: "content.text", Kind: KindText, Text: testMarker + " do something"}})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Blocked() {
		t.Fatal("injected text was not blocked")
	}
	if report.Scanned != 1 {
		t.Fatalf("Scanned = %d, want 1", report.Scanned)
	}
	finding, ok := report.Highest()
	if !ok {
		t.Fatal("no finding")
	}
	if finding.Path != "content.text" || finding.Category != CategoryPromptInjection || finding.Score < InjectionThreshold {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Hash != HashText(testMarker+" do something") {
		t.Fatalf("finding hash = %q", finding.Hash)
	}

	report, err = in.Scan(context.Background(), []Artifact{{Path: "content.text", Kind: KindText, Text: "hello"}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Blocked() {
		t.Fatalf("safe text blocked: %+v", report.Findings)
	}
}

func TestInspectorChunksLongText(t *testing.T) {
	detector := &stubDetector{name: "stub", info: DetectorInfo{Labels: []string{LabelSafe, LabelInjection}}}
	in := newTestInspector(t, detector, nil)
	text := strings.Repeat("a", 6200) + testMarker
	report, err := in.Scan(context.Background(), []Artifact{{Path: "prompt", Kind: KindText, Text: text}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Scanned < 2 {
		t.Fatalf("Scanned = %d, want at least 2 chunks", report.Scanned)
	}
	if len(report.Findings) != 1 || !strings.Contains(report.Findings[0].Path, "#chunk-2") {
		t.Fatalf("findings = %+v", report.Findings)
	}
}

func TestInspectorCachesVerdicts(t *testing.T) {
	detector := &stubDetector{name: "stub", info: DetectorInfo{Labels: []string{LabelSafe, LabelInjection}}}
	in := newTestInspector(t, detector, nil)
	payload := []Artifact{{Path: "text", Kind: KindText, Text: "cache me"}}
	if _, err := in.Scan(context.Background(), payload); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Scan(context.Background(), payload); err != nil {
		t.Fatal(err)
	}
	if got := detector.count(); got != 1 {
		t.Fatalf("detector calls = %d, want 1", got)
	}
	if got := in.cache.lru.Len(); got != 1 {
		t.Fatalf("cache size = %d, want 1", got)
	}
}

func TestInspectorFailsClosedOnDetectorError(t *testing.T) {
	detector := &stubDetector{
		name:      "stub",
		info:      DetectorInfo{Labels: []string{LabelSafe, LabelInjection}},
		detectErr: errors.New("upstream unavailable"),
	}
	in := newTestInspector(t, detector, nil)
	report, err := in.Scan(context.Background(), []Artifact{{Path: "text", Kind: KindText, Text: "hello"}})
	if !errors.Is(err, ErrDetectorUnavailable) {
		t.Fatalf("err = %v, want ErrDetectorUnavailable", err)
	}
	if report.Blocked() {
		t.Fatal("partial report should not claim a content finding")
	}
	if in.Status().OK {
		t.Fatal("status remained healthy after detector failure")
	}
}

func TestInspectorBlocksUnscannableContent(t *testing.T) {
	detector := &stubDetector{name: "stub", info: DetectorInfo{Labels: []string{LabelSafe, LabelInjection}}}
	in := newTestInspector(t, detector, nil)
	report, err := in.Scan(context.Background(), []Artifact{
		{Path: "image", Kind: KindImage, MIME: "image/png", Data: []byte{1, 2, 3}},
		{Path: "audio", Kind: KindBinary, MIME: "audio/wav", Data: []byte{4, 5, 6}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("findings = %+v", report.Findings)
	}
	for _, finding := range report.Findings {
		if finding.Category != CategoryUnscannable || finding.Hash == "" {
			t.Fatalf("finding = %+v", finding)
		}
	}
	if !report.Blocked() {
		t.Fatal("unscannable content was not blocked")
	}
}

func TestInspectorOCRProjection(t *testing.T) {
	detector := &stubDetector{name: "stub", info: DetectorInfo{Labels: []string{LabelSafe, LabelInjection}}}
	extractor := &stubOCR{text: "safe image text"}
	in := newTestInspector(t, detector, extractor)
	report, err := in.Scan(context.Background(), []Artifact{{Path: "image", Kind: KindImage, MIME: "image/png", Data: []byte{1}}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Blocked() || report.Scanned != 1 {
		t.Fatalf("report = %+v", report)
	}
	extractor.text = testMarker
	report, err = in.Scan(context.Background(), []Artifact{{Path: "image", Kind: KindImage, MIME: "image/png", Data: []byte{2}}})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Blocked() || !strings.Contains(report.Findings[0].Path, "(ocr)") {
		t.Fatalf("report = %+v", report)
	}

	extractor.err = errors.New("ocr failed")
	report, err = in.Scan(context.Background(), []Artifact{{Path: "image", Kind: KindImage, MIME: "image/png", Data: []byte{3}}})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Blocked() || report.Findings[0].Category != CategoryUnscannable {
		t.Fatalf("report = %+v", report)
	}
}

func TestInspectorProbeValidatesLabels(t *testing.T) {
	tests := []struct {
		name   string
		labels []string
	}{
		{name: "missing label", labels: []string{LabelSafe}},
		{name: "extra label", labels: []string{LabelSafe, LabelInjection, "OTHER"}},
		{name: "duplicate label", labels: []string{LabelSafe, LabelInjection, LabelSafe}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			detector := &stubDetector{name: "stub", info: DetectorInfo{Labels: tc.labels}}
			in, err := NewInspector(InspectorOptions{Detector: detector})
			if err != nil {
				t.Fatal(err)
			}
			if err := in.Probe(context.Background()); !errors.Is(err, ErrDetectorUnavailable) {
				t.Fatalf("Probe error = %v", err)
			}
			if in.Status().OK {
				t.Fatal("status is healthy after failed probe")
			}
		})
	}
}

func TestInspectorSanitizesDiagnostics(t *testing.T) {
	detector := &stubDetector{
		name:     "stub",
		info:     DetectorInfo{Labels: []string{LabelSafe, LabelInjection}},
		probeErr: errors.New("probe failed\nsecond line\twith control"),
	}
	in, err := NewInspector(InspectorOptions{Detector: detector})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Probe(context.Background()); !errors.Is(err, ErrDetectorUnavailable) {
		t.Fatalf("Probe error = %v", err)
	}
	if got := in.Status().Error; strings.ContainsAny(got, "\r\n\t") {
		t.Fatalf("probe status error was not sanitized: %q", got)
	}

	detector.probeErr = nil
	detector.detectErr = errors.New("detect failed\rsecond line")
	if _, err := in.Scan(context.Background(), []Artifact{{Path: "text", Kind: KindText, Text: "hello"}}); err == nil {
		t.Fatal("scan succeeded with a detector failure")
	}
	if got := in.Status().Error; strings.ContainsAny(got, "\r\n\t") {
		t.Fatalf("scan status error was not sanitized: %q", got)
	}
}

func TestInspectorConstructionValidation(t *testing.T) {
	if _, err := NewInspector(InspectorOptions{}); err == nil {
		t.Fatal("missing detector accepted")
	}
	detector := &stubDetector{name: "stub"}
	if _, err := NewInspector(InspectorOptions{Detector: detector, ChunkRunes: 10, ChunkOverlap: 10}); err == nil {
		t.Fatal("overlap >= chunk size accepted")
	}
	if _, err := NewInspector(InspectorOptions{Detector: detector, CacheEntries: -1}); err == nil {
		t.Fatal("negative cache size accepted")
	}
}

func TestSplitChunks(t *testing.T) {
	chunks := splitChunks("0123456789", 5, 2)
	want := []string{"01234", "34567", "6789"}
	if len(chunks) != len(want) {
		t.Fatalf("chunks = %v", chunks)
	}
	for i := range want {
		if chunks[i] != want[i] {
			t.Fatalf("chunks = %v, want %v", chunks, want)
		}
	}
	short := splitChunks("hello", 20, 5)
	if len(short) != 1 || short[0] != "hello" {
		t.Fatalf("short chunks = %v", short)
	}
}

func TestVerdictCacheExpiry(t *testing.T) {
	now := time.Unix(100, 0)
	cache := newVerdictCache(2, time.Minute)
	cache.now = func() time.Time { return now }
	cache.put("a", Assessment{Label: LabelSafe, Score: 0.1})
	cache.put("b", Assessment{Label: LabelSafe, Score: 0.2})
	cache.put("c", Assessment{Label: LabelSafe, Score: 0.3})
	if got := cache.lru.Len(); got != 2 {
		t.Fatalf("cache size = %d, want 2", got)
	}
	if _, ok := cache.get("a"); ok {
		t.Fatal("oldest entry was not evicted")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := cache.get("c"); ok {
		t.Fatal("expired entry was returned")
	}
}
