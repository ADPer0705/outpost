package security

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	defaultChunkRunes   = 6000
	defaultChunkOverlap = 512
	defaultBatchSize    = 16
	defaultCacheEntries = 4096
	defaultCacheTTL     = 24 * time.Hour
)

// InspectorOptions configures an Inspector. Zero values select conservative
// defaults; Detector is required.
type InspectorOptions struct {
	Detector     Detector
	OCR          ImageExtractor
	ChunkRunes   int
	ChunkOverlap int
	BatchSize    int
	CacheEntries int
	CacheTTL     time.Duration
}

// Inspector scans artifacts with one detector and optional image extractor.
// It is safe for concurrent use.
type Inspector struct {
	detector Detector
	ocr      ImageExtractor
	cache    *verdictCache

	chunkRunes   int
	chunkOverlap int
	batchSize    int

	statusMu sync.RWMutex
	status   Status
}

// NewInspector constructs an Inspector. There is intentionally no option to
// disable inspection: omitting the detector is a construction error.
func NewInspector(opts InspectorOptions) (*Inspector, error) {
	if opts.Detector == nil {
		return nil, fmt.Errorf("security inspector requires a detector")
	}
	if opts.ChunkRunes <= 0 {
		opts.ChunkRunes = defaultChunkRunes
	}
	if opts.ChunkOverlap <= 0 {
		opts.ChunkOverlap = defaultChunkOverlap
	}
	if opts.ChunkOverlap >= opts.ChunkRunes {
		return nil, fmt.Errorf("security chunk overlap %d must be smaller than chunk size %d", opts.ChunkOverlap, opts.ChunkRunes)
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultBatchSize
	}
	if opts.CacheEntries < 0 {
		return nil, fmt.Errorf("security cache entries must not be negative")
	}
	if opts.CacheEntries == 0 {
		opts.CacheEntries = defaultCacheEntries
	}
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = defaultCacheTTL
	}
	in := &Inspector{
		detector:     opts.Detector,
		ocr:          opts.OCR,
		cache:        newVerdictCache(opts.CacheEntries, opts.CacheTTL),
		chunkRunes:   opts.ChunkRunes,
		chunkOverlap: opts.ChunkOverlap,
		batchSize:    opts.BatchSize,
		status: Status{
			Detector: opts.Detector.Name(),
		},
	}
	if opts.OCR != nil {
		in.status.OCR = opts.OCR.Name()
		in.status.OCRConfigured = true
		in.status.OCRReady = true
	}
	return in, nil
}

// Probe verifies that the detector is reachable, is a classifier, and exposes
// the labels Outpost requires. It records the result for health reporting.
func (i *Inspector) Probe(ctx context.Context) error {
	info, err := i.detector.Probe(ctx)
	if err == nil {
		err = validateLabels(info.Labels)
	}
	i.statusMu.Lock()
	i.status.CheckedAt = time.Now().UTC()
	if err != nil {
		i.status.OK = false
		i.status.Error = SanitizeDiagnostic(err.Error())
		i.status.Model = info.Model
		i.status.Revision = info.Revision
		i.status.Labels = append([]string(nil), info.Labels...)
		i.statusMu.Unlock()
		return fmt.Errorf("%w: %w", ErrDetectorUnavailable, err)
	}
	i.status.OK = true
	i.status.Error = ""
	i.status.Model = info.Model
	i.status.Revision = info.Revision
	i.status.Labels = append([]string(nil), info.Labels...)
	i.statusMu.Unlock()
	return nil
}

// Status returns a copy of the latest health snapshot.
func (i *Inspector) Status() Status {
	i.statusMu.RLock()
	defer i.statusMu.RUnlock()
	st := i.status
	st.Labels = append([]string(nil), i.status.Labels...)
	return st
}

// Scan inspects every artifact. A detector failure returns an error and a
// partial report; callers must treat that as a block. Unscannable artifacts
// produce findings, so a report with findings is never a pass.
func (i *Inspector) Scan(ctx context.Context, artifacts []Artifact) (Report, error) {
	start := time.Now()
	report := Report{}

	type pendingChunk struct {
		path string
		text string
	}
	var pending []pendingChunk
	contacted := false

	recordFinding := func(path, text string, assessment Assessment) {
		if normalizeLabel(assessment.Label) != LabelInjection {
			return
		}
		if assessment.Score < InjectionThreshold {
			return
		}
		report.Findings = append(report.Findings, Finding{
			Path:     path,
			Policy:   PolicyPromptInjection,
			Category: CategoryPromptInjection,
			Detector: i.detector.Name(),
			Label:    LabelInjection,
			Score:    assessment.Score,
			Hash:     HashText(text),
			Detail:   "classifier flagged possible prompt injection",
		})
	}

	addText := func(path, text string) {
		if strings.TrimSpace(text) == "" {
			return
		}
		chunks := splitChunks(text, i.chunkRunes, i.chunkOverlap)
		for chunkIndex, chunk := range chunks {
			chunkPath := path
			if len(chunks) > 1 {
				chunkPath = path + "#chunk-" + strconv.Itoa(chunkIndex+1)
			}
			report.Scanned++
			if assessment, ok := i.cache.get(chunk); ok && i.detectorHealthy() {
				recordFinding(chunkPath, chunk, assessment)
				continue
			}
			pending = append(pending, pendingChunk{path: chunkPath, text: chunk})
		}
	}

	for _, artifact := range artifacts {
		switch artifact.Kind {
		case KindText:
			addText(artifact.Path, artifact.Text)
		case KindImage:
			if i.ocr == nil {
				report.Findings = append(report.Findings, Finding{
					Path:     artifact.Path,
					Policy:   PolicyPromptInjection,
					Category: CategoryUnscannable,
					Detector: i.detector.Name(),
					Hash:     HashBytes(artifact.Data),
					Detail:   "image text extraction is disabled",
				})
				continue
			}
			text, err := i.ocr.Extract(ctx, artifact.MIME, artifact.Data)
			if err != nil {
				i.recordOCRFailure(err)
				report.Findings = append(report.Findings, Finding{
					Path:     artifact.Path,
					Policy:   PolicyPromptInjection,
					Category: CategoryUnscannable,
					Detector: i.detector.Name(),
					Hash:     HashBytes(artifact.Data),
					Detail:   SanitizeDiagnostic("image text extraction failed: " + err.Error()),
				})
				continue
			}
			i.recordOCRSuccess()
			addText(artifact.Path+" (ocr)", text)
		case KindBinary:
			report.Findings = append(report.Findings, Finding{
				Path:     artifact.Path,
				Policy:   PolicyPromptInjection,
				Category: CategoryUnscannable,
				Detector: i.detector.Name(),
				Hash:     HashBytes(artifact.Data),
				Detail:   "binary content type cannot be inspected",
			})
		default:
			report.Findings = append(report.Findings, Finding{
				Path:     artifact.Path,
				Policy:   PolicyPromptInjection,
				Category: CategoryUnscannable,
				Detector: i.detector.Name(),
				Hash:     HashBytes(artifact.Data),
				Detail:   "unknown content type cannot be inspected",
			})
		}
	}

	for startIndex := 0; startIndex < len(pending); startIndex += i.batchSize {
		end := startIndex + i.batchSize
		if end > len(pending) {
			end = len(pending)
		}
		batch := pending[startIndex:end]
		texts := make([]string, len(batch))
		for n, item := range batch {
			texts[n] = item.text
		}
		contacted = true
		assessments, err := i.detector.Detect(ctx, texts)
		if err != nil {
			i.recordScanFailure(err)
			report.Duration = time.Since(start)
			return report, fmt.Errorf("%w: %w", ErrDetectorUnavailable, err)
		}
		if len(assessments) != len(batch) {
			err := fmt.Errorf("detector returned %d results for %d inputs", len(assessments), len(batch))
			i.recordScanFailure(err)
			report.Duration = time.Since(start)
			return report, fmt.Errorf("%w: %w", ErrDetectorUnavailable, err)
		}
		for n, assessment := range assessments {
			label := normalizeLabel(assessment.Label)
			if label != LabelSafe && label != LabelInjection {
				err := fmt.Errorf("detector returned unknown label %q", assessment.Label)
				i.recordScanFailure(err)
				report.Duration = time.Since(start)
				return report, fmt.Errorf("%w: %w", ErrDetectorUnavailable, err)
			}
			if math.IsNaN(assessment.Score) || math.IsInf(assessment.Score, 0) ||
				assessment.Score < 0 || assessment.Score > 1 {
				err := fmt.Errorf("detector returned invalid score %v", assessment.Score)
				i.recordScanFailure(err)
				report.Duration = time.Since(start)
				return report, fmt.Errorf("%w: %w", ErrDetectorUnavailable, err)
			}
			assessment.Label = label
			i.cache.put(batch[n].text, assessment)
			recordFinding(batch[n].path, batch[n].text, assessment)
		}
	}
	if contacted {
		i.recordScanSuccess()
	}
	report.Duration = time.Since(start)
	return report, nil
}

func (i *Inspector) detectorHealthy() bool {
	i.statusMu.RLock()
	defer i.statusMu.RUnlock()
	return i.status.OK
}

func (i *Inspector) recordOCRFailure(err error) {
	i.statusMu.Lock()
	i.status.OCRReady = false
	i.status.OCRError = SanitizeDiagnostic(err.Error())
	i.statusMu.Unlock()
}

func (i *Inspector) recordOCRSuccess() {
	i.statusMu.Lock()
	i.status.OCRReady = true
	i.status.OCRError = ""
	i.statusMu.Unlock()
}

func (i *Inspector) recordScanSuccess() {
	i.statusMu.Lock()
	i.status.OK = true
	i.status.Error = ""
	i.status.CheckedAt = time.Now().UTC()
	i.statusMu.Unlock()
}

func (i *Inspector) recordScanFailure(err error) {
	i.statusMu.Lock()
	i.status.OK = false
	i.status.Error = SanitizeDiagnostic(err.Error())
	i.status.CheckedAt = time.Now().UTC()
	i.statusMu.Unlock()
}

func splitChunks(text string, maxRunes, overlap int) []string {
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return []string{text}
	}
	step := maxRunes - overlap
	if step <= 0 {
		step = maxRunes
	}
	var chunks []string
	for start := 0; start < len(runes); start += step {
		end := start + maxRunes
		if end > len(runes) {
			end = len(runes)
		}
		chunks = append(chunks, string(runes[start:end]))
		if end == len(runes) {
			break
		}
	}
	return chunks
}

// SanitizeDiagnostic makes an external error or health string safe to log or
// expose: control characters become spaces and the result is bounded.
func SanitizeDiagnostic(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	const max = 240
	if runes := []rune(s); len(runes) > max {
		s = string(runes[:max]) + "..."
	}
	return s
}
