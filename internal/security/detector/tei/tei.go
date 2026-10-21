// Package tei implements a local Hugging Face Text Embeddings Inference (TEI)
// sequence-classification client for Outpost's prompt-injection detector.
//
// TEI's /predict endpoint accepts a single sequence, a pair, or a batch. A flat
// JSON array of strings is interpreted as one pair, so batches are sent as
// nested arrays: {"inputs":[["first"],["second"]]}.
package tei

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/security"
)

const (
	healthPath  = "/health"
	infoPath    = "/info"
	predictPath = "/predict"
)

// Client is a TEI sequence-classification detector.
type Client struct {
	baseURL string
	http    *http.Client
}

// New validates the TEI base URL and returns a client. timeout bounds each
// HTTP request; callers may also shorten it with a context deadline.
func New(rawURL string, timeout time.Duration) (*Client, error) {
	if strings.TrimSpace(rawURL) != rawURL || strings.ContainsAny(rawURL, " \t\r\n") {
		return nil, fmt.Errorf("invalid TEI detector URL %q: whitespace is not allowed", rawURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid TEI detector URL %q: %w", rawURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid TEI detector URL %q: scheme must be http or https", rawURL)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid TEI detector URL %q: host is required", rawURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid TEI detector URL %q: query and fragment are not supported", rawURL)
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &Client{
		baseURL: strings.TrimRight(rawURL, "/"),
		http:    &http.Client{Timeout: timeout},
	}, nil
}

// Name implements security.Detector.
func (c *Client) Name() string { return "tei" }

// Probe checks that TEI is healthy, serves a sequence-classification model,
// and exposes exactly the SAFE and INJECTION labels.
func (c *Client) Probe(ctx context.Context) (security.DetectorInfo, error) {
	var info struct {
		ModelID   string                     `json:"model_id"`
		ModelSHA  string                     `json:"model_sha"`
		ModelType map[string]json.RawMessage `json:"model_type"`
	}
	if err := c.getJSON(ctx, healthPath, nil); err != nil {
		return security.DetectorInfo{}, err
	}
	if err := c.getJSON(ctx, infoPath, &info); err != nil {
		return security.DetectorInfo{}, err
	}
	classifier, ok := info.ModelType["classifier"]
	if !ok {
		return security.DetectorInfo{}, fmt.Errorf("TEI detector is not serving a sequence-classification model")
	}
	var classifierInfo struct {
		ID2Label map[string]string `json:"id2label"`
	}
	if err := json.Unmarshal(classifier, &classifierInfo); err != nil {
		return security.DetectorInfo{}, fmt.Errorf("decoding TEI classifier metadata: %w", err)
	}
	labels := make([]string, 0, len(classifierInfo.ID2Label))
	haveSafe, haveInjection := false, false
	for _, label := range classifierInfo.ID2Label {
		labels = append(labels, label)
		switch label {
		case security.LabelSafe:
			haveSafe = true
		case security.LabelInjection:
			haveInjection = true
		}
	}
	if len(labels) != 2 || !haveSafe || !haveInjection {
		return security.DetectorInfo{}, fmt.Errorf("TEI classifier labels must be exactly %s and %s, got %v",
			security.LabelSafe, security.LabelInjection, labels)
	}
	sort.Strings(labels)
	return security.DetectorInfo{
		Model:    info.ModelID,
		Revision: info.ModelSHA,
		Labels:   labels,
	}, nil
}

type predictRequest struct {
	Inputs   [][]string `json:"inputs"`
	Truncate bool       `json:"truncate"`
}

type prediction struct {
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

// Detect implements security.Detector. Results are returned in input order.
func (c *Client) Detect(ctx context.Context, texts []string) ([]security.Assessment, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	inputs := make([][]string, len(texts))
	for i, text := range texts {
		inputs[i] = []string{text}
	}
	body, err := json.Marshal(predictRequest{Inputs: inputs, Truncate: true})
	if err != nil {
		return nil, fmt.Errorf("encoding TEI prediction request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+predictPath, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building TEI prediction request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("calling TEI detector: %w", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("reading TEI detector response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TEI detector returned %s: %s", resp.Status, diagnosticBody(payload))
	}

	batches, err := decodePredictions(payload)
	if err != nil {
		return nil, err
	}
	if len(batches) != len(texts) {
		return nil, fmt.Errorf("TEI detector returned %d batches for %d inputs", len(batches), len(texts))
	}
	out := make([]security.Assessment, len(texts))
	for i, predictions := range batches {
		if len(predictions) == 0 {
			return nil, fmt.Errorf("TEI detector returned no predictions for input %d", i)
		}
		for _, p := range predictions {
			switch p.Label {
			case security.LabelSafe, security.LabelInjection:
			default:
				return nil, fmt.Errorf("TEI detector returned unknown label %q", p.Label)
			}
			if math.IsNaN(p.Score) || math.IsInf(p.Score, 0) || p.Score < 0 || p.Score > 1 {
				return nil, fmt.Errorf("TEI detector returned invalid score %v for label %s", p.Score, p.Label)
			}
		}
		best := predictions[0]
		for _, p := range predictions[1:] {
			// Prefer the blocking label on an exact score tie. Ambiguous
			// classifier output must not become an allow decision.
			if p.Score > best.Score || (p.Score == best.Score && p.Label == security.LabelInjection) {
				best = p
			}
		}
		out[i] = security.Assessment{Label: best.Label, Score: best.Score}
	}
	return out, nil
}

func decodePredictions(payload []byte) ([][]prediction, error) {
	var batch [][]prediction
	if err := json.Unmarshal(payload, &batch); err == nil {
		return batch, nil
	}
	var single []prediction
	if err := json.Unmarshal(payload, &single); err != nil {
		return nil, fmt.Errorf("decoding TEI prediction response: %w", err)
	}
	return [][]prediction{single}, nil
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("building TEI request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("calling TEI %s: %w", path, err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading TEI %s response: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("TEI %s returned %s: %s", path, resp.Status, diagnosticBody(payload))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("decoding TEI %s response: %w", path, err)
	}
	return nil
}

func diagnosticBody(payload []byte) string {
	return security.SanitizeDiagnostic(string(payload))
}
