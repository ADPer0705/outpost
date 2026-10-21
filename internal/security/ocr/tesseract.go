// Package ocr provides Outpost's optional local image-to-text projection.
//
// Prompt-injection handling is mandatory, but OCR is optional because it
// depends on operator-installed native tooling. When OCR is disabled or
// unavailable, image content is blocked instead of passed unscanned.
package ocr

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// DefaultMaxImageBytes bounds the image handed to the OCR process.
const DefaultMaxImageBytes = 10 << 20

// Tesseract extracts text by running a local tesseract binary. Image bytes are
// written to stdin and text is read from stdout; no temporary files are used.
type Tesseract struct {
	command   string
	languages string
	timeout   time.Duration
	maxBytes  int64
}

// New returns a Tesseract extractor. The command must resolve through PATH or
// be an absolute path.
func New(command, languages string, timeout time.Duration) (*Tesseract, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, fmt.Errorf("OCR command must not be empty")
	}
	if strings.ContainsAny(command, "\x00\r\n") {
		return nil, fmt.Errorf("OCR command contains invalid characters")
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &Tesseract{
		command:   command,
		languages: strings.TrimSpace(languages),
		timeout:   timeout,
		maxBytes:  DefaultMaxImageBytes,
	}, nil
}

// Name implements security.ImageExtractor.
func (t *Tesseract) Name() string { return "tesseract" }

// Check verifies that the configured command resolves before Outpost starts
// serving. It intentionally does not require tesseract to be installed when
// OCR is disabled.
func (t *Tesseract) Check() error {
	if _, err := exec.LookPath(t.command); err != nil {
		return fmt.Errorf("OCR command %q is not available: %w", t.command, err)
	}
	return nil
}

// Extract implements security.ImageExtractor.
func (t *Tesseract) Extract(ctx context.Context, _ string, data []byte) (string, error) {
	if int64(len(data)) > t.maxBytes {
		return "", fmt.Errorf("image is larger than the %d-byte OCR limit", t.maxBytes)
	}
	if len(data) == 0 {
		return "", fmt.Errorf("image is empty")
	}
	runCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	args := []string{"stdin", "stdout"}
	if t.languages != "" {
		args = append(args, "-l", t.languages)
	}
	cmd := exec.CommandContext(runCtx, t.command, args...)
	// A killed shell may leave a child holding the output pipe open. Bound the
	// post-cancel wait so OCR always respects its timeout.
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Stdin = bytes.NewReader(data)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if runCtx.Err() != nil {
			return "", fmt.Errorf("OCR timed out after %s", t.timeout)
		}
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 240 {
			detail = detail[:240] + "..."
		}
		if detail == "" {
			return "", fmt.Errorf("OCR command failed: %w", err)
		}
		return "", fmt.Errorf("OCR command failed: %w: %s", err, detail)
	}
	return stdout.String(), nil
}
