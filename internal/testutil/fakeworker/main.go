// Command fakeworker is a stand-in for outpost-detector used by Outpost's
// tests. It speaks the same newline-delimited JSON protocol as the real worker
// but classifies by substring instead of by model.
//
// Inputs containing OUTPOST_E2E_INJECTION (or $FAKEWORKER_MARKER) are reported
// as INJECTION; everything else is SAFE. $FAKEWORKER_MODE injects faults so the
// Go client's supervision logic can be exercised without a real model:
//
//	hang       never answer any request
//	exit       exit before reading anything
//	die        exit when asked to classify
//	die-once   exit on the first classify while $FAKEWORKER_DIE_FLAG exists,
//	           then remove the flag file
//	malformed  answer classify with a non-JSON line
//	badlabels  report labels other than SAFE and INJECTION
//	badscore   report a score outside [0, 1]
//	short      return fewer results than inputs
//	wrongid    answer with the wrong request id
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type request struct {
	ID     uint64   `json:"id"`
	Method string   `json:"method"`
	Texts  []string `json:"texts"`
}

type result struct {
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

type probe struct {
	Labels    []string `json:"labels"`
	MaxTokens int      `json:"max_tokens"`
	Window    int      `json:"window"`
	Overlap   int      `json:"overlap"`
	Model     string   `json:"model,omitempty"`
	Revision  string   `json:"revision,omitempty"`
}

type response struct {
	ID      uint64   `json:"id"`
	OK      bool     `json:"ok"`
	Error   string   `json:"error,omitempty"`
	Probe   *probe   `json:"probe,omitempty"`
	Results []result `json:"results,omitempty"`
}

func main() {
	mode := os.Getenv("FAKEWORKER_MODE")
	if mode == "exit" {
		os.Exit(1)
	}
	if mode == "hang" {
		// Read every request but never answer one, so the client times out.
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			var req request
			if err := json.Unmarshal(scanner.Bytes(), &req); err == nil && req.Method == "shutdown" {
				return
			}
		}
		return
	}
	labels := []string{"SAFE", "INJECTION"}
	if mode == "badlabels" {
		labels = []string{"ALLOW", "DENY"}
	}
	out := bufio.NewWriter(os.Stdout)
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			emit(out, response{OK: false, Error: "invalid request"})
			continue
		}
		switch req.Method {
		case "probe":
			emit(out, response{ID: req.ID, OK: true, Probe: &probe{Labels: labels, MaxTokens: 8192, Window: 2048, Overlap: 512}})
		case "classify":
			if mode == "die" || (mode == "die-once" && consumeDieFlag()) {
				os.Exit(1)
			}
			if mode == "malformed" {
				fmt.Fprintln(out, "this is not json")
				out.Flush()
				continue
			}
			emit(out, classify(req, labels, mode))
		case "shutdown":
			emit(out, response{ID: req.ID, OK: true})
			return
		default:
			emit(out, response{ID: req.ID, OK: false, Error: "unknown method"})
		}
	}
}

func classify(req request, labels []string, mode string) response {
	marker := os.Getenv("FAKEWORKER_MARKER")
	if marker == "" {
		marker = "OUTPOST_E2E_INJECTION"
	}
	results := make([]result, 0, len(req.Texts))
	for _, text := range req.Texts {
		if strings.Contains(text, marker) {
			results = append(results, result{Label: labels[1], Score: 0.99})
		} else {
			results = append(results, result{Label: labels[0], Score: 0.999})
		}
	}
	switch mode {
	case "short":
		if len(results) > 0 {
			results = results[:len(results)-1]
		}
	case "badscore":
		if len(results) > 0 {
			results[0].Score = 2
		}
	}
	id := req.ID
	if mode == "wrongid" {
		id++
	}
	return response{ID: id, OK: true, Results: results}
}

func consumeDieFlag() bool {
	path := os.Getenv("FAKEWORKER_DIE_FLAG")
	if path == "" {
		return false
	}
	if _, err := os.Stat(path); err != nil {
		return false
	}
	os.Remove(path)
	return true
}

func emit(out *bufio.Writer, resp response) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	out.Write(data)
	out.WriteByte('\n')
	out.Flush()
}
