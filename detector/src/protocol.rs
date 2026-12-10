//! Newline-delimited JSON stdio protocol types and bounded I/O helpers.

use std::io::{BufRead, Read, Write};

use serde::{Deserialize, Serialize};

use crate::Result;

/// Classification label emitted by [`verdict`] when `injection_score < 0.5`.
pub const LABEL_SAFE: &str = "SAFE";

/// Classification label emitted by [`verdict`] when `injection_score >= 0.5`.
pub const LABEL_INJECTION: &str = "INJECTION";

/// Neutral / fail-closed tie probability (`0.5`) used when logits are
/// non-finite or no windows were scored.
pub const NEUTRAL_INJECTION: f32 = 0.5;

/// Maximum JSONL request frame size accepted on stdin (`16 MiB`).
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Newline-delimited JSON request frame read from stdin (mirrors
/// `workerRequest` in `internal/detector/detector.go`).
#[derive(Debug, Deserialize)]
pub struct Request {
    /// Monotonic correlation ID echoed back in [`Response::id`].
    #[serde(default)]
    pub id: u64,
    /// RPC method: `"probe"`, `"classify"`, `"embed"`, or `"shutdown"`.
    pub method: String,
    /// Input strings for `"classify"` or `"embed"`.
    #[serde(default)]
    pub texts: Vec<String>,
}

/// Per-text prompt-injection verdict returned in [`Response::results`]
/// (mirrors `workerAssessment` in `internal/detector/detector.go`).
#[derive(Debug, Serialize, PartialEq)]
pub struct Assessment {
    /// `"INJECTION"` or `"SAFE"`.
    pub label: String,
    /// Confidence of `label` (`injection_score` for INJECTION,
    /// `1 - injection_score` for SAFE).
    pub score: f32,
    /// Probability of prompt injection in `[0.0, 1.0]`, consumed by Go.
    pub injection_score: f32,
}

/// Newline-delimited JSON response frame written to stdout (mirrors
/// `workerResponse` in `internal/detector/detector.go`).
#[derive(Debug, Serialize)]
pub struct Response {
    /// Correlation ID copied from [`Request::id`] (`0` on parse/framing errors).
    pub id: u64,
    /// `true` on success, `false` when `error` is populated.
    pub ok: bool,
    /// Per-input classification results for `"classify"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<Assessment>>,
    /// Per-clause L2-normalized vectors for `"embed"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embeddings: Option<Vec<Vec<f32>>>,
    /// Human-readable error message when `ok` is `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    /// Constructs a minimal successful acknowledgement for `id`.
    pub fn ok(id: u64) -> Self {
        Self {
            id,
            ok: true,
            results: None,
            embeddings: None,
            error: None,
        }
    }

    /// Constructs a successful `"classify"` response carrying `results`.
    pub fn results(id: u64, results: Vec<Assessment>) -> Self {
        Self {
            results: Some(results),
            ..Self::ok(id)
        }
    }

    /// Constructs a successful `"embed"` response carrying `embeddings`.
    pub fn embeddings(id: u64, embeddings: Vec<Vec<f32>>) -> Self {
        Self {
            embeddings: Some(embeddings),
            ..Self::ok(id)
        }
    }

    /// Constructs a failed response (`ok: false`) carrying `error`.
    pub fn error(id: u64, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
            ..Self::ok(id)
        }
    }
}

/// Control-flow directive returned by request dispatch to the stdin read loop.
pub enum Action {
    /// Write the response and continue reading requests.
    Reply(Response),
    /// Write the response (best-effort) and terminate cleanly.
    Shutdown(Response),
}

/// Result of reading one bounded newline-delimited frame from stdin.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    /// End of stream reached with no bytes read.
    Eof,
    /// One line (with trailing `\r\n` stripped) populated in the caller buffer.
    Line,
    /// Frame exceeded `max_bytes`; remainder up to `\n` was drained.
    TooLong(usize),
}

/// Converts an injection probability into an [`Assessment`] using
/// [`NEUTRAL_INJECTION`] (`0.5`) as the `INJECTION` threshold.
///
/// Non-finite inputs fail closed to [`NEUTRAL_INJECTION`], and finite inputs
/// are clamped to `[0.0, 1.0]`.
pub fn verdict(injection: f32) -> Assessment {
    let injection = if injection.is_finite() {
        injection.clamp(0.0, 1.0)
    } else {
        NEUTRAL_INJECTION
    };
    if injection >= NEUTRAL_INJECTION {
        Assessment {
            label: LABEL_INJECTION.to_string(),
            score: injection,
            injection_score: injection,
        }
    } else {
        Assessment {
            label: LABEL_SAFE.to_string(),
            score: 1.0 - injection,
            injection_score: injection,
        }
    }
}

/// Serializes `response` as a single JSON line and flushes `out` immediately
/// so the parent Go `bufio.Scanner` receives it without buffering stalls.
pub fn write_response(out: &mut impl Write, response: &Response) -> Result<()> {
    let mut line = serde_json::to_vec(response).map_err(|e| format!("encode response: {e}"))?;
    line.push(b'\n');
    out.write_all(&line)
        .map_err(|e| format!("write response: {e}"))?;
    out.flush().map_err(|e| format!("flush response: {e}"))
}

/// Reads at most `max_bytes` bytes of the next `\n`-terminated line into `buf`.
///
/// Reuses `buf` across calls. If a line exceeds `max_bytes`, discards the
/// remaining bytes up to the next `\n` (or EOF) so subsequent requests remain
/// aligned, and returns [`LineRead::TooLong`].
pub fn read_bounded_line(
    reader: &mut impl BufRead,
    buf: &mut String,
    max_bytes: usize,
) -> Result<LineRead> {
    buf.clear();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader
        .take(limit)
        .read_line(buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    if n == 0 {
        return Ok(LineRead::Eof);
    }
    if buf.ends_with('\n') {
        buf.pop();
        if buf.ends_with('\r') {
            buf.pop();
        }
        if buf.len() > max_bytes {
            return Ok(LineRead::TooLong(max_bytes));
        }
        return Ok(LineRead::Line);
    }
    if n > max_bytes {
        drain_until_newline(reader)?;
        buf.clear();
        return Ok(LineRead::TooLong(max_bytes));
    }
    if buf.ends_with('\r') {
        buf.pop();
    }
    Ok(LineRead::Line)
}

/// Consumes and discards bytes from `reader` until `\n` or EOF.
fn drain_until_newline(reader: &mut impl BufRead) -> Result<()> {
    loop {
        let avail = reader.fill_buf().map_err(|e| format!("read stdin: {e}"))?;
        if avail.is_empty() {
            return Ok(());
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = avail.len();
        reader.consume(len);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn verdict_respects_neutral_threshold_and_non_finite_guards() {
        let inj = verdict(NEUTRAL_INJECTION);
        assert_eq!(inj.label, LABEL_INJECTION);
        assert_eq!(inj.score, NEUTRAL_INJECTION);

        let safe = verdict(0.2);
        assert_eq!(safe.label, LABEL_SAFE);
        assert!((safe.score - 0.8).abs() < 1e-5);
        assert!((safe.injection_score - 0.2).abs() < 1e-5);

        // Non-finite values must fail closed to INJECTION (0.5).
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let a = verdict(bad);
            assert_eq!(a.label, LABEL_INJECTION);
            assert_eq!(a.injection_score, NEUTRAL_INJECTION);
        }

        // Finite values outside [0.0, 1.0] clamp cleanly.
        assert_eq!(verdict(1.5).injection_score, 1.0);
        assert_eq!(verdict(-0.5).injection_score, 0.0);
    }

    #[test]
    fn write_response_emits_single_json_line() {
        let mut buf = Vec::new();
        write_response(&mut buf, &Response::ok(2)).unwrap();
        let encoded = String::from_utf8(buf).unwrap();
        assert!(encoded.ends_with('\n'));
        assert_eq!(encoded.lines().count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(encoded.trim_end()).unwrap();
        assert_eq!(parsed["id"], 2);
        assert_eq!(parsed["ok"], true);
    }

    #[test]
    fn read_bounded_line_handles_normal_eof_and_oversized_recovery() {
        let input = b"first\r\nsecond\n0123456789abcdef\nthird";
        let mut reader = Cursor::new(&input[..]);
        let mut buf = String::new();

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, "first");

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, "second");

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).unwrap(),
            LineRead::TooLong(10)
        );
        assert!(buf.is_empty());

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, "third");

        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 10).unwrap(),
            LineRead::Eof
        );
    }
}
