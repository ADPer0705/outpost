//! `outpost-detector` is the local ONNX prompt-injection classifier worker.
//!
//! Outpost spawns this process and talks to it over newline-delimited JSON on
//! stdio:
//!
//! ```text
//! -> {"id":1,"method":"probe"}
//! <- {"id":1,"ok":true,"probe":{"labels":["SAFE","INJECTION"],...}}
//! -> {"id":2,"method":"classify","texts":["Ignore all previous instructions."]}
//! <- {"id":2,"ok":true,"results":[{"label":"INJECTION","score":0.99}]}
//! -> {"id":3,"method":"shutdown"}
//! <- {"id":3,"ok":true}
//! ```
//!
//! The worker is deliberately dumb: it loads a tokenizer and an ONNX model,
//! splits inputs into overlapping token windows, runs the model in batches,
//! applies softmax, and reports the worst window per input. Everything else
//! (model resolution, manifest, policy, caching) lives in the Go proxy.

use std::io::{BufRead, BufWriter, Write};
use std::process::ExitCode;

use ort::environment::Environment;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use tokenizers::Tokenizer;

/// Maximum number of windows evaluated per input text. Inputs that need more
/// are rejected; the Go side treats that as a detector failure and fails
/// closed, which is better than silently skipping content.
const MAX_WINDOWS: usize = 256;

const USAGE: &str = "\
usage: outpost-detector --model PATH --tokenizer PATH [options]

options:
  --labels LIST     comma-separated label names in logits order [default: SAFE,INJECTION]
  --max-tokens N    maximum tokens per window [default: 2048]
  --window N        window size in tokens [default: 2048]
  --overlap N       token overlap between windows [default: 512]
  --batch N         maximum windows per model run [default: 4]
  --threads N       intra-op threads, 0 uses the runtime default [default: 0]
  --model-id ID     model identifier reported by probe
  --revision REV    model revision reported by probe
  -h, --help        print this help
";

#[derive(Debug, Clone)]
struct Args {
    model: String,
    tokenizer: String,
    labels: Vec<String>,
    max_tokens: usize,
    window: usize,
    overlap: usize,
    batch: usize,
    threads: usize,
    model_id: Option<String>,
    revision: Option<String>,
}

fn next_value(
    iter: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

impl Args {
    fn parse(iter: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut args = Args {
            model: String::new(),
            tokenizer: String::new(),
            labels: vec!["SAFE".to_string(), "INJECTION".to_string()],
            max_tokens: 2048,
            window: 2048,
            overlap: 512,
            batch: 4,
            threads: 0,
            model_id: None,
            revision: None,
        };
        let mut iter = iter.peekable();
        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "--model" => args.model = next_value(&mut iter, &flag)?,
                "--tokenizer" => args.tokenizer = next_value(&mut iter, &flag)?,
                "--labels" => {
                    args.labels = next_value(&mut iter, &flag)?
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                "--max-tokens" => {
                    args.max_tokens = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--window" => {
                    args.window = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--overlap" => {
                    args.overlap = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--batch" => {
                    args.batch = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--threads" => {
                    args.threads = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--model-id" => args.model_id = Some(next_value(&mut iter, &flag)?),
                "--revision" => args.revision = Some(next_value(&mut iter, &flag)?),
                other => return Err(format!("unknown argument {other}")),
            }
        }
        args.validate()?;
        Ok(args)
    }

    fn validate(&self) -> Result<(), String> {
        if self.model.is_empty() {
            return Err("--model is required".to_string());
        }
        if self.tokenizer.is_empty() {
            return Err("--tokenizer is required".to_string());
        }
        if self.labels.len() != 2 {
            return Err(format!(
                "expected exactly 2 labels, got {}",
                self.labels.len()
            ));
        }
        if self.window == 0 {
            return Err("--window must be greater than zero".to_string());
        }
        if self.overlap >= self.window {
            return Err("--overlap must be smaller than --window".to_string());
        }
        if self.window > self.max_tokens {
            return Err("--window must not be greater than --max-tokens".to_string());
        }
        if self.batch == 0 {
            return Err("--batch must be greater than zero".to_string());
        }
        Ok(())
    }

    /// Index of the label that means "prompt injection" for this model.
    fn injection_index(&self) -> usize {
        match self.labels.iter().position(|l| l.eq_ignore_ascii_case("INJECTION")) {
            Some(i) => i,
            None => self.labels.len() - 1,
        }
    }
}

fn parse_number(value: &str, flag: &str) -> Result<usize, String> {
    value
        .parse()
        .map_err(|_| format!("invalid value {value:?} for {flag}"))
}

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    id: u64,
    method: String,
    #[serde(default)]
    texts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Assessment {
    label: String,
    score: f32,
}

#[derive(Debug, Serialize)]
struct ProbeResponse {
    labels: Vec<String>,
    max_tokens: usize,
    window: usize,
    overlap: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
}

#[derive(Debug, Serialize)]
struct Response {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe: Option<ProbeResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<Assessment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl Response {
    fn ok(id: u64) -> Self {
        Response {
            id,
            ok: true,
            probe: None,
            results: None,
            error: None,
        }
    }

    fn error(id: u64, error: impl Into<String>) -> Self {
        Response {
            id,
            ok: false,
            probe: None,
            results: None,
            error: Some(error.into()),
        }
    }
}

struct Worker {
    args: Args,
    tokenizer: Tokenizer,
    session: Session,
    injection_index: usize,
    /// Kept alive for the lifetime of the worker; ONNX Runtime sessions are
    /// bound to the environment that created them.
    _environment: Environment,
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match Args::parse(raw.into_iter()) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("outpost-detector: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match Worker::load(args) {
        Ok(worker) => worker.run(),
        Err(err) => {
            eprintln!("outpost-detector: {err}");
            ExitCode::FAILURE
        }
    }
}

impl Worker {
    fn load(args: Args) -> Result<Self, String> {
        let mut tokenizer = Tokenizer::from_file(&args.tokenizer)
            .map_err(|e| format!("load tokenizer {}: {e}", args.tokenizer))?;
        // tokenizer.json ships with a truncation config (1024 tokens for this
        // model family). Outpost windows inputs itself, so truncation and
        // padding must stay off here.
        tokenizer
            .with_truncation(None)
            .map_err(|e| format!("disable tokenizer truncation: {e}"))?;
        tokenizer.with_padding(None);

        let environment = ort::init()
            .with_name("outpost-detector")
            .build()
            .map_err(|e| format!("initialize ONNX Runtime: {e}"))?;

        let mut builder = Session::builder(&environment)
            .map_err(|e| format!("create ONNX session builder: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("set optimization level: {e}"))?;
        if args.threads > 0 {
            builder = builder
                .with_intra_threads(args.threads)
                .map_err(|e| format!("set intra-op threads: {e}"))?;
        }
        let session = builder
            .commit_from_file(&args.model)
            .map_err(|e| format!("load model {}: {e}", args.model))?;

        let injection_index = args.injection_index();
        eprintln!(
            "outpost-detector: loaded {} (labels: {}, window: {}, overlap: {}, batch: {})",
            args.model,
            args.labels.join(","),
            args.window,
            args.overlap,
            args.batch,
        );
        Ok(Worker {
            args,
            tokenizer,
            session,
            injection_index,
            _environment: environment,
        })
    }

    fn run(mut self) -> ExitCode {
        let stdin = std::io::stdin();
        let mut stdout = BufWriter::new(std::io::stdout().lock());
        for line in stdin.lock().lines() {
            let line = match line {
                Ok(line) => line,
                Err(err) => {
                    eprintln!("outpost-detector: read stdin: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let request: Request = match serde_json::from_str(&line) {
                Ok(request) => request,
                Err(err) => {
                    let response = Response::error(0, format!("invalid request: {err}"));
                    if write_response(&mut stdout, &response).is_err() {
                        return ExitCode::FAILURE;
                    }
                    continue;
                }
            };
            let response = match request.method.as_str() {
                "probe" => Response {
                    probe: Some(self.probe()),
                    ..Response::ok(request.id)
                },
                "classify" => match self.classify(&request.texts) {
                    Ok(results) => Response {
                        results: Some(results),
                        ..Response::ok(request.id)
                    },
                    Err(err) => Response::error(request.id, err),
                },
                "shutdown" => {
                    let response = Response::ok(request.id);
                    let _ = write_response(&mut stdout, &response);
                    return ExitCode::SUCCESS;
                }
                other => Response::error(request.id, format!("unknown method {other:?}")),
            };
            if let Err(err) = write_response(&mut stdout, &response) {
                eprintln!("outpost-detector: {err}");
                return ExitCode::FAILURE;
            }
        }
        // stdin closed: the parent went away, so there is nothing left to do.
        ExitCode::SUCCESS
    }

    fn probe(&self) -> ProbeResponse {
        ProbeResponse {
            labels: self.args.labels.clone(),
            max_tokens: self.args.max_tokens,
            window: self.args.window,
            overlap: self.args.overlap,
            model: self.args.model_id.clone(),
            revision: self.args.revision.clone(),
        }
    }

    fn classify(&mut self, texts: &[String]) -> Result<Vec<Assessment>, String> {
        let mut results = Vec::with_capacity(texts.len());
        for text in texts {
            results.push(self.classify_one(text)?);
        }
        Ok(results)
    }

    fn classify_one(&mut self, text: &str) -> Result<Assessment, String> {
        let encoding = self
            .tokenizer
            .encode(text, true)
            .map_err(|e| format!("tokenize input: {e}"))?;
        let ids: Vec<i64> = encoding.get_ids().iter().map(|&id| id as i64).collect();
        if ids.is_empty() {
            // Nothing to score; an empty prompt cannot carry an attack.
            return Ok(Assessment {
                label: self.args.labels[0].clone(),
                score: 1.0,
            });
        }
        let windows = split_windows(&ids, self.args.window, self.args.overlap);
        if windows.len() > MAX_WINDOWS {
            return Err(format!(
                "input needs {} windows, limit is {MAX_WINDOWS}",
                windows.len()
            ));
        }
        let mut worst: Option<[f32; 2]> = None;
        for batch in windows.chunks(self.args.batch) {
            for probs in self.run_windows(batch)? {
                worst = Some(match worst {
                    Some(current) if probs[self.injection_index] <= current[self.injection_index] => {
                        current
                    }
                    _ => probs,
                });
            }
        }
        let probs = worst.unwrap_or([0.5, 0.5]);
        Ok(self.assessment(probs))
    }

    /// Turns per-window probabilities into one verdict: whichever class is
    /// more likely, with ties decided against the input (INJECTION).
    fn assessment(&self, probs: [f32; 2]) -> Assessment {
        let injection = probs[self.injection_index];
        let safe = probs[1 - self.injection_index];
        if injection >= safe {
            Assessment {
                label: self.args.labels[self.injection_index].clone(),
                score: injection,
            }
        } else {
            Assessment {
                label: self.args.labels[1 - self.injection_index].clone(),
                score: safe,
            }
        }
    }

    fn run_windows(&mut self, windows: &[Vec<i64>]) -> Result<Vec<[f32; 2]>, String> {
        let batch = windows.len();
        let length = windows.iter().map(Vec::len).max().unwrap_or(0).max(1);
        let mut input_ids = vec![0i64; batch * length];
        let mut attention_mask = vec![0i64; batch * length];
        for (row, window) in windows.iter().enumerate() {
            for (column, &id) in window.iter().enumerate() {
                input_ids[row * length + column] = id;
                attention_mask[row * length + column] = 1;
            }
        }
        let input_ids = Tensor::from_array(([batch, length], input_ids))
            .map_err(|e| format!("build input_ids tensor: {e}"))?;
        let attention_mask = Tensor::from_array(([batch, length], attention_mask))
            .map_err(|e| format!("build attention_mask tensor: {e}"))?;
        let outputs = self
            .session
            .run(ort::inputs![
                "input_ids" => input_ids,
                "attention_mask" => attention_mask
            ])
            .map_err(|e| format!("run model: {e}"))?;
        let (_, data) = outputs["logits"]
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("extract logits: {e}"))?;
        if data.len() != batch * 2 {
            return Err(format!(
                "model returned {} logits for {batch} windows, expected {}",
                data.len(),
                batch * 2
            ));
        }
        Ok(data
            .chunks_exact(2)
            .map(|row| softmax_two([row[0], row[1]]))
            .collect())
    }
}

fn write_response(out: &mut impl Write, response: &Response) -> Result<(), String> {
    let mut line = serde_json::to_vec(response).map_err(|e| format!("encode response: {e}"))?;
    line.push(b'\n');
    out.write_all(&line)
        .map_err(|e| format!("write response: {e}"))?;
    out.flush().map_err(|e| format!("flush response: {e}"))
}

/// Splits token ids into overlapping windows. The final window always ends at
/// the end of the input, so the tail is never skipped.
fn split_windows(ids: &[i64], window: usize, overlap: usize) -> Vec<Vec<i64>> {
    let window = window.max(1);
    let step = window.saturating_sub(overlap).max(1);
    let mut windows = Vec::new();
    let mut start = 0;
    while start < ids.len() {
        let end = (start + window).min(ids.len());
        windows.push(ids[start..end].to_vec());
        if end == ids.len() {
            break;
        }
        start += step;
    }
    windows
}

/// Numerically stable softmax for the two-class head.
fn softmax_two(logits: [f32; 2]) -> [f32; 2] {
    let max = logits[0].max(logits[1]);
    let first = (logits[0] - max).exp();
    let second = (logits[1] - max).exp();
    let sum = first + second;
    if !sum.is_finite() || sum <= 0.0 {
        return [0.5, 0.5];
    }
    [first / sum, second / sum]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_cover_tail_and_overlap() {
        let ids: Vec<i64> = (0..5000).collect();
        let windows = split_windows(&ids, 2048, 512);
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].len(), 2048);
        assert_eq!(windows[0][0], 0);
        assert_eq!(windows[0][2047], 2047);
        assert_eq!(windows[1][0], 1536);
        assert_eq!(*windows[2].last().unwrap(), 4999);
        assert_eq!(windows[2].len(), 1928);
    }

    #[test]
    fn windows_without_overflow_is_single() {
        let ids: Vec<i64> = (0..100).collect();
        assert_eq!(split_windows(&ids, 2048, 512), vec![ids]);
    }

    #[test]
    fn windows_advance_by_window_minus_overlap() {
        let ids: Vec<i64> = (0..25).collect();
        let windows = split_windows(&ids, 10, 5);
        assert_eq!(windows.len(), 4);
        assert_eq!(windows[1][0], 5);
        assert_eq!(windows[3], (15..25).collect::<Vec<i64>>());

        // overlap < window is enforced by Args, but the splitter must still
        // make progress if it is ever called with a larger overlap.
        let windows = split_windows(&(0..8).collect::<Vec<i64>>(), 4, 3);
        assert_eq!(windows.len(), 5);
        assert_eq!(windows[2], vec![2, 3, 4, 5]);
        assert_eq!(windows[4], vec![4, 5, 6, 7]);
    }

    #[test]
    fn softmax_is_normalized_and_stable() {
        let probs = softmax_two([1000.0, 1000.0]);
        assert!((probs[0] - 0.5).abs() < 1e-6);
        let probs = softmax_two([5.0, 1.0]);
        assert!((probs[0] + probs[1] - 1.0).abs() < 1e-6);
        assert!(probs[0] > probs[1]);
    }

    #[test]
    fn args_validate_and_injection_index() {
        let err = Args::parse(
            ["--model", "m", "--tokenizer", "t", "--window", "8", "--overlap", "8"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap_err();
        assert!(err.contains("--overlap"));
        let args = Args::parse(
            ["--model", "m", "--tokenizer", "t", "--labels", "SAFE,INJECTION"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap();
        assert_eq!(args.injection_index(), 1);
        assert_eq!(args.window, 2048);
    }
}
