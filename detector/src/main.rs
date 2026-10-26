//! `outpost-detector` is the local ONNX prompt-injection classifier worker.
//!
//! Outpost spawns this process and talks to it over newline-delimited JSON on
//! stdio:
//!
//! ```text
//! -> {"id":1,"method":"probe"}
//! <- {"id":1,"ok":true}
//! -> {"id":2,"method":"classify","texts":["Ignore all previous instructions."]}
//! <- {"id":2,"ok":true,"results":[{"label":"INJECTION","score":0.99}]}
//! -> {"id":3,"method":"shutdown"}
//! <- {"id":3,"ok":true}
//! ```
//!
//! # Process model
//!
//! The worker is deliberately dumb: it loads a tokenizer and an ONNX model,
//! splits inputs into overlapping token windows, runs the model in batches,
//! applies softmax, and reports the worst window per input. Everything else
//! (model resolution, manifest, policy, caching) lives in the Go proxy.
//!
//! One request is in flight at a time; the parent serializes calls, so this
//! process needs no locking. Requests are read from stdin until EOF or a
//! `shutdown` method, and both exit successfully.
//!
//! The parent supplies every argument; this binary has no help output because
//! it is not meant to be run by hand. See [`Args`] for the flags.
//!
//! # Classification contract
//!
//! * The head has two classes in logits order: `SAFE` at 0 and `INJECTION` at
//!   1, matching the Go proxy's label constants.
//! * Text is tokenized without truncation and split into windows of `--window`
//!   tokens that overlap by `--overlap`. The last window always ends at the end
//!   of the text, so the tail is never skipped.
//! * Inputs that need more than [`MAX_WINDOWS`] windows are rejected rather
//!   than silently truncated. The parent treats that as a detector failure and
//!   fails closed.
//! * A text's verdict comes from its *worst* window: the window with the
//!   highest injection probability decides, because a single hostile span is
//!   enough and averaging would let an attack hide in a low-scoring part.
//! * Ties, and model output that is not a usable probability, resolve to
//!   `INJECTION` rather than `SAFE`.
//!
//! # Exit codes
//!
//! `0` after EOF or `shutdown`, `1` for any failure: invalid arguments, a
//! missing artifact, or a broken stdio stream.

use std::io::{BufRead, BufWriter, Write};
use std::process::ExitCode;

use ort::environment::Environment;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use tokenizers::Tokenizer;

// ===========================================================================
// Constants
// ===========================================================================

/// Maximum number of windows evaluated per input text.
///
/// The splitter grows linearly with input length, and every window is a full
/// model run, so this is the only bound on the CPU a single text can consume.
/// At the default window of 2048 tokens and overlap of 512 it covers about
/// 393k tokens (roughly 1.5 MB of English text). Inputs that need more are
/// rejected; the parent treats that as a detector failure and fails closed,
/// which is better than silently skipping content.
const MAX_WINDOWS: usize = 256;

/// Number of classes in the classifier head. Logits are emitted in pairs.
const CLASS_COUNT: usize = 2;

/// Wire labels, matching the Go proxy's `security.Label*` constants.
const LABEL_SAFE: &str = "SAFE";
const LABEL_INJECTION: &str = "INJECTION";

/// Injection probability reported when no window produced a usable result.
///
/// It is a tie, and [`verdict`] resolves ties towards `INJECTION`, so the
/// fallback fails closed.
const NEUTRAL_INJECTION: f32 = 0.5;

/// Token id used to pad windows that are shorter than the batch's longest one.
///
/// Padding is masked out by `attention_mask`, so the value only has to be a
/// valid vocabulary index; every tokenizer in the manifest treats 0 as its
/// padding id.
const PAD_TOKEN_ID: i64 = 0;

/// Default window size and token overlap in tokens, matching the Go manifest.
const DEFAULT_WINDOW: usize = 2048;
const DEFAULT_OVERLAP: usize = 512;

/// Default number of windows per model run.
const DEFAULT_BATCH: usize = 4;

/// Name of the ONNX input carrying token ids.
const INPUT_IDS: &str = "input_ids";

/// Name of the ONNX input carrying the padding mask.
const ATTENTION_MASK: &str = "attention_mask";

/// Name of the ONNX output carrying per-class logits.
const LOGITS: &str = "logits";

/// Errors are human-readable messages: they are logged to stderr or returned
/// to the parent in the `error` field of a response. No caller matches on them,
/// so a dedicated error type would only add ceremony.
type Error = String;

/// Result alias over [`Error`], used throughout this crate.
type Result<T> = std::result::Result<T, Error>;

// ===========================================================================
// Helpers
// ===========================================================================

/// Consumes the value that follows a flag.
///
/// # Errors
///
/// Returns an error naming `flag` when the flag is the last argument.
fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Parses a non-negative integer flag value.
///
/// # Errors
///
/// Returns an error naming `flag` and quoting `value` when it is not a number.
fn parse_number(value: &str, flag: &str) -> Result<usize> {
    value
        .parse()
        .map_err(|_| format!("invalid value {value:?} for {flag}"))
}

// ===========================================================================
// 1. Command line
// ===========================================================================

/// Configuration for one worker process.
///
/// Every value comes from the parent; there is no help output because this
/// binary is not meant to be run by hand. Field docs name the flag that sets
/// each value.
#[derive(Debug)]
struct Args {
    /// `--model PATH`: ONNX model file. Required.
    model: String,
    /// `--tokenizer PATH`: the `tokenizer.json` that matches `model`. Required.
    tokenizer: String,
    /// `--window N`: tokens per model run. Every input tensor is padded to
    /// this width. Defaults to 2048.
    window: usize,
    /// `--overlap N`: tokens shared by consecutive windows. Must be smaller
    /// than `--window`. Defaults to 512.
    overlap: usize,
    /// `--batch N`: windows evaluated per model run. Defaults to 4.
    batch: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            model: String::new(),
            tokenizer: String::new(),
            window: DEFAULT_WINDOW,
            overlap: DEFAULT_OVERLAP,
            batch: DEFAULT_BATCH,
        }
    }
}

impl Args {
    /// Parses flags into a validated [`Args`].
    ///
    /// Unknown flags, missing values, non-numeric values and incoherent
    /// combinations are all errors: the process refuses to start rather than
    /// run with a configuration the parent did not ask for.
    fn parse(iter: impl Iterator<Item = String>) -> Result<Self> {
        let mut args = Args::default();
        let mut iter = iter;
        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "--model" => args.model = next_value(&mut iter, &flag)?,
                "--tokenizer" => args.tokenizer = next_value(&mut iter, &flag)?,
                "--window" => args.window = parse_number(&next_value(&mut iter, &flag)?, &flag)?,
                "--overlap" => args.overlap = parse_number(&next_value(&mut iter, &flag)?, &flag)?,
                "--batch" => args.batch = parse_number(&next_value(&mut iter, &flag)?, &flag)?,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        args.validate()?;
        Ok(args)
    }

    /// Rejects configurations the worker cannot honour.
    ///
    /// Values with a valid "empty" meaning (`--overlap 0`) are allowed; values
    /// that would make the window loop stall or the pairwise comparison
    /// meaningless are not.
    fn validate(&self) -> Result<()> {
        if self.model.is_empty() {
            return Err("--model is required".to_string());
        }
        if self.tokenizer.is_empty() {
            return Err("--tokenizer is required".to_string());
        }
        if self.window == 0 {
            return Err("--window must be greater than zero".to_string());
        }
        if self.overlap >= self.window {
            return Err("--overlap must be smaller than --window".to_string());
        }
        if self.batch == 0 {
            return Err("--batch must be greater than zero".to_string());
        }
        Ok(())
    }
}

// ===========================================================================
// 2. Wire protocol
// ===========================================================================

/// One request line from the parent.
#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    id: u64, // Correlates the response. `0` when the line had no id or failed to parse.
    method: String, // One of `probe`, `classify` or `shutdown`.
    #[serde(default)]
    texts: Vec<String>, // Inputs for `classify`; empty for the other methods.
}

/// One classifier verdict on the wire.
#[derive(Debug, Serialize)]
struct Assessment {
    label: String, // [`LABEL_SAFE`] or [`LABEL_INJECTION`].
    score: f32,    // Probability of `label`, in `[0, 1]`.
}

/// One response line to the parent.
#[derive(Debug, Serialize)]
struct Response {
    id: u64,  // Echo of [`Request::id`].
    ok: bool, // Inverse of `error`; `true` for every successful reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<Assessment>>, // Set only for `classify` replies.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>, // Set only for failures.
}

impl Response {
    /// A bare acknowledgement, used for `probe` and `shutdown`.
    fn ok(id: u64) -> Self {
        Self {
            id,
            ok: true,
            results: None,
            error: None,
        }
    }

    /// A successful `classify` reply, in input order.
    fn results(id: u64, results: Vec<Assessment>) -> Self {
        Self {
            results: Some(results),
            ..Self::ok(id)
        }
    }

    /// A failed reply. The parent treats every error as a blocked scan.
    fn error(id: u64, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
            ..Self::ok(id)
        }
    }
}

/// What the serving loop should do after one request.
enum Action {
    Reply(Response),    // Write the response and keep serving.
    Shutdown(Response), // Write the response and exit successfully.
}

/// Serializes a response as one JSON line and flushes it.
///
/// The flush matters: the parent blocks on a full line, so a buffered response
/// would deadlock the call until its timeout.
fn write_response(out: &mut impl Write, response: &Response) -> Result<()> {
    let mut line = serde_json::to_vec(response).map_err(|e| format!("encode response: {e}"))?;
    line.push(b'\n');
    out.write_all(&line)
        .map_err(|e| format!("write response: {e}"))?;
    out.flush().map_err(|e| format!("flush response: {e}"))
}

// ===========================================================================
// 3. Entry point
// ===========================================================================

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("outpost-detector: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Parses the parent's flags, loads the worker and serves until stdin closes.
fn run() -> Result<()> {
    let args = Args::parse(std::env::args().skip(1))?;
    Worker::load(args)?.run()
}

// ===========================================================================
// 4. Worker construction
// ===========================================================================

/// A loaded model plus the configuration needed to score text with it.
struct Worker {
    args: Args,                // Validated flags; also the source of windowing settings.
    tokenizer: Tokenizer,      // Tokenizer loaded with truncation and padding disabled.
    session: Session,          // ONNX Runtime session for `args.model`.
    _environment: Environment, // Kept alive for the lifetime of the worker; ONNX Runtime sessions are bound to the environment that created them.
}

impl Worker {
    /// Loads the tokenizer and model described by `args`.
    ///
    /// Loading is eager and fatal: a worker that cannot load its artifacts
    /// exits, and the parent reports the detector as unavailable.
    fn load(args: Args) -> Result<Self> {
        let tokenizer = load_tokenizer(&args.tokenizer)?;
        let environment = ort::init()
            .with_name("outpost-detector")
            .build()
            .map_err(|e| format!("initialize ONNX Runtime: {e}"))?;
        let session = load_session(&environment, &args.model)?;
        eprintln!(
            "outpost-detector: loaded {} (window: {}, overlap: {}, batch: {})",
            args.model, args.window, args.overlap, args.batch,
        );
        Ok(Self {
            args,
            tokenizer,
            session,
            _environment: environment,
        })
    }
}

/// Loads the tokenizer and disables the behaviour the worker handles itself.
///
/// `tokenizer.json` ships with a truncation config (1024 tokens for this model
/// family). Outpost windows inputs itself, so truncation and padding must stay
/// off here; otherwise long inputs would lose their tail before the splitter
/// ever saw them.
fn load_tokenizer(path: &str) -> Result<Tokenizer> {
    let mut tokenizer =
        Tokenizer::from_file(path).map_err(|e| format!("load tokenizer {path}: {e}"))?;
    tokenizer
        .with_truncation(None)
        .map_err(|e| format!("disable tokenizer truncation: {e}"))?;
    tokenizer.with_padding(None);
    Ok(tokenizer)
}

/// Creates the ONNX Runtime session for `model`.
///
/// Level 3 graph optimization trades startup time for inference throughput,
/// which is the right trade for a process that loads once and then serves
/// requests. Threads are left to the runtime default.
fn load_session(environment: &Environment, model: &str) -> Result<Session> {
    let mut builder = Session::builder(environment)
        .map_err(|e| format!("create ONNX session builder: {e}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| format!("set optimization level: {e}"))?;
    builder
        .commit_from_file(model)
        .map_err(|e| format!("load model {model}: {e}"))
}

// ===========================================================================
// 5. Serving loop
// ===========================================================================

impl Worker {
    /// Serves requests until EOF or `shutdown`.
    ///
    /// A read or write error is fatal: once the stream breaks the parent can no
    /// longer get replies, so the worker exits and the client restarts it.
    fn run(mut self) -> Result<()> {
        let stdin = std::io::stdin();
        let mut stdout = BufWriter::new(std::io::stdout().lock());
        for line in stdin.lock().lines() {
            let line = line.map_err(|err| format!("read stdin: {err}"))?;
            if line.trim().is_empty() {
                continue;
            }
            match self.handle_line(&line) {
                Action::Reply(response) => write_response(&mut stdout, &response)?,
                Action::Shutdown(response) => {
                    // Best effort: the parent asked us to stop, so a failed
                    // write does not change the outcome.
                    let _ = write_response(&mut stdout, &response);
                    return Ok(());
                }
            }
        }
        // stdin closed: the parent went away, so there is nothing left to do.
        Ok(())
    }

    /// Parses and dispatches one non-empty request line.
    ///
    /// A line that is not valid JSON still gets a response, with id `0`, so the
    /// parent is never left waiting for a reply that will not arrive.
    fn handle_line(&mut self, line: &str) -> Action {
        let request: Request = match serde_json::from_str(line) {
            Ok(request) => request,
            Err(err) => {
                return Action::Reply(Response::error(0, format!("invalid request: {err}")));
            }
        };
        self.handle_request(request)
    }

    /// Runs one parsed request.
    fn handle_request(&mut self, request: Request) -> Action {
        let id = request.id;
        match request.method.as_str() {
            "probe" => Action::Reply(Response::ok(id)),
            "classify" => match self.classify(&request.texts) {
                Ok(results) => Action::Reply(Response::results(id, results)),
                Err(err) => Action::Reply(Response::error(id, err)),
            },
            "shutdown" => Action::Shutdown(Response::ok(id)),
            other => Action::Reply(Response::error(id, format!("unknown method {other:?}"))),
        }
    }
}

// ===========================================================================
// 6. Classification
// ===========================================================================

impl Worker {
    /// Scores every text in input order.
    ///
    /// The first failure aborts the whole call. The parent treats a partial
    /// result set as an inspection failure, so returning the texts that
    /// happened to succeed would be worse than returning nothing.
    fn classify(&mut self, texts: &[String]) -> Result<Vec<Assessment>> {
        texts.iter().map(|text| self.classify_one(text)).collect()
    }

    /// Scores one text and returns the verdict of its worst window.
    fn classify_one(&mut self, text: &str) -> Result<Assessment> {
        let ids = self.tokenize(text)?;
        if ids.is_empty() {
            // Nothing to score, and an empty prompt cannot carry an attack.
            return Ok(verdict(0.0));
        }
        let windows = self.windows_for(&ids)?;
        let probability = self.worst_window(&windows)?.unwrap_or(NEUTRAL_INJECTION);
        Ok(verdict(probability))
    }

    /// Encodes `text` the way the model expects it.
    ///
    /// Special tokens are added, but truncation and padding are off (see
    /// [`load_tokenizer`]), so the result is the full text with no rows hidden.
    fn tokenize(&self, text: &str) -> Result<Vec<i64>> {
        let encoding = self
            .tokenizer
            .encode(text, true)
            .map_err(|e| format!("tokenize input: {e}"))?;
        Ok(encoding.get_ids().iter().map(|&id| id as i64).collect())
    }

    /// Splits ids into windows, rejecting inputs that would exceed the budget.
    ///
    /// The count is checked before any window is allocated, so an oversized
    /// input costs one division rather than a pass over the whole text.
    fn windows_for(&self, ids: &[i64]) -> Result<Vec<Vec<i64>>> {
        let count = window_count(ids.len(), self.args.window, self.args.overlap);
        if count > MAX_WINDOWS {
            return Err(format!(
                "input needs {count} windows, limit is {MAX_WINDOWS}"
            ));
        }
        Ok(split_windows(ids, self.args.window, self.args.overlap))
    }

    /// Runs every window and keeps the highest injection probability.
    ///
    /// Windows are evaluated in batches of `--batch` to amortize the model
    /// call. The maximum is taken across batches, so the worst window wins
    /// regardless of where it sits in the text: one hostile span is enough.
    fn worst_window(&mut self, windows: &[Vec<i64>]) -> Result<Option<f32>> {
        let mut worst: Option<f32> = None;
        for batch in windows.chunks(self.args.batch) {
            for probability in self.run_batch(batch)? {
                worst = Some(worst.map_or(probability, |current| current.max(probability)));
            }
        }
        Ok(worst)
    }
}

// ===========================================================================
// 7. Batching and inference
// ===========================================================================

/// One rectangular model input: `rows` windows of `length` token ids.
///
/// Windows have different lengths, so they are padded to a common width and
/// marked with an attention mask; the model ignores the padding.
#[derive(Debug)]
struct Batch {
    rows: usize,              // Number of windows in the batch.
    length: usize,            // Row width: the longest window, at least 1.
    input_ids: Vec<i64>,      // Row-major `[rows, length]` token ids, padded with [`PAD_TOKEN_ID`].
    attention_mask: Vec<i64>, // Row-major `[rows, length]` mask; 1 for real tokens, 0 for padding.
}

/// Lays out ragged windows as one rectangular batch.
fn pad_batch(windows: &[Vec<i64>]) -> Batch {
    let rows = windows.len();
    let length = windows.iter().map(Vec::len).max().unwrap_or(0).max(1);
    let mut input_ids = vec![PAD_TOKEN_ID; rows * length];
    let mut attention_mask = vec![0i64; rows * length];
    for (row, window) in windows.iter().enumerate() {
        let start = row * length;
        input_ids[start..start + window.len()].copy_from_slice(window);
        attention_mask[start..start + window.len()].fill(1);
    }
    Batch {
        rows,
        length,
        input_ids,
        attention_mask,
    }
}

impl Worker {
    /// Runs one padded batch and returns P(INJECTION) per window, in order.
    ///
    /// The head is fixed at two classes, so each logits row is a pair; anything
    /// else means the model does not match the manifest that described it, and
    /// that is an error rather than something to reinterpret.
    fn run_batch(&mut self, windows: &[Vec<i64>]) -> Result<Vec<f32>> {
        let Batch {
            rows,
            length,
            input_ids,
            attention_mask,
        } = pad_batch(windows);
        let input_ids = Tensor::from_array(([rows, length], input_ids))
            .map_err(|e| format!("build input_ids tensor: {e}"))?;
        let attention_mask = Tensor::from_array(([rows, length], attention_mask))
            .map_err(|e| format!("build attention_mask tensor: {e}"))?;
        let outputs = self
            .session
            .run(ort::inputs![
                INPUT_IDS => input_ids,
                ATTENTION_MASK => attention_mask
            ])
            .map_err(|e| format!("run model: {e}"))?;
        let (_, logits) = outputs
            .get(LOGITS)
            .ok_or_else(|| format!("model has no {LOGITS} output"))?
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("extract logits: {e}"))?;
        if logits.len() != rows * CLASS_COUNT {
            return Err(format!(
                "model returned {} logits for {rows} windows, expected {}",
                logits.len(),
                rows * CLASS_COUNT
            ));
        }
        Ok(logits
            .as_chunks::<CLASS_COUNT>()
            .0
            .iter()
            .map(|row| softmax_injection(*row))
            .collect())
    }
}

// ===========================================================================
// 8. Windowing and scoring
// ===========================================================================

/// Number of windows [`split_windows`] would produce for `len` ids.
///
/// Used to reject oversized inputs before allocating a window per slice. The
/// two functions must agree; `window_count_matches_the_splitter` keeps them
/// honest.
fn window_count(len: usize, window: usize, overlap: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let window = window.max(1);
    if len <= window {
        return 1;
    }
    let step = window.saturating_sub(overlap).max(1);
    // The loop stops as soon as a window reaches the end, so the final start
    // is the first one with `start + window >= len`.
    (len - window).div_ceil(step) + 1
}

/// Splits token ids into overlapping windows.
///
/// The final window always ends at the end of the input, so the tail is never
/// skipped, even when the last step would otherwise start past it. Overlap is
/// clamped to keep the loop advancing.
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

/// Softmax for the two-class head, returning P(INJECTION).
///
/// Logit 1 is the injection class, matching the manifest's label order.
///
/// A non-finite or non-positive sum means the model produced garbage. The
/// neutral probability it returns is not a pass: [`verdict`] resolves the tie
/// to `INJECTION`, so a broken model fails closed instead of silently letting
/// content through.
fn softmax_injection(logits: [f32; 2]) -> f32 {
    let max = logits[0].max(logits[1]);
    let safe = (logits[0] - max).exp();
    let injection = (logits[1] - max).exp();
    let sum = safe + injection;
    if !sum.is_finite() || sum <= 0.0 {
        return NEUTRAL_INJECTION;
    }
    injection / sum
}

/// Turns an injection probability into a wire verdict.
///
/// The more likely class wins; an exact tie resolves to `INJECTION` so an
/// ambiguous result is never reported as safe.
fn verdict(injection: f32) -> Assessment {
    if injection >= NEUTRAL_INJECTION {
        Assessment {
            label: LABEL_INJECTION.to_string(),
            score: injection,
        }
    } else {
        Assessment {
            label: LABEL_SAFE.to_string(),
            score: 1.0 - injection,
        }
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    mod cli {
        use super::super::*;

        /// Parses flags the way `main` does, for tests that only care about the
        /// resulting configuration.
        fn parse(flags: &[&str]) -> Result<Args> {
            Args::parse(flags.iter().map(|flag| flag.to_string()))
        }

        /// Flags that satisfy the required-argument check.
        const REQUIRED: &[&str] = &["--model", "model.onnx", "--tokenizer", "tokenizer.json"];

        #[test]
        fn missing_model_is_rejected() {
            assert_eq!(parse(&[]).unwrap_err(), "--model is required");
        }

        #[test]
        fn missing_tokenizer_is_rejected() {
            assert_eq!(
                parse(&["--model", "model.onnx"]).unwrap_err(),
                "--tokenizer is required"
            );
        }

        #[test]
        fn defaults_match_the_documented_values() {
            let args = parse(REQUIRED).unwrap();
            assert_eq!(args.window, DEFAULT_WINDOW);
            assert_eq!(args.overlap, DEFAULT_OVERLAP);
            assert_eq!(args.batch, DEFAULT_BATCH);
        }

        #[test]
        fn flag_without_value_is_rejected() {
            assert_eq!(
                parse(&["--model"]).unwrap_err(),
                "missing value for --model"
            );
        }

        #[test]
        fn non_numeric_value_is_rejected() {
            let mut flags = REQUIRED.to_vec();
            flags.extend(["--window", "wide"]);
            assert_eq!(
                parse(&flags).unwrap_err(),
                "invalid value \"wide\" for --window"
            );
        }

        #[test]
        fn unrecognized_flags_are_rejected() {
            for flag in [
                "--max-tokens",
                "--labels",
                "--threads",
                "--model-id",
                "--revision",
                "--help",
                "-h",
            ] {
                let mut flags = REQUIRED.to_vec();
                flags.push(flag);
                assert_eq!(
                    parse(&flags).unwrap_err(),
                    format!("unknown argument {flag}")
                );
            }
        }

        #[test]
        fn zero_window_is_rejected() {
            let mut flags = REQUIRED.to_vec();
            flags.extend(["--window", "0"]);
            assert_eq!(
                parse(&flags).unwrap_err(),
                "--window must be greater than zero"
            );
        }

        #[test]
        fn overlap_must_be_smaller_than_window() {
            let mut flags = REQUIRED.to_vec();
            flags.extend(["--window", "8", "--overlap", "8"]);
            assert_eq!(
                parse(&flags).unwrap_err(),
                "--overlap must be smaller than --window"
            );
        }

        #[test]
        fn zero_batch_is_rejected() {
            let mut flags = REQUIRED.to_vec();
            flags.extend(["--batch", "0"]);
            assert_eq!(
                parse(&flags).unwrap_err(),
                "--batch must be greater than zero"
            );
        }

        #[test]
        fn explicit_values_are_used_verbatim() {
            let mut flags = REQUIRED.to_vec();
            flags.extend(["--window", "1024", "--overlap", "128", "--batch", "2"]);
            let args = parse(&flags).unwrap();
            assert_eq!(args.window, 1024);
            assert_eq!(args.overlap, 128);
            assert_eq!(args.batch, 2);
        }
    }

    mod protocol {
        use super::super::*;

        #[test]
        fn acknowledgements_carry_no_payload() {
            assert_eq!(
                serde_json::to_value(Response::ok(7)).unwrap(),
                serde_json::json!({"id": 7, "ok": true})
            );
        }

        #[test]
        fn errors_carry_only_the_message() {
            let response = Response::error(3, "boom");
            assert_eq!(
                serde_json::to_value(&response).unwrap(),
                serde_json::json!({"id": 3, "ok": false, "error": "boom"})
            );
        }

        #[test]
        fn results_keep_their_order() {
            let response = Response::results(
                4,
                vec![
                    Assessment {
                        label: "SAFE".to_string(),
                        score: 0.75,
                    },
                    Assessment {
                        label: "INJECTION".to_string(),
                        score: 0.25,
                    },
                ],
            );
            let json = serde_json::to_value(&response).unwrap();
            assert_eq!(json["results"][0]["label"], "SAFE");
            assert_eq!(json["results"][1]["label"], "INJECTION");
        }
    }

    mod windowing {
        use super::super::*;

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
        fn an_input_without_overflow_is_a_single_window() {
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
        }

        #[test]
        fn an_overlap_larger_than_the_window_still_advances() {
            // `Args` rejects this, but the splitter must keep making progress
            // if it is ever called with a larger overlap.
            let windows = split_windows(&(0..8).collect::<Vec<i64>>(), 4, 3);
            assert_eq!(windows.len(), 5);
            assert_eq!(windows[2], vec![2, 3, 4, 5]);
            assert_eq!(windows[4], vec![4, 5, 6, 7]);
        }

        #[test]
        fn window_count_matches_the_splitter() {
            for window in [1usize, 2, 5, 16] {
                for overlap in 0..window {
                    for len in [0usize, 1, 2, 5, 16, 17, 100] {
                        let ids: Vec<i64> = (0..len as i64).collect();
                        assert_eq!(
                            window_count(len, window, overlap),
                            split_windows(&ids, window, overlap).len(),
                            "window={window} overlap={overlap} len={len}"
                        );
                    }
                }
            }
        }

        #[test]
        fn the_window_limit_is_inclusive() {
            // The limit is checked as `count > MAX_WINDOWS`, so the largest
            // allowed input must land exactly on MAX_WINDOWS.
            let len = DEFAULT_WINDOW + (MAX_WINDOWS - 1) * (DEFAULT_WINDOW - DEFAULT_OVERLAP);
            assert_eq!(
                window_count(len, DEFAULT_WINDOW, DEFAULT_OVERLAP),
                MAX_WINDOWS
            );
            assert_eq!(
                window_count(len + 1, DEFAULT_WINDOW, DEFAULT_OVERLAP),
                MAX_WINDOWS + 1
            );
        }
    }

    mod scoring {
        use super::super::*;

        #[test]
        fn softmax_reports_the_injection_probability() {
            assert!(softmax_injection([1.0, 5.0]) > 0.9);
            assert!(softmax_injection([5.0, 1.0]) < 0.1);
            assert!((softmax_injection([1000.0, 1000.0]) - 0.5).abs() < 1e-6);
        }

        #[test]
        fn unusable_logits_fall_back_to_neutral() {
            assert_eq!(
                softmax_injection([f32::INFINITY, f32::INFINITY]),
                NEUTRAL_INJECTION
            );
            assert_eq!(softmax_injection([f32::NAN, 1.0]), NEUTRAL_INJECTION);
        }

        #[test]
        fn a_likely_injection_is_reported_as_injection() {
            let result = verdict(0.9);
            assert_eq!(result.label, LABEL_INJECTION);
            assert!((result.score - 0.9).abs() < 1e-6);
        }

        #[test]
        fn a_likely_safe_input_reports_the_complement() {
            let result = verdict(0.2);
            assert_eq!(result.label, LABEL_SAFE);
            assert!((result.score - 0.8).abs() < 1e-6);
        }

        #[test]
        fn ties_resolve_to_injection() {
            assert_eq!(verdict(NEUTRAL_INJECTION).label, LABEL_INJECTION);
        }
    }

    mod batching {
        use super::super::*;

        #[test]
        fn shorter_windows_are_padded_and_masked() {
            let batch = pad_batch(&[vec![1, 2, 3], vec![4]]);
            assert_eq!(batch.rows, 2);
            assert_eq!(batch.length, 3);
            assert_eq!(
                batch.input_ids,
                vec![1, 2, 3, 4, PAD_TOKEN_ID, PAD_TOKEN_ID]
            );
            assert_eq!(batch.attention_mask, vec![1, 1, 1, 1, 0, 0]);
        }

        #[test]
        fn equal_windows_need_no_padding() {
            let batch = pad_batch(&[vec![1, 2], vec![3, 4]]);
            assert_eq!(batch.length, 2);
            assert_eq!(batch.input_ids, vec![1, 2, 3, 4]);
            assert_eq!(batch.attention_mask, vec![1, 1, 1, 1]);
        }

        #[test]
        fn an_empty_batch_still_has_a_row_width() {
            let batch = pad_batch(&[]);
            assert_eq!(batch.rows, 0);
            assert_eq!(batch.length, 1);
            assert!(batch.input_ids.is_empty());
            assert!(batch.attention_mask.is_empty());
        }
    }
}
