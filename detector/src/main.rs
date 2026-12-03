//! `outpost-detector` is Outpost's local ONNX worker for prompt-injection
//! classification and sentence/clause embeddings over newline-delimited JSON on
//! stdio.
//!
//! # Architecture role
//!
//! Spawned and supervised by Go's `internal/detector` (`Service.startWorker`)
//! in its own process group (`Setpgid: true`) when `security.detector.enabled`
//! is true. The parent daemon serializes one JSONL [`Request`] at a time on
//! stdin and reads one JSONL [`Response`] from stdout:
//!
//! - `probe` — startup readiness check (`5s` timeout in Go).
//! - `classify` — prompt-injection classification over `texts`, feeding
//!   `internal/session` (`Manager.OnResponse`) risk accumulation.
//! - `embed` — L2-normalized clause embeddings over `texts`, feeding
//!   `internal/taint` (`Store.OnResponse` & `evaluateSemanticMaxSim`) to catch
//!   paraphrased confidential data exfiltration.
//! - `shutdown` — graceful exit reply (Go's `Service.Close` sends `"shutdown"`
//!   with a short timeout and falls back to process-group `SIGKILL`).
//!
//! # CLI contract
//!
//! At least one model pair (`--model` + `--tokenizer` and/or `--embed-model` +
//! `--embed-tokenizer`) must be supplied, with optional `--window`,
//! `--overlap`, and `--batch` overrides matching the pinned classifier manifest
//! in `internal/detector/models.go`.
//!
//! # Design notes & caveats
//!
//! - Sliding-window classification tokenizes each input once via
//!   `tokenizer.encode(text, true)` and slices token IDs into overlapping
//!   windows (capped at [`MAX_WINDOWS`] to bound worst-case CPU latency),
//!   returning the maximum injection probability across all windows.
//! - Padding uses hardcoded [`PAD_TOKEN_ID`] (`0`) with `attention_mask = 0`
//!   so padded positions are ignored by both self-attention and
//!   [`mean_pool_and_normalize`].
//! - Non-finite classifier logits resolve fail-closed to [`NEUTRAL_INJECTION`]
//!   (`0.5`), and zero/non-finite embedding norms normalize to zero vectors.

use std::io::{BufRead, BufWriter, Write};
use std::process::ExitCode;

use ort::environment::Environment;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use tokenizers::Tokenizer;

/// Maximum sliding windows permitted per single `classify` input to bound CPU
/// inference time and memory allocation.
const MAX_WINDOWS: usize = 256;

/// Maximum tokens retained per clause before running the embedder ONNX model.
const MAX_EMBED_TOKENS: usize = 512;

/// Expected classifier output width (`[safe_logit, injection_logit]`).
const CLASS_COUNT: usize = 2;

/// Classification label emitted by [`verdict`] when `injection_score < 0.5`.
const LABEL_SAFE: &str = "SAFE";

/// Classification label emitted by [`verdict`] when `injection_score >= 0.5`.
const LABEL_INJECTION: &str = "INJECTION";

/// Neutral / fail-closed tie probability (`0.5`) used when logits are
/// non-finite or no windows were scored.
const NEUTRAL_INJECTION: f32 = 0.5;

/// Token ID used to right-pad shorter sequences inside [`pad_batch`].
const PAD_TOKEN_ID: i64 = 0;

/// Default sliding window size (tokens) when `--window` is omitted.
const DEFAULT_WINDOW: usize = 2048;

/// Default sliding window overlap (tokens) when `--overlap` is omitted.
const DEFAULT_OVERLAP: usize = 512;

/// Default ONNX inference micro-batch size when `--batch` is omitted.
const DEFAULT_BATCH: usize = 4;

/// Standard ONNX input name for token IDs.
const INPUT_IDS: &str = "input_ids";

/// Standard ONNX input name for the binary attention mask.
const ATTENTION_MASK: &str = "attention_mask";

/// Optional ONNX input name for BERT-style segment IDs (all zeros).
const TOKEN_TYPE_IDS: &str = "token_type_ids";

/// Expected ONNX classifier output tensor name.
const LOGITS: &str = "logits";

/// Package-local string error type for worker startup, validation, and IPC.
type Error = String;

/// Convenience result alias using [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// Consumes the required value following CLI flag `flag`, returning an error
/// if no argument remains.
fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Parses a `usize` CLI value for `flag`, wrapping parse errors with context.
fn parse_number(value: &str, flag: &str) -> Result<usize> {
    value
        .parse()
        .map_err(|_| format!("invalid value {value:?} for {flag}"))
}

/// Parsed and validated CLI arguments passed by `internal/detector`
/// (`Service.startWorker`) or manual invocations.
#[derive(Debug)]
struct Args {
    /// Path to the prompt-injection classifier `.onnx` file (optional if embedder is set).
    model: String,
    /// Path to the classifier `tokenizer.json` file (required when `model` is set).
    tokenizer: String,
    /// Path to the clause embedder `.onnx` file (optional if classifier is set).
    embed_model: String,
    /// Path to the embedder `tokenizer.json` file (required when `embed_model` is set).
    embed_tokenizer: String,
    /// Sliding window length in tokens for classification (`> 0`).
    window: usize,
    /// Sliding window overlap in tokens (`< window`).
    overlap: usize,
    /// Micro-batch size for both classifier windows and embedding clauses (`> 0`).
    batch: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            model: String::new(),
            tokenizer: String::new(),
            embed_model: String::new(),
            embed_tokenizer: String::new(),
            window: DEFAULT_WINDOW,
            overlap: DEFAULT_OVERLAP,
            batch: DEFAULT_BATCH,
        }
    }
}

impl Args {
    /// Parses CLI flag pairs from `iter` (excluding `argv[0]`) and validates
    /// them via [`Args::validate`].
    fn parse(iter: impl Iterator<Item = String>) -> Result<Self> {
        let mut args = Args::default();
        let mut iter = iter;
        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "--model" => args.model = next_value(&mut iter, &flag)?,
                "--tokenizer" => args.tokenizer = next_value(&mut iter, &flag)?,
                "--embed-model" => args.embed_model = next_value(&mut iter, &flag)?,
                "--embed-tokenizer" => args.embed_tokenizer = next_value(&mut iter, &flag)?,
                "--window" => args.window = parse_number(&next_value(&mut iter, &flag)?, &flag)?,
                "--overlap" => args.overlap = parse_number(&next_value(&mut iter, &flag)?, &flag)?,
                "--batch" => args.batch = parse_number(&next_value(&mut iter, &flag)?, &flag)?,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        args.validate()?;
        Ok(args)
    }

    /// Ensures at least one complete `(model, tokenizer)` pair is configured
    /// and that `window`, `overlap`, and `batch` satisfy sliding-window bounds.
    fn validate(&self) -> Result<()> {
        let has_cls = !self.model.is_empty() || !self.tokenizer.is_empty();
        let has_emb = !self.embed_model.is_empty() || !self.embed_tokenizer.is_empty();
        if !has_cls && !has_emb {
            return Err(
                "at least --model/--tokenizer or --embed-model/--embed-tokenizer is required"
                    .to_string(),
            );
        }
        if has_cls && (self.model.is_empty() || self.tokenizer.is_empty()) {
            return Err("--model and --tokenizer must both be provided".to_string());
        }
        if has_emb && (self.embed_model.is_empty() || self.embed_tokenizer.is_empty()) {
            return Err("--embed-model and --embed-tokenizer must both be provided".to_string());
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

/// Newline-delimited JSON request frame read from stdin (mirrors
/// `workerRequest` in `internal/detector/detector.go`).
#[derive(Debug, Deserialize)]
struct Request {
    /// Monotonic correlation ID echoed back in [`Response::id`].
    #[serde(default)]
    id: u64,
    /// RPC method: `"probe"`, `"classify"`, `"embed"`, or `"shutdown"`.
    method: String,
    /// Input strings for `"classify"` or `"embed"`.
    #[serde(default)]
    texts: Vec<String>,
}

/// Per-text prompt-injection verdict returned in [`Response::results`]
/// (mirrors `workerAssessment` in `internal/detector/detector.go`).
#[derive(Debug, Serialize, PartialEq)]
struct Assessment {
    /// `"INJECTION"` or `"SAFE"`.
    label: String,
    /// Confidence of `label` (`injection_score` for INJECTION, `1 - injection_score` for SAFE).
    score: f32,
    /// Probability of prompt injection in `[0.0, 1.0]`, consumed by Go `ClassifyInjection`.
    injection_score: f32,
}

/// Newline-delimited JSON response frame written to stdout (mirrors
/// `workerResponse` in `internal/detector/detector.go`).
#[derive(Debug, Serialize)]
struct Response {
    /// Correlation ID copied from [`Request::id`] (`0` on JSON parse errors).
    id: u64,
    /// `true` on success, `false` when `error` is populated.
    ok: bool,
    /// Per-input classification results for `"classify"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<Assessment>>,
    /// Per-clause L2-normalized vectors for `"embed"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    embeddings: Option<Vec<Vec<f32>>>,
    /// Human-readable error message when `ok` is `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl Response {
    /// Constructs a minimal successful acknowledgement for `id`.
    fn ok(id: u64) -> Self {
        Self {
            id,
            ok: true,
            results: None,
            embeddings: None,
            error: None,
        }
    }

    /// Constructs a successful `"classify"` response carrying `results`.
    fn results(id: u64, results: Vec<Assessment>) -> Self {
        Self {
            results: Some(results),
            ..Self::ok(id)
        }
    }

    /// Constructs a successful `"embed"` response carrying `embeddings`.
    fn embeddings(id: u64, embeddings: Vec<Vec<f32>>) -> Self {
        Self {
            embeddings: Some(embeddings),
            ..Self::ok(id)
        }
    }

    /// Constructs a failed response (`ok: false`) carrying `error`.
    fn error(id: u64, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
            ..Self::ok(id)
        }
    }
}

/// Control-flow directive returned by [`Worker::handle_line`] to the main
/// stdin read loop.
enum Action {
    /// Write the response and continue reading requests.
    Reply(Response),
    /// Write the response (best-effort) and terminate cleanly.
    Shutdown(Response),
}

/// Serializes `response` as a single JSON line and flushes `out` immediately
/// so the parent Go `bufio.Scanner` receives it without buffering stalls.
fn write_response(out: &mut impl Write, response: &Response) -> Result<()> {
    let mut line = serde_json::to_vec(response).map_err(|e| format!("encode response: {e}"))?;
    line.push(b'\n');
    out.write_all(&line)
        .map_err(|e| format!("write response: {e}"))?;
    out.flush().map_err(|e| format!("flush response: {e}"))
}

/// Binary entry point: delegates to [`run`], printing errors to stderr and
/// returning a non-zero exit code on fatal startup or I/O failure.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("outpost-detector: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Parses CLI arguments, loads configured ONNX sessions, and serves the stdio
/// JSONL loop until EOF or `"shutdown"`.
fn run() -> Result<()> {
    let args = Args::parse(std::env::args().skip(1))?;
    Worker::load(args)?.run()
}

/// Loaded HuggingFace tokenizer paired with its compiled ONNX Runtime session.
struct ModelPair {
    tokenizer: Tokenizer,
    session: Session,
}

/// Long-lived worker owning the ONNX Runtime [`Environment`] and optional
/// classifier and embedder [`ModelPair`] sessions.
struct Worker {
    args: Args,
    classifier: Option<ModelPair>,
    embedder: Option<ModelPair>,
    embed_dim: Option<usize>,
    /// Retained for the lifetime of `classifier` and `embedder` sessions.
    _environment: Environment,
}

impl Worker {
    /// Initializes ONNX Runtime and loads the configured classifier and/or
    /// embedder models, logging readiness metadata to stderr.
    fn load(args: Args) -> Result<Self> {
        let environment = ort::init()
            .with_name("outpost-detector")
            .build()
            .map_err(|e| format!("initialize ONNX Runtime: {e}"))?;

        let classifier = if !args.model.is_empty() {
            Some(ModelPair {
                tokenizer: load_tokenizer(&args.tokenizer)?,
                session: load_session(&environment, &args.model)?,
            })
        } else {
            None
        };

        let embedder = if !args.embed_model.is_empty() {
            Some(ModelPair {
                tokenizer: load_tokenizer(&args.embed_tokenizer)?,
                session: load_session(&environment, &args.embed_model)?,
            })
        } else {
            None
        };

        let embed_dim = embedder
            .as_ref()
            .and_then(|pair| infer_static_embed_dim(&pair.session));

        eprintln!(
            "outpost-detector: ready (classifier={}, embedder={}, window={}, overlap={}, batch={})",
            classifier.is_some(),
            embedder.is_some(),
            args.window,
            args.overlap,
            args.batch,
        );

        Ok(Self {
            args,
            classifier,
            embedder,
            embed_dim,
            _environment: environment,
        })
    }

    /// Reads newline-delimited JSON requests from stdin and writes one JSON
    /// response per non-empty line to stdout until stdin closes or `"shutdown"`
    /// is received.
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
                    let _ = write_response(&mut stdout, &response);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Deserializes one JSONL request line and dispatches it via
    /// [`Worker::handle_request`], converting parse failures into error
    /// replies (`id: 0`).
    fn handle_line(&mut self, line: &str) -> Action {
        let request: Request = match serde_json::from_str(line) {
            Ok(request) => request,
            Err(err) => {
                return Action::Reply(Response::error(0, format!("invalid request: {err}")));
            }
        };
        self.handle_request(request)
    }

    /// Routes a decoded [`Request`] to `"probe"`, `"classify"`, `"embed"`, or
    /// `"shutdown"`.
    fn handle_request(&mut self, request: Request) -> Action {
        let id = request.id;
        match request.method.as_str() {
            "probe" => Action::Reply(Response::ok(id)),
            "classify" => match self.classify(&request.texts) {
                Ok(results) => Action::Reply(Response::results(id, results)),
                Err(err) => Action::Reply(Response::error(id, err)),
            },
            "embed" => match self.embed(&request.texts) {
                Ok(vecs) => Action::Reply(Response::embeddings(id, vecs)),
                Err(err) => Action::Reply(Response::error(id, err)),
            },
            "shutdown" => Action::Shutdown(Response::ok(id)),
            other => Action::Reply(Response::error(id, format!("unknown method {other:?}"))),
        }
    }

    /// Runs sliding-window prompt-injection classification over every string
    /// in `texts`, returning the worst-case (maximum) injection probability
    /// across all windows per text.
    ///
    /// Rejects inputs requiring more than [`MAX_WINDOWS`] windows to protect
    /// against latency-amplification payloads.
    fn classify(&mut self, texts: &[String]) -> Result<Vec<Assessment>> {
        let Some(pair) = self.classifier.as_mut() else {
            return Err("classifier model not loaded".to_string());
        };
        let window = self.args.window;
        let overlap = self.args.overlap;
        let batch_size = self.args.batch;

        let mut results = Vec::with_capacity(texts.len());
        for text in texts {
            let ids = encode_ids(&pair.tokenizer, text)?;
            if ids.is_empty() {
                results.push(verdict(0.0));
                continue;
            }
            let count = window_count(ids.len(), window, overlap);
            if count > MAX_WINDOWS {
                return Err(format!(
                    "input needs {count} windows, limit is {MAX_WINDOWS}"
                ));
            }
            let windows = split_windows(&ids, window, overlap);
            let mut worst: Option<f32> = None;
            for chunk in windows.chunks(batch_size) {
                for p in run_classifier_batch(&mut pair.session, chunk)? {
                    worst = Some(worst.map_or(p, |cur| cur.max(p)));
                }
            }
            results.push(verdict(worst.unwrap_or(NEUTRAL_INJECTION)));
        }
        Ok(results)
    }

    /// Tokenizes, truncates to [`MAX_EMBED_TOKENS`], batches, and embeds every
    /// clause in `texts`, returning one L2-normalized vector per input string.
    fn embed(&mut self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        let Some(pair) = self.embedder.as_mut() else {
            return Err("embedder model not loaded".to_string());
        };
        embed_with(
            &pair.tokenizer,
            texts,
            self.args.batch,
            &mut self.embed_dim,
            |chunk| run_embed_batch(&mut pair.session, chunk),
        )
    }
}

/// Inspects an embedder ONNX session's output metadata to read its static
/// embedding dimension (last axis > 0), if fixed at export time.
fn infer_static_embed_dim(session: &Session) -> Option<usize> {
    let outputs = session.outputs();
    let outlet = outputs
        .iter()
        .find(|o| o.name() == "sentence_embedding")
        .or_else(|| outputs.iter().find(|o| o.name() == "last_hidden_state"))
        .or_else(|| outputs.first())?;
    match outlet.dtype() {
        ort::value::ValueType::Tensor { shape, .. } => shape
            .last()
            .copied()
            .filter(|&dim| dim > 0)
            .map(|dim| dim as usize),
        _ => None,
    }
}

/// Tokenizes `texts` and runs `run_batch` on non-empty sequences only,
/// scattering zero vectors into empty-token slots so empty/whitespace inputs
/// never feed synthetic `PAD_TOKEN_ID` with `attention_mask = 1`.
fn embed_with<F>(
    tokenizer: &Tokenizer,
    texts: &[String],
    batch_size: usize,
    embed_dim: &mut Option<usize>,
    mut run_batch: F,
) -> Result<Vec<Vec<f32>>>
where
    F: FnMut(&[Vec<i64>]) -> Result<Vec<Vec<f32>>>,
{
    if texts.is_empty() {
        return Ok(Vec::new());
    }

    let mut non_empty_indices = Vec::new();
    let mut non_empty_ids = Vec::new();
    for (idx, text) in texts.iter().enumerate() {
        let mut ids = encode_ids(tokenizer, text)?;
        ids.truncate(MAX_EMBED_TOKENS);
        if !ids.is_empty() {
            non_empty_indices.push(idx);
            non_empty_ids.push(ids);
        }
    }

    if non_empty_ids.is_empty() {
        let dim = match *embed_dim {
            Some(dim) => dim,
            None => {
                let probe = run_batch(&[Vec::new()])?;
                let dim = probe
                    .first()
                    .map(Vec::len)
                    .filter(|&d| d > 0)
                    .ok_or_else(|| "embedder returned empty probe vector".to_string())?;
                *embed_dim = Some(dim);
                dim
            }
        };
        return Ok(vec![vec![0.0; dim]; texts.len()]);
    }

    let batch_size = batch_size.max(1);
    let mut out = vec![Vec::new(); texts.len()];
    let mut resolved_dim = *embed_dim;
    let mut pos = 0;

    for chunk in non_empty_ids.chunks(batch_size) {
        let vecs = run_batch(chunk)?;
        if vecs.len() != chunk.len() {
            return Err(format!(
                "embedder returned {} vectors for {} inputs",
                vecs.len(),
                chunk.len()
            ));
        }
        for vec in vecs {
            if vec.is_empty() {
                return Err("embedder returned zero-length vector".to_string());
            }
            if resolved_dim.is_none() {
                resolved_dim = Some(vec.len());
                *embed_dim = resolved_dim;
            }
            out[non_empty_indices[pos]] = vec;
            pos += 1;
        }
    }

    let dim = resolved_dim.ok_or_else(|| "embedder dimension unknown".to_string())?;
    for slot in &mut out {
        if slot.is_empty() {
            *slot = vec![0.0; dim];
        }
    }
    Ok(out)
}

/// Loads a HuggingFace `tokenizer.json` with built-in truncation and padding
/// disabled so [`split_windows`] and [`pad_batch`] control sequence geometry.
fn load_tokenizer(path: &str) -> Result<Tokenizer> {
    let mut tokenizer =
        Tokenizer::from_file(path).map_err(|e| format!("load tokenizer {path}: {e}"))?;
    tokenizer
        .with_truncation(None)
        .map_err(|e| format!("disable tokenizer truncation: {e}"))?;
    tokenizer.with_padding(None);
    Ok(tokenizer)
}

/// Loads an ONNX model from `model` with `GraphOptimizationLevel::Level3`.
fn load_session(environment: &Environment, model: &str) -> Result<Session> {
    let mut builder = Session::builder(environment)
        .map_err(|e| format!("create ONNX session builder: {e}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| format!("set optimization level: {e}"))?;
    builder
        .commit_from_file(model)
        .map_err(|e| format!("load model {model}: {e}"))
}

/// Encodes `text` with special tokens enabled (`add_special_tokens = true`)
/// and converts token IDs to `i64` for ONNX Runtime tensors.
fn encode_ids(tokenizer: &Tokenizer, text: &str) -> Result<Vec<i64>> {
    let encoding = tokenizer
        .encode(text, true)
        .map_err(|e| format!("tokenize input: {e}"))?;
    Ok(encoding.get_ids().iter().map(|&id| id as i64).collect())
}

/// Rectangular padded token batch ready for ONNX tensor construction.
#[derive(Debug)]
struct Batch {
    rows: usize,
    length: usize,
    input_ids: Vec<i64>,
    attention_mask: Vec<i64>,
}

/// Right-pads variable-length token slices to the longest sequence in
/// `windows` (minimum length `1`), filling padding positions with
/// [`PAD_TOKEN_ID`] and `attention_mask = 0`.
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

/// Runs one micro-batch of token windows through the binary classifier ONNX
/// session (supplying `token_type_ids` if requested by the model) and returns
/// per-window injection probabilities via [`softmax_injection`].
fn run_classifier_batch(session: &mut Session, windows: &[Vec<i64>]) -> Result<Vec<f32>> {
    let Batch {
        rows,
        length,
        input_ids,
        attention_mask,
    } = pad_batch(windows);
    let needs_token_types = session
        .inputs()
        .iter()
        .any(|input| input.name() == TOKEN_TYPE_IDS);

    let ids_tensor = Tensor::from_array(([rows, length], input_ids))
        .map_err(|e| format!("build input_ids tensor: {e}"))?;
    let mask_tensor = Tensor::from_array(([rows, length], attention_mask))
        .map_err(|e| format!("build attention_mask tensor: {e}"))?;
    let outputs = if needs_token_types {
        let type_tensor = Tensor::from_array(([rows, length], vec![0i64; rows * length]))
            .map_err(|e| format!("build token_type_ids tensor: {e}"))?;
        session
            .run(ort::inputs![
                INPUT_IDS => ids_tensor,
                ATTENTION_MASK => mask_tensor,
                TOKEN_TYPE_IDS => type_tensor
            ])
            .map_err(|e| format!("run classifier model: {e}"))?
    } else {
        session
            .run(ort::inputs![
                INPUT_IDS => ids_tensor,
                ATTENTION_MASK => mask_tensor
            ])
            .map_err(|e| format!("run classifier model: {e}"))?
    };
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
    #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
    Ok(logits
        .chunks_exact(CLASS_COUNT)
        .map(|row| softmax_injection([row[0], row[1]]))
        .collect())
}

/// Validates a 2D `[rows, hidden]` embedding tensor and returns L2-normalized
/// row vectors, guarding against negative dimensions or short buffers.
fn extract_2d_embeddings(dims: &[i64], data: &[f32], rows: usize) -> Result<Vec<Vec<f32>>> {
    if dims.len() != 2 || dims[0] <= 0 || dims[1] <= 0 || dims[0] as usize != rows {
        return Err(format!("unexpected 2D embedder output shape: {dims:?}"));
    }
    let hidden = dims[1] as usize;
    let expected = rows
        .checked_mul(hidden)
        .ok_or_else(|| format!("embedder output shape overflow: {dims:?}"))?;
    if data.len() != expected {
        return Err(format!(
            "embedder returned {} floats for shape {dims:?}, expected {expected}",
            data.len()
        ));
    }
    Ok((0..rows)
        .map(|r| l2_normalize(&data[r * hidden..(r + 1) * hidden]))
        .collect())
}

/// Validates a 3D `[rows, length, hidden]` embedding tensor and returns
/// attention-masked, L2-normalized row vectors.
fn extract_3d_embeddings(
    dims: &[i64],
    data: &[f32],
    attention_mask: &[i64],
    rows: usize,
    length: usize,
) -> Result<Vec<Vec<f32>>> {
    if dims.len() != 3
        || dims[0] <= 0
        || dims[1] <= 0
        || dims[2] <= 0
        || dims[0] as usize != rows
        || dims[1] as usize != length
    {
        return Err(format!("unexpected embedder output shape: {dims:?}"));
    }
    let mask_len = rows
        .checked_mul(length)
        .ok_or_else(|| format!("embedder attention mask shape overflow: {dims:?}"))?;
    if attention_mask.len() != mask_len {
        return Err(format!(
            "embedder attention mask length {} does not match {rows}x{length}",
            attention_mask.len()
        ));
    }
    let hidden = dims[2] as usize;
    let expected = mask_len
        .checked_mul(hidden)
        .ok_or_else(|| format!("embedder output shape overflow: {dims:?}"))?;
    if data.len() != expected {
        return Err(format!(
            "embedder returned {} floats for shape {dims:?}, expected {expected}",
            data.len()
        ));
    }
    Ok(mean_pool_and_normalize(
        data,
        attention_mask,
        rows,
        length,
        hidden,
    ))
}

/// Extracts and L2-normalizes embeddings from either a 2D `[rows, hidden]` or
/// 3D `[rows, length, hidden]` ONNX output tensor without cloning the raw
/// tensor buffer.
fn extract_embed_tensor(
    val: &ort::value::Value,
    attention_mask: &[i64],
    rows: usize,
    length: usize,
) -> Result<Vec<Vec<f32>>> {
    let (shape, data) = val
        .try_extract_tensor::<f32>()
        .map_err(|e| format!("extract embed hidden states: {e}"))?;
    let dims: Vec<i64> = shape.iter().copied().collect();

    if dims.len() == 2 {
        return extract_2d_embeddings(&dims, data, rows);
    }
    extract_3d_embeddings(&dims, data, attention_mask, rows, length)
}

/// Runs one micro-batch of tokenized clauses through the embedder ONNX session
/// and returns L2-normalized embeddings.
///
/// Supports both pre-pooled 2D `"sentence_embedding"` outputs (`[rows, hidden]`)
/// and 3D token-level `"last_hidden_state"` (or first output) tensors
/// (`[rows, seq_len, hidden]`), applying attention-masked
/// [`mean_pool_and_normalize`] for 3D outputs.
fn run_embed_batch(session: &mut Session, windows: &[Vec<i64>]) -> Result<Vec<Vec<f32>>> {
    let Batch {
        rows,
        length,
        input_ids,
        attention_mask,
    } = pad_batch(windows);
    let needs_token_types = session
        .inputs()
        .iter()
        .any(|input| input.name() == TOKEN_TYPE_IDS);

    let ids_tensor = Tensor::from_array(([rows, length], input_ids))
        .map_err(|e| format!("build embed input_ids tensor: {e}"))?;
    let mask_tensor = Tensor::from_array(([rows, length], attention_mask.clone()))
        .map_err(|e| format!("build embed attention_mask tensor: {e}"))?;

    let outputs = if needs_token_types {
        let type_tensor = Tensor::from_array(([rows, length], vec![0i64; rows * length]))
            .map_err(|e| format!("build token_type_ids tensor: {e}"))?;
        session
            .run(ort::inputs![
                INPUT_IDS => ids_tensor,
                ATTENTION_MASK => mask_tensor,
                TOKEN_TYPE_IDS => type_tensor
            ])
            .map_err(|e| format!("run embed model: {e}"))?
    } else {
        session
            .run(ort::inputs![
                INPUT_IDS => ids_tensor,
                ATTENTION_MASK => mask_tensor
            ])
            .map_err(|e| format!("run embed model: {e}"))?
    };

    if let Some(sent_out) = outputs.get("sentence_embedding") {
        let (shape, data) = sent_out
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("extract sentence_embedding: {e}"))?;
        let dims: Vec<i64> = shape.iter().copied().collect();
        if dims.len() == 2 {
            return extract_2d_embeddings(&dims, data, rows);
        }
    }

    if let Some(hidden_val) = outputs.get("last_hidden_state") {
        extract_embed_tensor(hidden_val, &attention_mask, rows, length)
    } else if let Some((_, first_val)) = outputs.iter().next() {
        extract_embed_tensor(&first_val, &attention_mask, rows, length)
    } else {
        Err("embedder produced no output tensor".to_string())
    }
}

/// Computes attention-masked mean pooling over a flattened
/// `[rows, seq_len, hidden_dim]` tensor and L2-normalizes each resulting row.
fn mean_pool_and_normalize(
    hidden_states: &[f32],
    attention_mask: &[i64],
    rows: usize,
    seq_len: usize,
    hidden_dim: usize,
) -> Vec<Vec<f32>> {
    let mut out = Vec::with_capacity(rows);
    for r in 0..rows {
        let mut pooled = vec![0.0f32; hidden_dim];
        let mut mask_sum = 0.0f32;
        for t in 0..seq_len {
            if attention_mask[r * seq_len + t] == 0 {
                continue;
            }
            mask_sum += 1.0;
            let base = (r * seq_len + t) * hidden_dim;
            for d in 0..hidden_dim {
                pooled[d] += hidden_states[base + d];
            }
        }
        if mask_sum > 0.0 {
            for val in &mut pooled {
                *val /= mask_sum;
            }
        }
        out.push(l2_normalize(&pooled));
    }
    out
}

/// Normalizes `v` to unit L2 norm; returns a zero vector of the same length
/// if the norm is non-finite or `<= 1e-12`.
fn l2_normalize(v: &[f32]) -> Vec<f32> {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if !norm.is_finite() || norm <= 1e-12 {
        return vec![0.0; v.len()];
    }
    v.iter().map(|x| x / norm).collect()
}

/// Computes the exact number of windows [`split_windows`] will produce for a
/// sequence of length `len`, used by [`Worker::classify`] to enforce
/// [`MAX_WINDOWS`] before allocating window slices.
fn window_count(len: usize, window: usize, overlap: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let window = window.max(1);
    if len <= window {
        return 1;
    }
    let step = window.saturating_sub(overlap).max(1);
    (len - window).div_ceil(step) + 1
}

/// Splits `ids` into overlapping slices of at most `window` tokens advancing
/// by `max(1, window - overlap)` until the final token is covered.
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

/// Applies numerically stable 2-class softmax to `[safe_logit, injection_logit]`
/// and returns the injection probability, resolving non-finite inputs to
/// [`NEUTRAL_INJECTION`] (`0.5`).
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

/// Converts an injection probability into an [`Assessment`] using
/// [`NEUTRAL_INJECTION`] (`0.5`) as the `INJECTION` threshold.
fn verdict(injection: f32) -> Assessment {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_validation_accepts_classifier_or_embedder() {
        assert!(Args::parse(std::iter::empty()).is_err());
        assert!(Args::parse(["--model", "m.onnx"].into_iter().map(str::to_string)).is_err());
        let cls = Args::parse(
            ["--model", "m.onnx", "--tokenizer", "t.json"]
                .into_iter()
                .map(str::to_string),
        )
        .unwrap();
        assert_eq!(cls.window, DEFAULT_WINDOW);

        let emb = Args::parse(
            ["--embed-model", "e.onnx", "--embed-tokenizer", "et.json"]
                .into_iter()
                .map(str::to_string),
        )
        .unwrap();
        assert_eq!(emb.embed_model, "e.onnx");
    }

    #[test]
    fn args_validation_rejects_invalid_bounds_and_flags() {
        assert!(
            Args::parse(
                [
                    "--model",
                    "m.onnx",
                    "--tokenizer",
                    "t.json",
                    "--window",
                    "0"
                ]
                .into_iter()
                .map(str::to_string)
            )
            .is_err()
        );
        assert!(
            Args::parse(
                [
                    "--model",
                    "m.onnx",
                    "--tokenizer",
                    "t.json",
                    "--window",
                    "128",
                    "--overlap",
                    "128"
                ]
                .into_iter()
                .map(str::to_string)
            )
            .is_err()
        );
        assert!(
            Args::parse(
                ["--model", "m.onnx", "--tokenizer", "t.json", "--batch", "0"]
                    .into_iter()
                    .map(str::to_string)
            )
            .is_err()
        );
        assert!(Args::parse(["--unknown", "1"].into_iter().map(str::to_string)).is_err());
        assert!(Args::parse(["--model"].into_iter().map(str::to_string)).is_err());
    }

    #[test]
    fn window_count_matches_split_windows() {
        for len in [1, 10, 2048, 2049, 5000] {
            let ids: Vec<i64> = (0..len).map(|i| i as i64).collect();
            let wins = split_windows(&ids, 512, 128);
            assert_eq!(wins.len(), window_count(len, 512, 128));
            assert_eq!(wins.last().unwrap().last().copied(), Some((len - 1) as i64));
        }
        assert_eq!(window_count(0, 512, 128), 0);
    }

    #[test]
    fn pad_batch_pads_shorter_rows_and_sets_masks() {
        let b = pad_batch(&[vec![10, 20, 30], vec![40]]);
        assert_eq!(b.rows, 2);
        assert_eq!(b.length, 3);
        assert_eq!(
            b.input_ids,
            vec![10, 20, 30, 40, PAD_TOKEN_ID, PAD_TOKEN_ID]
        );
        assert_eq!(b.attention_mask, vec![1, 1, 1, 1, 0, 0]);
    }

    #[test]
    fn mean_pool_masks_padding_and_normalizes() {
        // 1 row, seq_len=3, hidden=2; token 2 is padding (mask=0)
        let hidden = vec![3.0, 0.0, 1.0, 2.0, 999.0, 999.0];
        let mask = vec![1, 1, 0];
        let pooled = mean_pool_and_normalize(&hidden, &mask, 1, 3, 2);
        // Mean of [3,0] and [1,2] is [2,1]; normalized = [2/sqrt(5), 1/sqrt(5)]
        let norm: f32 = pooled[0].iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5);
        assert!((pooled[0][0] - 2.0 / 5.0f32.sqrt()).abs() < 1e-5);
        assert!((pooled[0][1] - 1.0 / 5.0f32.sqrt()).abs() < 1e-5);
    }

    #[test]
    fn l2_normalize_handles_zero_and_non_finite() {
        assert_eq!(l2_normalize(&[0.0, 0.0]), vec![0.0, 0.0]);
        assert_eq!(l2_normalize(&[f32::NAN, 1.0]), vec![0.0, 0.0]);
    }

    #[test]
    fn extract_2d_embeddings_validates_shape_and_bounds() {
        let ok = extract_2d_embeddings(&[2, 2], &[3.0, 4.0, 0.0, 5.0], 2).unwrap();
        assert_eq!(ok.len(), 2);
        assert!((ok[0][0] - 0.6).abs() < 1e-5);
        assert!((ok[1][1] - 1.0).abs() < 1e-5);

        assert!(extract_2d_embeddings(&[-1, 2], &[1.0, 2.0], 1).is_err());
        assert!(extract_2d_embeddings(&[1, 0], &[], 1).is_err());
        assert!(extract_2d_embeddings(&[2, 2], &[1.0, 2.0], 2).is_err());
    }

    #[test]
    fn softmax_resolves_non_finite_to_fail_closed_tie() {
        assert_eq!(softmax_injection([f32::NAN, 0.0]), NEUTRAL_INJECTION);
        assert_eq!(
            softmax_injection([f32::INFINITY, f32::INFINITY]),
            NEUTRAL_INJECTION
        );
        let p = softmax_injection([-2.0, 2.0]);
        assert!(p > 0.95);
    }

    #[test]
    fn verdict_respects_neutral_threshold() {
        let inj = verdict(NEUTRAL_INJECTION);
        assert_eq!(inj.label, LABEL_INJECTION);
        assert_eq!(inj.score, NEUTRAL_INJECTION);

        let safe = verdict(0.2);
        assert_eq!(safe.label, LABEL_SAFE);
        assert!((safe.score - 0.8).abs() < 1e-5);
        assert!((safe.injection_score - 0.2).abs() < 1e-5);
    }

    #[test]
    fn handle_line_and_request_cover_protocol_and_errors() {
        let env = ort::init().with_name("test").build().unwrap();
        let mut worker = Worker {
            args: Args::default(),
            classifier: None,
            embedder: None,
            embed_dim: None,
            _environment: env,
        };

        match worker.handle_line(r#"{"id":1,"method":"probe"}"#) {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 1);
                assert!(resp.ok);
                assert!(resp.error.is_none());
            }
            Action::Shutdown(_) => panic!("probe must return Reply"),
        }

        match worker.handle_line(r#"{"id":2,"method":"shutdown"}"#) {
            Action::Shutdown(resp) => {
                assert_eq!(resp.id, 2);
                assert!(resp.ok);
                let mut buf = Vec::new();
                write_response(&mut buf, &resp).unwrap();
                let encoded = String::from_utf8(buf).unwrap();
                assert!(encoded.ends_with('\n'));
                assert_eq!(encoded.lines().count(), 1);
                let parsed: serde_json::Value = serde_json::from_str(encoded.trim_end()).unwrap();
                assert_eq!(parsed["id"], 2);
                assert_eq!(parsed["ok"], true);
            }
            Action::Reply(_) => panic!("shutdown must return Shutdown"),
        }

        match worker.handle_line(r#"{"id":3,"method":"bogus"}"#) {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 3);
                assert!(!resp.ok);
                assert!(resp.error.as_deref().unwrap_or("").contains("unknown method"));
            }
            Action::Shutdown(_) => panic!("unknown method must return Reply"),
        }

        match worker.handle_line("{bad json") {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 0);
                assert!(!resp.ok);
                assert!(resp.error.as_deref().unwrap_or("").contains("invalid request"));
            }
            Action::Shutdown(_) => panic!("malformed JSON must return Reply"),
        }

        match worker.handle_request(Request {
            id: 4,
            method: "classify".to_string(),
            texts: vec![],
        }) {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 4);
                assert!(!resp.ok);
                assert_eq!(resp.error.as_deref(), Some("classifier model not loaded"));
            }
            Action::Shutdown(_) => panic!("unloaded classify must return Reply"),
        }

        match worker.handle_request(Request {
            id: 5,
            method: "embed".to_string(),
            texts: vec!["hello".to_string()],
        }) {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 5);
                assert!(!resp.ok);
                assert_eq!(resp.error.as_deref(), Some("embedder model not loaded"));
            }
            Action::Shutdown(_) => panic!("unloaded embed must return Reply"),
        }
    }

    #[test]
    fn embed_skips_empty_tokens_and_returns_zero_vectors() {
        let tok_json = r#"{
            "version": "1.0",
            "truncation": null,
            "padding": null,
            "added_tokens": [],
            "normalizer": null,
            "pre_tokenizer": {"type": "Whitespace"},
            "post_processor": null,
            "decoder": null,
            "model": {
                "type": "WordLevel",
                "vocab": {"[UNK]": 0, "alpha": 1, "beta": 2},
                "unk_token": "[UNK]"
            }
        }"#;
        let tokenizer = Tokenizer::from_bytes(tok_json.as_bytes()).unwrap();

        // 1. Empty slice does not invoke runner.
        let mut dim = Some(3);
        let mut calls = 0usize;
        let out = embed_with(&tokenizer, &[], 4, &mut dim, |_| {
            calls += 1;
            Ok(vec![])
        })
        .unwrap();
        assert!(out.is_empty());
        assert_eq!(calls, 0);

        // 2. All-empty inputs with cached embed_dim skip ONNX and return zero vectors.
        let empties = vec![String::new(), "   \t\n ".to_string()];
        let out = embed_with(&tokenizer, &empties, 4, &mut dim, |_| {
            calls += 1;
            Ok(vec![])
        })
        .unwrap();
        assert_eq!(calls, 0);
        assert_eq!(out, vec![vec![0.0; 3], vec![0.0; 3]]);

        // 3. Mixed batch runs ONNX only on non-empty sequences and aligns zero vectors.
        let mixed = vec!["alpha".to_string(), String::new(), "beta".to_string()];
        let mut seen_batches: Vec<Vec<Vec<i64>>> = Vec::new();
        let out = embed_with(&tokenizer, &mixed, 4, &mut dim, |chunk| {
            calls += 1;
            seen_batches.push(chunk.to_vec());
            Ok(chunk
                .iter()
                .map(|ids| l2_normalize(&[ids[0] as f32, 1.0, 0.0]))
                .collect())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(seen_batches, vec![vec![vec![1], vec![2]]]);
        assert_eq!(out.len(), 3);
        assert_eq!(out[1], vec![0.0, 0.0, 0.0]);
        assert!(out[0].iter().all(|v| v.is_finite()));
        assert!(out[2].iter().all(|v| v.is_finite()));
        assert!((out[0][0] - out[0][1]).abs() < 1e-5); // [1, 1, 0] normalized

        // 4. All-empty with unknown embed_dim probes once to learn dim and returns zero vectors (no NaN).
        let mut unknown_dim = None;
        let mut probe_calls = 0usize;
        let out = embed_with(&tokenizer, &empties, 4, &mut unknown_dim, |chunk| {
            probe_calls += 1;
            assert_eq!(chunk, &[Vec::<i64>::new()]);
            Ok(vec![vec![f32::NAN, 0.9, -0.1, 0.5]])
        })
        .unwrap();
        assert_eq!(probe_calls, 1);
        assert_eq!(unknown_dim, Some(4));
        assert_eq!(out, vec![vec![0.0; 4], vec![0.0; 4]]);
    }

    #[test]
    fn extract_embed_tensor_validates_2d_and_3d_ort_values() {
        // 3D tensor [2, 3, 2] with mask [1, 1, 0, 1, 0, 0].
        let data_3d = vec![
            3.0f32, 0.0, 1.0, 2.0, 999.0, 999.0, // row 0: mean([3,0],[1,2]) = [2,1]
            0.0, 5.0, 777.0, 777.0, 888.0, 888.0, // row 1: mean([0,5]) = [0,5] -> [0,1]
        ];
        let mask_3d = vec![1i64, 1, 0, 1, 0, 0];
        let val_3d = Tensor::<f32>::from_array(([2usize, 3, 2], data_3d))
            .unwrap()
            .into_dyn();
        let out_3d = extract_embed_tensor(&val_3d, &mask_3d, 2, 3).unwrap();
        assert_eq!(out_3d.len(), 2);
        assert!((out_3d[0][0] - 2.0 / 5.0f32.sqrt()).abs() < 1e-5);
        assert!((out_3d[0][1] - 1.0 / 5.0f32.sqrt()).abs() < 1e-5);
        assert!((out_3d[1][0]).abs() < 1e-5);
        assert!((out_3d[1][1] - 1.0).abs() < 1e-5);

        // 2D tensor [2, 2].
        let val_2d = Tensor::<f32>::from_array(([2usize, 2], vec![3.0f32, 4.0, 0.0, 2.0]))
            .unwrap()
            .into_dyn();
        let out_2d = extract_embed_tensor(&val_2d, &[], 2, 1).unwrap();
        assert_eq!(out_2d.len(), 2);
        assert!((out_2d[0][0] - 0.6).abs() < 1e-5);
        assert!((out_2d[0][1] - 0.8).abs() < 1e-5);
        assert!((out_2d[1][1] - 1.0).abs() < 1e-5);

        // 3D validation errors.
        assert!(extract_3d_embeddings(&[2, 2, 2, 2], &[], &[], 2, 2).is_err());
        assert!(extract_3d_embeddings(&[1, -1, 2], &[0.0; 2], &[1], 1, 1).is_err());
        assert!(extract_3d_embeddings(&[1, 2, 0], &[], &[1, 1], 1, 2).is_err());
        assert!(extract_3d_embeddings(&[2, 2, 2], &[0.0; 8], &[1; 4], 1, 2).is_err());
        assert!(extract_3d_embeddings(&[1, 3, 2], &[0.0; 6], &[1; 3], 1, 2).is_err());
        assert!(extract_3d_embeddings(&[1, 2, 2], &[0.0; 4], &[1], 1, 2).is_err());
        assert!(extract_3d_embeddings(&[1, 2, 2], &[0.0; 3], &[1, 1], 1, 2).is_err());
    }
}
