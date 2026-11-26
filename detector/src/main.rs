//! `outpost-detector` is Outpost's local ONNX worker for prompt-injection
//! classification and sentence/clause embeddings over newline-delimited JSON on stdio.

use std::io::{BufRead, BufWriter, Write};
use std::process::ExitCode;

use ort::environment::Environment;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use tokenizers::Tokenizer;

const MAX_WINDOWS: usize = 256;
const MAX_EMBED_TOKENS: usize = 512;
const CLASS_COUNT: usize = 2;
const LABEL_SAFE: &str = "SAFE";
const LABEL_INJECTION: &str = "INJECTION";
const NEUTRAL_INJECTION: f32 = 0.5;
const PAD_TOKEN_ID: i64 = 0;

const DEFAULT_WINDOW: usize = 2048;
const DEFAULT_OVERLAP: usize = 512;
const DEFAULT_BATCH: usize = 4;

const INPUT_IDS: &str = "input_ids";
const ATTENTION_MASK: &str = "attention_mask";
const TOKEN_TYPE_IDS: &str = "token_type_ids";
const LOGITS: &str = "logits";

type Error = String;
type Result<T> = std::result::Result<T, Error>;

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_number(value: &str, flag: &str) -> Result<usize> {
    value
        .parse()
        .map_err(|_| format!("invalid value {value:?} for {flag}"))
}

#[derive(Debug)]
struct Args {
    model: String,
    tokenizer: String,
    embed_model: String,
    embed_tokenizer: String,
    window: usize,
    overlap: usize,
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

    fn validate(&self) -> Result<()> {
        let has_cls = !self.model.is_empty() || !self.tokenizer.is_empty();
        let has_emb = !self.embed_model.is_empty() || !self.embed_tokenizer.is_empty();
        if !has_cls && !has_emb {
            return Err("at least --model/--tokenizer or --embed-model/--embed-tokenizer is required".to_string());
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

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    id: u64,
    method: String,
    #[serde(default)]
    texts: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Assessment {
    label: String,
    score: f32,
    injection_score: f32,
}

#[derive(Debug, Serialize)]
struct Response {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<Assessment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    embeddings: Option<Vec<Vec<f32>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl Response {
    fn ok(id: u64) -> Self {
        Self {
            id,
            ok: true,
            results: None,
            embeddings: None,
            error: None,
        }
    }

    fn results(id: u64, results: Vec<Assessment>) -> Self {
        Self {
            results: Some(results),
            ..Self::ok(id)
        }
    }

    fn embeddings(id: u64, embeddings: Vec<Vec<f32>>) -> Self {
        Self {
            embeddings: Some(embeddings),
            ..Self::ok(id)
        }
    }

    fn error(id: u64, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
            ..Self::ok(id)
        }
    }
}

enum Action {
    Reply(Response),
    Shutdown(Response),
}

fn write_response(out: &mut impl Write, response: &Response) -> Result<()> {
    let mut line = serde_json::to_vec(response).map_err(|e| format!("encode response: {e}"))?;
    line.push(b'\n');
    out.write_all(&line)
        .map_err(|e| format!("write response: {e}"))?;
    out.flush().map_err(|e| format!("flush response: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("outpost-detector: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args = Args::parse(std::env::args().skip(1))?;
    Worker::load(args)?.run()
}

struct ModelPair {
    tokenizer: Tokenizer,
    session: Session,
}

struct Worker {
    args: Args,
    classifier: Option<ModelPair>,
    embedder: Option<ModelPair>,
    _environment: Environment,
}

impl Worker {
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
            _environment: environment,
        })
    }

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

    fn handle_line(&mut self, line: &str) -> Action {
        let request: Request = match serde_json::from_str(line) {
            Ok(request) => request,
            Err(err) => {
                return Action::Reply(Response::error(0, format!("invalid request: {err}")));
            }
        };
        self.handle_request(request)
    }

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
                return Err(format!("input needs {count} windows, limit is {MAX_WINDOWS}"));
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

    fn embed(&mut self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        let Some(pair) = self.embedder.as_mut() else {
            return Err("embedder model not loaded".to_string());
        };
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let mut all_ids = Vec::with_capacity(texts.len());
        for text in texts {
            let mut ids = encode_ids(&pair.tokenizer, text)?;
            if ids.is_empty() {
                ids.push(PAD_TOKEN_ID);
            }
            ids.truncate(MAX_EMBED_TOKENS);
            all_ids.push(ids);
        }

        let mut out = Vec::with_capacity(all_ids.len());
        for chunk in all_ids.chunks(self.args.batch) {
            let mut vecs = run_embed_batch(&mut pair.session, chunk)?;
            out.append(&mut vecs);
        }
        Ok(out)
    }
}

fn load_tokenizer(path: &str) -> Result<Tokenizer> {
    let mut tokenizer =
        Tokenizer::from_file(path).map_err(|e| format!("load tokenizer {path}: {e}"))?;
    tokenizer
        .with_truncation(None)
        .map_err(|e| format!("disable tokenizer truncation: {e}"))?;
    tokenizer.with_padding(None);
    Ok(tokenizer)
}

fn load_session(environment: &Environment, model: &str) -> Result<Session> {
    let mut builder = Session::builder(environment)
        .map_err(|e| format!("create ONNX session builder: {e}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| format!("set optimization level: {e}"))?;
    builder
        .commit_from_file(model)
        .map_err(|e| format!("load model {model}: {e}"))
}

fn encode_ids(tokenizer: &Tokenizer, text: &str) -> Result<Vec<i64>> {
    let encoding = tokenizer
        .encode(text, true)
        .map_err(|e| format!("tokenize input: {e}"))?;
    Ok(encoding.get_ids().iter().map(|&id| id as i64).collect())
}

#[derive(Debug)]
struct Batch {
    rows: usize,
    length: usize,
    input_ids: Vec<i64>,
    attention_mask: Vec<i64>,
}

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

fn run_classifier_batch(session: &mut Session, windows: &[Vec<i64>]) -> Result<Vec<f32>> {
    let Batch {
        rows,
        length,
        input_ids,
        attention_mask,
    } = pad_batch(windows);
    let ids_tensor = Tensor::from_array(([rows, length], input_ids))
        .map_err(|e| format!("build input_ids tensor: {e}"))?;
    let mask_tensor = Tensor::from_array(([rows, length], attention_mask))
        .map_err(|e| format!("build attention_mask tensor: {e}"))?;
    let outputs = session
        .run(ort::inputs![
            INPUT_IDS => ids_tensor,
            ATTENTION_MASK => mask_tensor
        ])
        .map_err(|e| format!("run classifier model: {e}"))?;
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
        let dims = shape.iter().copied().collect::<Vec<_>>();
        if dims.len() == 2 && dims[0] as usize == rows {
            let hidden = dims[1] as usize;
            return Ok((0..rows)
                .map(|r| l2_normalize(&data[r * hidden..(r + 1) * hidden]))
                .collect());
        }
    }

    let (dims, data): (Vec<i64>, Vec<f32>) = if let Some(hidden_val) = outputs.get("last_hidden_state") {
        let (shape, slice) = hidden_val
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("extract embed hidden states: {e}"))?;
        (shape.iter().copied().collect(), slice.to_vec())
    } else if let Some((_, first_val)) = outputs.iter().next() {
        let (shape, slice) = first_val
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("extract embed hidden states: {e}"))?;
        (shape.iter().copied().collect(), slice.to_vec())
    } else {
        return Err("embedder produced no output tensor".to_string());
    };
    if dims.len() == 2 && dims[0] as usize == rows {
        let hidden = dims[1] as usize;
        return Ok((0..rows)
            .map(|r| l2_normalize(&data[r * hidden..(r + 1) * hidden]))
            .collect());
    }
    if dims.len() != 3 || dims[0] as usize != rows || dims[1] as usize != length {
        return Err(format!("unexpected embedder output shape: {dims:?}"));
    }
    let hidden = dims[2] as usize;
    Ok(mean_pool_and_normalize(&data, &attention_mask, rows, length, hidden))
}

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

fn l2_normalize(v: &[f32]) -> Vec<f32> {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if !norm.is_finite() || norm <= 1e-12 {
        return vec![0.0; v.len()];
    }
    v.iter().map(|x| x / norm).collect()
}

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
    fn window_count_matches_split_windows() {
        for len in [1, 10, 2048, 2049, 5000] {
            let ids: Vec<i64> = (0..len).map(|i| i as i64).collect();
            let wins = split_windows(&ids, 512, 128);
            assert_eq!(wins.len(), window_count(len, 512, 128));
            assert_eq!(wins.last().unwrap().last().copied(), Some((len - 1) as i64));
        }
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
    fn softmax_resolves_non_finite_to_fail_closed_tie() {
        assert_eq!(softmax_injection([f32::NAN, 0.0]), NEUTRAL_INJECTION);
        let p = softmax_injection([-2.0, 2.0]);
        assert!(p > 0.95);
    }
}
