//! ONNX Runtime session setup, tokenization, batching, and tensor math.

use ort::environment::Environment;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::{Session, SessionOutputs};
use ort::value::Tensor;
use tokenizers::Tokenizer;

use crate::Result;
use crate::protocol::NEUTRAL_INJECTION;

/// Maximum sliding windows permitted per single `classify` input to bound CPU
/// inference time and memory allocation.
pub const MAX_WINDOWS: usize = 256;

/// Maximum tokens retained per clause before running the embedder ONNX model.
pub const MAX_EMBED_TOKENS: usize = 512;

/// Expected classifier output width (`[safe_logit, injection_logit]`).
const CLASS_COUNT: usize = 2;

/// Token ID used to right-pad shorter sequences inside [`pad_batch`].
const PAD_TOKEN_ID: i64 = 0;

/// Standard ONNX input name for token IDs.
const INPUT_IDS: &str = "input_ids";

/// Standard ONNX input name for the binary attention mask.
const ATTENTION_MASK: &str = "attention_mask";

/// Optional ONNX input name for BERT-style segment IDs (all zeros).
const TOKEN_TYPE_IDS: &str = "token_type_ids";

/// Expected ONNX classifier output tensor name.
const LOGITS: &str = "logits";

/// Loaded HuggingFace tokenizer paired with its compiled ONNX Runtime session.
pub struct ModelPair {
    pub tokenizer: Tokenizer,
    pub session: Session,
}

/// Rectangular padded token batch ready for ONNX tensor construction.
#[derive(Debug)]
struct Batch {
    rows: usize,
    length: usize,
    input_ids: Vec<i64>,
    attention_mask: Vec<i64>,
}

/// Loads a HuggingFace `tokenizer.json` with built-in truncation and padding
/// disabled so [`split_windows`] and [`pad_batch`] control sequence geometry.
pub fn load_tokenizer(path: &str) -> Result<Tokenizer> {
    let mut tokenizer =
        Tokenizer::from_file(path).map_err(|e| format!("load tokenizer {path}: {e}"))?;
    tokenizer
        .with_truncation(None)
        .map_err(|e| format!("disable tokenizer truncation: {e}"))?;
    tokenizer.with_padding(None);
    Ok(tokenizer)
}

/// Loads an ONNX model from `model` with `GraphOptimizationLevel::Level3`.
pub fn load_session(environment: &Environment, model: &str) -> Result<Session> {
    let mut builder = Session::builder(environment)
        .map_err(|e| format!("create ONNX session builder: {e}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| format!("set optimization level: {e}"))?;
    builder
        .commit_from_file(model)
        .map_err(|e| format!("load model {model}: {e}"))
}

/// Inspects an embedder ONNX session's output metadata to read its static
/// embedding dimension (last axis > 0), if fixed at export time.
pub fn infer_static_embed_dim(session: &Session) -> Option<usize> {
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

/// Encodes `text` with special tokens enabled (`add_special_tokens = true`)
/// and converts token IDs to `i64` for ONNX Runtime tensors.
pub fn encode_ids(tokenizer: &Tokenizer, text: &str) -> Result<Vec<i64>> {
    let encoding = tokenizer
        .encode(text, true)
        .map_err(|e| format!("tokenize input: {e}"))?;
    Ok(encoding.get_ids().iter().map(|&id| id as i64).collect())
}

/// Tokenizes `texts` and runs `run_batch` on non-empty sequences only,
/// scattering zero vectors into empty-token slots so empty/whitespace inputs
/// never feed synthetic `PAD_TOKEN_ID` with `attention_mask = 1`.
pub fn embed_with<F>(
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
            if let Some(dim) = resolved_dim {
                if vec.len() != dim {
                    return Err(format!(
                        "embedder returned vector of length {}, expected {dim}",
                        vec.len()
                    ));
                }
            } else {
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

/// Runs one micro-batch of token windows through the binary classifier ONNX
/// session and returns per-window injection probabilities.
pub fn run_classifier_batch(session: &mut Session, windows: &[Vec<i64>]) -> Result<Vec<f32>> {
    let Batch {
        rows,
        length,
        input_ids,
        attention_mask,
    } = pad_batch(windows);
    let outputs = run_session(
        session,
        rows,
        length,
        input_ids,
        attention_mask,
        "classifier",
    )?;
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

/// Runs one micro-batch of tokenized clauses through the embedder ONNX session
/// and returns L2-normalized embeddings.
///
/// Supports both pre-pooled 2D `"sentence_embedding"` outputs (`[rows, hidden]`)
/// and 3D token-level `"last_hidden_state"` (or first output) tensors
/// (`[rows, seq_len, hidden]`), applying attention-masked
/// [`mean_pool_and_normalize`] for 3D outputs.
pub fn run_embed_batch(session: &mut Session, windows: &[Vec<i64>]) -> Result<Vec<Vec<f32>>> {
    let Batch {
        rows,
        length,
        input_ids,
        attention_mask,
    } = pad_batch(windows);
    let outputs = run_session(
        session,
        rows,
        length,
        input_ids,
        attention_mask.clone(),
        "embed",
    )?;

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

/// Computes the exact number of windows [`split_windows`] will produce for a
/// sequence of length `len`, enforcing [`MAX_WINDOWS`] before slicing.
pub fn window_count(len: usize, window: usize, overlap: usize) -> usize {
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
pub fn split_windows(ids: &[i64], window: usize, overlap: usize) -> Vec<Vec<i64>> {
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

/// Builds `input_ids`, `attention_mask`, and optional zero `token_type_ids`
/// tensors and executes `session.run`.
fn run_session<'s>(
    session: &'s mut Session,
    rows: usize,
    length: usize,
    input_ids: Vec<i64>,
    attention_mask: Vec<i64>,
    kind: &str,
) -> Result<SessionOutputs<'s>> {
    let needs_token_types = session
        .inputs()
        .iter()
        .any(|input| input.name() == TOKEN_TYPE_IDS);

    let ids_tensor = Tensor::from_array(([rows, length], input_ids))
        .map_err(|e| format!("build {kind} input_ids tensor: {e}"))?;
    let mask_tensor = Tensor::from_array(([rows, length], attention_mask))
        .map_err(|e| format!("build {kind} attention_mask tensor: {e}"))?;

    if needs_token_types {
        let type_tensor = Tensor::from_array(([rows, length], vec![0i64; rows * length]))
            .map_err(|e| format!("build {kind} token_type_ids tensor: {e}"))?;
        session
            .run(ort::inputs![
                INPUT_IDS => ids_tensor,
                ATTENTION_MASK => mask_tensor,
                TOKEN_TYPE_IDS => type_tensor
            ])
            .map_err(|e| format!("run {kind} model: {e}"))
    } else {
        session
            .run(ort::inputs![
                INPUT_IDS => ids_tensor,
                ATTENTION_MASK => mask_tensor
            ])
            .map_err(|e| format!("run {kind} model: {e}"))
    }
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

/// Normalizes `v` to unit L2 norm using `f64` accumulation to avoid overflow on
/// large components; returns a zero vector when the norm is non-finite or
/// `<= 1e-12`.
fn l2_normalize(v: &[f32]) -> Vec<f32> {
    let norm = v
        .iter()
        .map(|&x| f64::from(x) * f64::from(x))
        .sum::<f64>()
        .sqrt();
    if !norm.is_finite() || norm <= 1e-12 {
        return vec![0.0; v.len()];
    }
    v.iter().map(|&x| (f64::from(x) / norm) as f32).collect()
}

/// Applies numerically stable 2-class softmax to `[safe_logit, injection_logit]`
/// and returns the injection probability, resolving any non-finite input to
/// [`NEUTRAL_INJECTION`] (`0.5`).
fn softmax_injection(logits: [f32; 2]) -> f32 {
    if !logits[0].is_finite() || !logits[1].is_finite() {
        return NEUTRAL_INJECTION;
    }
    let max = logits[0].max(logits[1]);
    let safe = (logits[0] - max).exp();
    let injection = (logits[1] - max).exp();
    let sum = safe + injection;
    if !sum.is_finite() || sum <= 0.0 {
        return NEUTRAL_INJECTION;
    }
    injection / sum
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_whitespace_tokenizer() -> Tokenizer {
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
        Tokenizer::from_bytes(tok_json.as_bytes()).unwrap()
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
    fn l2_normalize_handles_zero_non_finite_and_large_values() {
        assert_eq!(l2_normalize(&[0.0, 0.0]), vec![0.0, 0.0]);
        assert_eq!(l2_normalize(&[f32::NAN, 1.0]), vec![0.0, 0.0]);
        assert_eq!(l2_normalize(&[f32::INFINITY, 1.0]), vec![0.0, 0.0]);

        let large = l2_normalize(&[3e20, 4e20]);
        assert!((large[0] - 0.6).abs() < 1e-5);
        assert!((large[1] - 0.8).abs() < 1e-5);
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
        assert_eq!(
            softmax_injection([f32::NEG_INFINITY, 0.0]),
            NEUTRAL_INJECTION
        );
        let p = softmax_injection([-2.0, 2.0]);
        assert!(p > 0.95);
    }

    #[test]
    fn embed_skips_empty_tokens_and_returns_zero_vectors() {
        let tokenizer = test_whitespace_tokenizer();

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
        assert!((out[0][0] - out[0][1]).abs() < 1e-5);

        // 4. All-empty with unknown embed_dim probes once and returns zero vectors.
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
    fn embed_with_rejects_mismatched_vector_dimensions() {
        let tokenizer = test_whitespace_tokenizer();
        let mut dim = Some(3);
        let texts = vec!["alpha".to_string()];
        let err = embed_with(&tokenizer, &texts, 4, &mut dim, |_| {
            Ok(vec![vec![1.0, 0.0]])
        })
        .unwrap_err();
        assert!(err.contains("expected 3"), "unexpected err: {err}");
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
