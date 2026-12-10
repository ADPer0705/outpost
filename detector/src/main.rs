//! `outpost-detector` is Outpost's local ONNX worker for prompt-injection
//! classification and sentence/clause embeddings over newline-delimited JSON on
//! stdio.
//!
//! # Architecture role
//!
//! Spawned and supervised by Go's `internal/detector` (`Service.startWorker`)
//! in its own process group (`Setpgid: true`) when `security.detector.enabled`
//! is true. The parent daemon serializes one JSONL [`protocol::Request`] at a
//! time on stdin and reads one JSONL [`protocol::Response`] from stdout:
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
//! # Module layout
//!
//! - [`cli`] — flag parsing (`--help`, `--version`, model paths, batch bounds).
//! - [`protocol`] — JSONL framing, bounded line reading, and verdict encoding.
//! - [`inference`] — ONNX Runtime sessions, tokenization, windowing, and math.
//!
//! # Design notes & caveats
//!
//! - Sliding-window classification tokenizes each input once via
//!   `tokenizer.encode(text, true)` and slices token IDs into overlapping
//!   windows (capped at [`inference::MAX_WINDOWS`] to bound CPU latency),
//!   returning the maximum injection probability across all windows.
//! - Input lines are bounded to [`protocol::MAX_LINE_BYTES`] so oversized
//!   frames fail cleanly without exhausting memory.
//! - Non-finite classifier logits resolve fail-closed to
//!   [`protocol::NEUTRAL_INJECTION`] (`0.5`), and zero/non-finite embedding
//!   norms normalize to zero vectors.

mod cli;
mod inference;
mod protocol;

use std::io::{BufRead, BufWriter, Write};
use std::process::ExitCode;

use ort::environment::Environment;

use crate::cli::{Args, CliAction};
use crate::inference::{
    MAX_WINDOWS, ModelPair, embed_with, encode_ids, infer_static_embed_dim, load_session,
    load_tokenizer, run_classifier_batch, run_embed_batch, split_windows, window_count,
};
use crate::protocol::{
    Action, Assessment, LineRead, MAX_LINE_BYTES, NEUTRAL_INJECTION, Request, Response,
    read_bounded_line, verdict, write_response,
};

/// Package-local string error type for worker startup, validation, and IPC.
pub(crate) type Error = String;

/// Convenience result alias using [`Error`].
pub(crate) type Result<T> = std::result::Result<T, Error>;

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

/// Parses CLI arguments, handles `--help`/`--version`, loads configured ONNX
/// sessions, and serves the stdio JSONL loop until EOF or `"shutdown"`.
fn run() -> Result<()> {
    match Args::parse_action(std::env::args().skip(1))? {
        CliAction::Help => {
            println!("{}", cli::usage());
            Ok(())
        }
        CliAction::Version => {
            println!("{}", cli::version_string());
            Ok(())
        }
        CliAction::Run(args) => Worker::load(args)?.run(),
    }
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
        let mut reader = stdin.lock();
        let mut stdout = BufWriter::new(std::io::stdout().lock());
        self.run_io(&mut reader, &mut stdout, MAX_LINE_BYTES)
    }

    /// Serves bounded JSONL request/response cycles over arbitrary buffered I/O.
    fn run_io(
        &mut self,
        reader: &mut impl BufRead,
        writer: &mut impl Write,
        max_line_bytes: usize,
    ) -> Result<()> {
        let mut line = String::new();
        loop {
            match read_bounded_line(reader, &mut line, max_line_bytes)? {
                LineRead::Eof => return Ok(()),
                LineRead::TooLong(limit) => {
                    let resp = Response::error(0, format!("request exceeds {limit} bytes"));
                    write_response(writer, &resp)?;
                }
                LineRead::Line => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match self.handle_line(&line) {
                        Action::Reply(response) => write_response(writer, &response)?,
                        Action::Shutdown(response) => {
                            let _ = write_response(writer, &response);
                            return Ok(());
                        }
                    }
                }
            }
        }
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

    /// Tokenizes, truncates to [`inference::MAX_EMBED_TOKENS`], batches, and
    /// embeds every clause in `texts`, returning one L2-normalized vector per
    /// input string.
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn test_worker() -> Worker {
        let env = ort::init().with_name("test").build().unwrap();
        Worker {
            args: Args::default(),
            classifier: None,
            embedder: None,
            embed_dim: None,
            _environment: env,
        }
    }

    #[test]
    fn handle_line_and_request_cover_protocol_and_errors() {
        let mut worker = test_worker();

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
            }
            Action::Reply(_) => panic!("shutdown must return Shutdown"),
        }

        match worker.handle_line(r#"{"id":3,"method":"bogus"}"#) {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 3);
                assert!(!resp.ok);
                assert!(
                    resp.error
                        .as_deref()
                        .unwrap_or("")
                        .contains("unknown method")
                );
            }
            Action::Shutdown(_) => panic!("unknown method must return Reply"),
        }

        match worker.handle_line("{bad json") {
            Action::Reply(resp) => {
                assert_eq!(resp.id, 0);
                assert!(!resp.ok);
                assert!(
                    resp.error
                        .as_deref()
                        .unwrap_or("")
                        .contains("invalid request")
                );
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
    fn run_io_handles_blank_lines_oversized_frames_and_shutdown() {
        let mut worker = test_worker();
        let input = concat!(
            "\n",
            "{\"id\":1,\"method\":\"probe\"}\n",
            "{\"id\":99,\"method\":\"probe\",\"padding\":\"abcdefghijklmnopqrstuvwxyz\"}\n",
            "{\"id\":2,\"method\":\"shutdown\"}\n",
            "{\"id\":3,\"method\":\"probe\"}\n",
        );
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        worker.run_io(&mut reader, &mut out, 40).unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);

        let r1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r1["id"], 1);
        assert_eq!(r1["ok"], true);

        let r2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r2["id"], 0);
        assert_eq!(r2["ok"], false);
        assert!(
            r2["error"]
                .as_str()
                .unwrap_or("")
                .contains("exceeds 40 bytes")
        );

        let r3: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(r3["id"], 2);
        assert_eq!(r3["ok"], true);
    }
}
