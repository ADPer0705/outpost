//! CLI argument parsing and validation for `outpost-detector`.

use crate::Result;

/// Default sliding window size (tokens) when `--window` is omitted.
pub const DEFAULT_WINDOW: usize = 2048;

/// Default sliding window overlap (tokens) when `--overlap` is omitted.
pub const DEFAULT_OVERLAP: usize = 512;

/// Default ONNX inference micro-batch size when `--batch` is omitted.
pub const DEFAULT_BATCH: usize = 4;

/// Top-level CLI action resolved by [`Args::parse_action`].
#[derive(Debug, PartialEq)]
pub enum CliAction {
    /// Start the long-lived ONNX stdio worker with validated arguments.
    Run(Args),
    /// Print CLI usage text to stdout and exit 0.
    Help,
    /// Print worker version to stdout and exit 0.
    Version,
}

/// Parsed and validated CLI arguments passed by `internal/detector`
/// (`Service.startWorker`) or manual invocations.
#[derive(Debug, PartialEq)]
pub struct Args {
    /// Path to the prompt-injection classifier `.onnx` file.
    pub model: String,
    /// Path to the classifier `tokenizer.json` file.
    pub tokenizer: String,
    /// Path to the clause embedder `.onnx` file.
    pub embed_model: String,
    /// Path to the embedder `tokenizer.json` file.
    pub embed_tokenizer: String,
    /// Sliding window length in tokens for classification (`> 0`).
    pub window: usize,
    /// Sliding window overlap in tokens (`< window`).
    pub overlap: usize,
    /// Micro-batch size for classifier windows and embedding clauses (`> 0`).
    pub batch: usize,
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
    /// Parses CLI flags from `iter` (excluding `argv[0]`), returning
    /// [`CliAction::Help`] or [`CliAction::Version`] immediately when
    /// `--help`/`-h` or `--version`/`-V` is seen, or validating [`Args`].
    pub fn parse_action(iter: impl Iterator<Item = String>) -> Result<CliAction> {
        let mut args = Args::default();
        let mut iter = iter;
        while let Some(flag) = iter.next() {
            match flag.as_str() {
                "-h" | "--help" => return Ok(CliAction::Help),
                "-V" | "--version" => return Ok(CliAction::Version),
                "--model" => args.model = next_value(&mut iter, &flag)?,
                "--tokenizer" => args.tokenizer = next_value(&mut iter, &flag)?,
                "--embed-model" => args.embed_model = next_value(&mut iter, &flag)?,
                "--embed-tokenizer" => args.embed_tokenizer = next_value(&mut iter, &flag)?,
                "--window" => {
                    args.window = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--overlap" => {
                    args.overlap = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                "--batch" => {
                    args.batch = parse_number(&next_value(&mut iter, &flag)?, &flag)?;
                }
                other => return Err(format!("unknown argument {other}")),
            }
        }
        args.validate()?;
        Ok(CliAction::Run(args))
    }

    /// Parses CLI flag pairs from `iter` (excluding `argv[0]`) and validates
    /// them via [`Args::validate`].
    #[cfg(test)]
    pub fn parse(iter: impl Iterator<Item = String>) -> Result<Self> {
        match Self::parse_action(iter)? {
            CliAction::Run(args) => Ok(args),
            CliAction::Help | CliAction::Version => {
                Err("help/version action does not produce Args".to_string())
            }
        }
    }

    /// Ensures at least one complete `(model, tokenizer)` pair is configured
    /// and that `window`, `overlap`, and `batch` satisfy sliding-window bounds.
    pub fn validate(&self) -> Result<()> {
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

/// Returns CLI help text describing `outpost-detector` flags and stdio mode.
pub fn usage() -> &'static str {
    "\
Usage: outpost-detector [OPTIONS]

Options:
  --model <PATH>            Path to classifier ONNX model
  --tokenizer <PATH>        Path to classifier tokenizer.json
  --embed-model <PATH>      Path to embedder ONNX model
  --embed-tokenizer <PATH>  Path to embedder tokenizer.json
  --window <N>              Sliding window size in tokens (default: 2048)
  --overlap <N>             Sliding window overlap in tokens (default: 512)
  --batch <N>               ONNX inference micro-batch size (default: 4)
  -h, --help                Print help information
  -V, --version             Print version information"
}

/// Returns the formatted `outpost-detector` version string from Cargo metadata.
pub fn version_string() -> String {
    format!("outpost-detector {}", env!("CARGO_PKG_VERSION"))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args<const N: usize>(raw: [&str; N]) -> impl Iterator<Item = String> {
        raw.into_iter().map(str::to_string)
    }

    #[test]
    fn args_validation_accepts_classifier_or_embedder() {
        assert!(Args::parse(std::iter::empty()).is_err());
        assert!(Args::parse(to_args(["--model", "m.onnx"])).is_err());

        let cls = Args::parse(to_args(["--model", "m.onnx", "--tokenizer", "t.json"])).unwrap();
        assert_eq!(cls.window, DEFAULT_WINDOW);
        assert_eq!(cls.overlap, DEFAULT_OVERLAP);
        assert_eq!(cls.batch, DEFAULT_BATCH);

        let emb = Args::parse(to_args([
            "--embed-model",
            "e.onnx",
            "--embed-tokenizer",
            "et.json",
        ]))
        .unwrap();
        assert_eq!(emb.embed_model, "e.onnx");
    }

    #[test]
    fn args_validation_rejects_invalid_bounds_and_flags() {
        assert!(
            Args::parse(to_args([
                "--model",
                "m.onnx",
                "--tokenizer",
                "t.json",
                "--window",
                "0",
            ]))
            .is_err()
        );
        assert!(
            Args::parse(to_args([
                "--model",
                "m.onnx",
                "--tokenizer",
                "t.json",
                "--window",
                "128",
                "--overlap",
                "128",
            ]))
            .is_err()
        );
        assert!(
            Args::parse(to_args([
                "--model",
                "m.onnx",
                "--tokenizer",
                "t.json",
                "--batch",
                "0",
            ]))
            .is_err()
        );
        assert!(Args::parse(to_args(["--unknown", "1"])).is_err());
        assert!(Args::parse(to_args(["--model"])).is_err());
    }

    #[test]
    fn help_and_version_actions_succeed_without_models() {
        assert_eq!(
            Args::parse_action(to_args(["--help"])).unwrap(),
            CliAction::Help
        );
        assert_eq!(
            Args::parse_action(to_args(["-h"])).unwrap(),
            CliAction::Help
        );
        assert_eq!(
            Args::parse_action(to_args(["--version"])).unwrap(),
            CliAction::Version
        );
        assert_eq!(
            Args::parse_action(to_args(["-V"])).unwrap(),
            CliAction::Version
        );
        assert!(usage().contains("--model"));
        assert!(version_string().starts_with("outpost-detector "));
    }
}
