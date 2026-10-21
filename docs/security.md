# Security

Outpost `0.0.1` is a bridge with a mandatory, local prompt-injection security
layer. It is not a general authorization or sandboxing boundary. This document
describes what is inspected, how findings are enforced, what the detector
requires, and where the remaining risk lies.

## Trust boundaries

```
untrusted network
      │
      ▼
 reverse proxy / TLS        (not provided by Outpost)
      │
      ▼
 Outpost HTTP listener      bearer auth for /mcp when agents are configured
      │                    unauthenticated /health, /metrics, /events
      ▼
 Outpost process            same OS user as the operator
      │
      ├── detector worker    ONNX Runtime child process (stdio)
      ├── optional Tesseract OCR (local process)
      ├── stdio child       full command execution as that user
      └── HTTP upstream     headers and URLs from config
```

- The **agent** is authenticated only when at least one agent is configured and
  it connects over HTTP with a valid bearer token.
- The **operator** controls the config file and therefore every upstream
  command, URL, environment variable and header, as well as the installed
  model artifacts and OCR command.
- The **upstream** is not trusted to return safe content. Its text, metadata,
  schemas, images and error strings pass through inspection before Outpost uses
  them or forwards them.
- The **detector** is a local worker process trusted to return classifier
  verdicts. It runs as a child of Outpost, speaks newline-delimited JSON over
  stdio and never opens a network port. It sees the text being inspected.
- Stdio mode has no token authentication. The local process that launched
  Outpost and everything it can read is inside the OS trust boundary.

## Prompt-injection protection

Protection is mandatory. There is no configuration switch to disable it, and
there is no per-agent bypass. `security.prompt_injection` has deliberate
settings for the model, its artifact precision and timeouts, but no `enabled`
field; the strict YAML loader rejects an unknown `enabled` key.

### Detector and model

Outpost runs inference locally through a bundled Rust worker,
`outpost-detector`, linked against ONNX Runtime. The worker is a child process:
Outpost starts it at startup and exchanges newline-delimited JSON over stdio.
There is no network port, no container runtime and no external inference
service.

| Property | Value |
| --- | --- |
| Default model | `prompt-injection-guard-small` (`Horizon-Labs/prompt-injection-guard-small`) |
| Revision | `0e3774536debbcd71dbb8534ef71451b583853b8` |
| Variant | `fp32` (default) or `int8` |
| Labels | `SAFE`, `INJECTION` |
| Context | 8,192 tokens |
| Threshold | `0.5` |

The larger `prompt-injection-guard-base` model
(`Horizon-Labs/prompt-injection-guard-base`, revision
`495ee67524911c8409f7aec7b5f135b94aef15ea`) can be selected with
`security.prompt_injection.model`.

The threshold is the model-card threshold and is fixed in code. Outpost does
not train, fine-tune, benchmark or calibrate the model in this version. It does
not expose a threshold control. A finding requires the `INJECTION` label with a
score of at least `0.5`; an `INJECTION` result below the threshold is not a
finding. A detector response with any label other than `SAFE` or `INJECTION` is
an inspection failure.

The detector must pass two checks at startup:

1. The worker binary starts and answers a `probe` request.
2. The probe reports labels that are exactly `SAFE` and `INJECTION`.

If either check fails, Outpost exits instead of serving without protection. It
checks again every 30 seconds. A failed probe marks the detector degraded and
sets `outpost_security_detector_up` to `0`. A failed content scan also marks the
detector degraded immediately in health, and the gauge follows at the next
probe. Scans fail closed until a probe or scan succeeds. Cached verdicts are not
used while the detector is known to be unhealthy.

### What is inspected

Every text-bearing MCP value that can reach an agent or an upstream is mapped
to one or more inspection artifacts:

- **Requests:** tool names, arguments, prompt names, prompt arguments, resource
  URIs, `_meta`, `inputResponses`, `requestState`, completion references and
  completion argument values.
- **Results:** text content, resource text and links, embedded resources,
  structured content recursively, `_meta`, prompt descriptions and roles,
  completion values, input requests (including elicitation and sampling
  parameters), and `requestState`.
- **Errors:** upstream and transport error strings are scanned as content before
  they are returned or recorded in the audit trail.
- **Server metadata:** server instructions, negotiated protocol version,
  implementation name/title/description/version/website, and upstream error
  strings.
- **Listed metadata:** tool, prompt, resource and resource-template names,
  titles, descriptions, URIs, MIME types, `_meta`, annotations, icons and input/
  output JSON Schemas.

JSON is walked recursively, including object keys and values. Schema strings
under `description`, `title` and `$comment` are treated as descriptive
metadata; structural strings such as property names, `enum`/`const` values,
defaults and `$ref` are treated as structural.

Images are projected to text through local Tesseract OCR when OCR is enabled.
If OCR is disabled or a runtime extraction fails, the image is blocked. Audio,
video and every other binary content type for which Outpost has no extractor
are blocked rather than passed unscanned.

### Enforcement policy

| Context | Finding | Action |
| --- | --- | --- |
| Client request | Any | Block the whole request; the upstream is not called |
| Upstream result | Any | Block the whole result; return a generic policy error |
| Upstream/transport error | Any | Replace the error with a generic policy error |
| Descriptive metadata | Any | Replace the field with `[removed by Outpost security policy]` |
| Structural metadata | Any | Quarantine the item; do not register or expose it |
| Image/binary content | Unscannable | Block the containing result |

Descriptive metadata includes descriptions, titles, schema descriptions,
`$comment`, icon fields, implementation fields and `_meta` strings. Structural
metadata includes tool/prompt/resource names, URIs, template strings, schema
property names, enum/const/default values, `$ref` values and annotation
audience roles. A single structural finding quarantines the whole item.

Content results are never partially forwarded: one finding in any chunk blocks
the entire result. The agent receives a generic `blocked by prompt-injection
security policy`/`result blocked by security policy` message, not the flagged
text or the classifier's reason.

Unknown tool, prompt, resource and completion identifiers are returned as
generic errors. The gateway intercepts unknown identifiers before the SDK's
not-found error, which would otherwise include the raw name or URI.

### Chunking, batching and caching

Long text is split into overlapping chunks of 6,000 runes with 512 runes of
overlap. Chunks are sent to the inspector's detector in batches of 16. The
worker further windows each chunk at 2,048 tokens with 512 tokens of overlap
and caps one request at 256 windows; beyond that the inspection fails closed.
Findings retain the chunk path (for example `params.arguments[0]#chunk-2`) and
a SHA-256 hash of the flagged chunk.

The inspector keeps a bounded in-memory cache of 4,096 verdicts with a 24-hour
TTL. It only avoids repeated calls for identical text. It does not bypass the
detector while health is failing, and it is process-local, so it resets on
restart.

### Fail-closed behavior

- A missing inspector or missing detector is a startup error.
- A detector timeout, transport failure, malformed response, unknown label or
  invalid score is an inspection failure.
- An inspection failure blocks requests and results, and quarantines metadata.
- Unsupported image/binary content is found unscannable and blocked.
- Security degradation takes precedence in aggregate health.
- `/health` reports the detector and OCR states. Error diagnostics are
  truncated to 240 characters and stripped of control characters; flagged
  content is not included.

## Setup

### Model artifacts and worker

Outpost needs two things installed locally: the detector worker binary and the
model artifacts. Nothing runs in a container and nothing is downloaded at
startup.

`make detector` builds `outpost-detector` with Cargo and copies it into `bin/`.
Outpost locates the worker in this order:

1. `$OUTPOST_DETECTOR_PATH`, if set.
2. `outpost-detector` next to the `outpost` executable.
3. `bin/outpost-detector` under the current directory.

Install the model artifacts once per machine:

```sh
outpost models pull                       # prompt-injection-guard-small, fp32
outpost models pull --variant int8        # smaller quantized weights
outpost models pull prompt-injection-guard-base
```

`models pull` downloads into the user cache directory
(`~/.cache/outpost/models/<model>/<revision>/<variant>` on Linux), verifies
every file against SHA-256 hashes and exact sizes compiled into Outpost, and
installs it atomically. Outpost itself never downloads anything. Re-running
`pull` is cheap: files that still verify are skipped unless `--force` is given,
and a file whose content no longer verifies is re-downloaded.

To use artifacts you manage yourself, point
`security.prompt_injection.model_dir` at a directory containing `model.onnx`
and `tokenizer.json`. The worker reads only those two files.

### OCR

OCR is optional:

```sh
# Debian/Ubuntu example
sudo apt install tesseract-ocr
```

```yaml
security:
  ocr:
    enabled: true
    command: tesseract
    languages: eng
    timeout: 20s
```

If OCR is enabled but the command is unavailable at startup, Outpost exits.
Images are always blocked when OCR is disabled. A runtime OCR failure marks OCR
degraded and blocks affected images; a later successful extraction restores
readiness.

### Configuration

```yaml
security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    # model_dir: /srv/outpost/models/pi-guard-small   # optional override
    timeout: 15s
    probe_timeout: 5s
  ocr:
    enabled: false
    command: tesseract
    languages: eng
    timeout: 20s
```

See [configuration.md](configuration.md) for the full reference.

## Observability and audit

Outpost emits security findings to logs, `/events`, `/metrics` and the audit
trail. Flagged content is never copied into those records.

- **Logs:** a warning with server, method/tool, phase, category, path, detector,
  label, score and content hash.
- **`/events`:** `security.finding` events with phase `request`, `result` or
  `metadata`; metadata identifiers are hashed when the item is blocked.
- **Metrics:** `outpost_security_detector_up`,
  `outpost_security_scans_total`, `outpost_security_blocks_total`,
  `outpost_security_findings_total`,
  `outpost_security_metadata_scans_total` and
  `outpost_security_scan_duration_seconds`.
- **Audit:** request/result records may contain a `security` object with the
  decision/action, policy, category, detector, label, score, path, finding
  count, duration, safe diagnostic and `content_sha256` of the flagged chunk.
  The raw flagged text is not stored.

`/health` includes:

```json
{
  "security": {
    "status": "ok",
    "prompt_injection": {
      "status": "ok",
      "detector": "onnx",
      "model": "prompt-injection-guard-small",
      "revision": "0e3774536debbcd71dbb8534ef71451b583853b8",
      "labels": ["INJECTION", "SAFE"],
      "checked_at": "2026-10-20T00:00:00Z"
    },
    "ocr": {
      "status": "disabled",
      "enabled": false
    }
  }
}
```

The model ID and revision come from the installed manifest entry.

## Agent authentication

HTTP requests to `/mcp` use `Authorization: Bearer <token>`. Tokens have the
shape:

```
outpost.<base64url(agent-name)>.<base64url(32-byte-secret)>
```

The agent selector lets the verifier look up one stored hash rather than trying
every credential. The raw secret is generated with `crypto/rand`. Only a salted
Argon2id hash is stored, using parameters embedded in the hash, and verification
uses a constant-time comparison.

Operational properties:

- Tokens are static until rotated or the agent is removed.
- There is no self-service token issuance or expiry policy.
- Removing or rotating an agent requires updating the config and restarting
  Outpost.
- A malformed or unrecognized token receives the same generic rejection.
- When `agents` is empty, `/mcp` is deliberately unauthenticated. Do not expose
  that configuration beyond a trusted local interface.

## Secret storage

Upstream credentials may use `${VAR}` references in `command`, `args`, `dir`,
`url`, environment values, headers, `logging.file`, `logging.audit_file`,
`security.prompt_injection.model_dir`, `security.ocr.command` and
`security.ocr.languages`. Expansion happens in memory at runtime. The CLI saves
the original references, not the expanded values, and writes the config with
mode `0600`. The config parent directory is created with mode `0700` when
Outpost saves a new file.

The config still contains:

- Argon2id hashes of agent tokens
- any literal upstream credentials you chose to write inline
- paths and commands that may reveal local infrastructure

Treat it as a secret-bearing file. The `${VAR}` mechanism protects against
accidentally persisting expanded secrets through CLI edits; it does not protect
against a process or user that can read the config or its environment.

## Endpoint exposure

| Endpoint | Authentication | Contents |
| --- | --- | --- |
| `/mcp` | Bearer token if agents are configured | Agent tool/prompt/resource traffic |
| `/health` | None | Status, server names, feature counts, errors, restarts, security health |
| `/metrics` | None | Request, upstream and security counters/latency |
| `/events` | None | Live tool-call, registry and security events |

The unauthenticated endpoints can disclose server names, tool names, error
strings and activity timing. If Outpost is reachable from an untrusted network,
put all paths behind a reverse proxy and restrict `/health`, `/metrics` and
`/events` at minimum. The MCP endpoint still requires its bearer token unless
`agents` is empty.

Outpost does not provide TLS, mTLS, custom CA configuration or HTTP/2
termination. Terminate TLS at a reverse proxy or keep the listener on loopback.

## What is audited

The audit interceptor writes JSONL records for each forwarded or built-in
request/response. Records include identity, server, method, tool name, direction,
duration, outcome, protocol version and session ID. They intentionally exclude
full arguments, prompt text, resource contents and model/tool output. Security
records add only the metadata and hashes described above.

Consequences:

- The audit trail is useful for knowing **who called what and whether it
  worked**, and for correlating a security finding with a request.
- It is not a full content capture system for incident reconstruction.
- Error strings are scanned before being written, but protect the audit file
  accordingly (`0600` by default).
- Upstream stderr can be logged at debug level; avoid putting secrets in child
  diagnostics.

There is no built-in rotation. Apply file-size and retention controls
externally.

## Remaining risks and non-goals

- **Single-turn classification.** The detector examines one piece of text at a
  time. It does not track taint across turns, correlate multiple messages, or
  understand a long multi-step attack. Multi-turn semantic detection is
  deliberately deferred.
- **Probabilistic model.** No classifier is perfect. A false negative can pass
  malicious text; a false positive can block legitimate content. Outpost does
  not tune or benchmark the model in this version.
- **Chunk boundaries.** Long text is split with overlap, but an attack crafted
  across a chunk boundary can still be missed.
- **OCR is not universal.** Images without readable text, adversarial images,
  audio, video and arbitrary binary formats are not inspected. Unsupported
  binary content is blocked, which may reject legitimate use cases.
- **Local detector trust.** The detector worker and model artifacts are trusted
  components with access to inspected text. Compromise of the worker binary,
  ONNX Runtime or the model supply chain is outside Outpost's enforcement
  boundary.
- **No authorization policy.** Every authenticated agent can use every exposed
  upstream tool, prompt and resource. There is no per-agent capability policy,
  rate limit, request-size limit or sandbox.
- **Stdio upstreams** run as ordinary child processes of Outpost with Outpost's
  user privileges, working directory and environment.
- **HTTP upstreams** use Outpost's configured client and headers; there is no
  per-upstream TLS policy or client certificate setting.
- **Operator endpoints are unauthenticated** and may reveal metadata. Protect
  them at the network layer.

Use OS-level containment for Outpost and its children, restrict which upstreams
are configured, and do not treat Outpost as a boundary between mutually
distrusting agents in this version.

## Deployment checklist

1. Build the detector worker (`make detector`) and install the pinned model
   artifacts (`outpost models pull`).
2. Start Outpost; confirm it logs `prompt-injection security enabled` and
   `/health` reports `security.prompt_injection.status: ok`.
3. Bind HTTP to loopback, or put it behind a TLS reverse proxy.
4. Configure at least one agent before exposing `/mcp` beyond localhost.
5. Protect `/health`, `/metrics` and `/events` at the proxy if their metadata is
   sensitive.
6. Keep the config file mode `0600` and reference secrets with `${VAR}` where
   practical.
7. Run Outpost and its stdio children as a dedicated, least-privilege user.
8. Install Tesseract only if image content is expected; otherwise leave OCR
   disabled and accept that images are blocked.
9. Keep the audit trail on a protected filesystem and rotate it externally.
10. Review upstream instructions, tool descriptions and resource content before
    granting an agent access. Detection supplements, but does not replace,
    upstream selection and OS containment.
11. Rotate or remove agent tokens through the CLI and restart Outpost after a
    suspected leak.
12. Update the Go MCP SDK, the ONNX Runtime dependency, the worker and the
    model revision deliberately; behavior and detection quality change with
    them.
