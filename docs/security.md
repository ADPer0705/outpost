# Security

Outpost `0.0.1` is a bridge. It has authentication and a request-audit seam, but
it does **not** implement authorization policy, sandboxing or prompt-injection
defense. Deploy it only for agents and upstreams you already trust, unless you
add controls around it.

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
      ├── stdio child       full command execution as that user
      └── HTTP upstream     headers and URLs from config
```

- The **agent** is authenticated only when at least one agent is configured and
  it connects over HTTP with a valid bearer token.
- The **operator** controls the config file and therefore every upstream
  command, URL, environment variable and header.
- The **upstream** is trusted to return MCP content. Outpost forwards that
  content to the agent with names/URIs adjusted.
- Stdio mode has no token authentication. The local process that launched
  Outpost and everything it can read is inside the trust boundary.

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
`url`, environment values, headers, `logging.file` and `logging.audit_file`.
Expansion happens in memory at runtime. The CLI saves the original references,
not the expanded values, and writes the config with mode `0600`. The config
parent directory is created with mode `0700` when Outpost saves a new file.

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
| `/health` | None | Status, server names, feature counts, errors, restarts |
| `/metrics` | None | Request counts/latency and upstream up/down |
| `/events` | None | Live tool-call and registry events |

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
full arguments, prompt text, resource contents and model/tool output.

Consequences:

- The audit trail is useful for knowing **who called what and whether it
  worked**.
- It is not a full content capture system for incident reconstruction.
- Error strings may still include upstream-provided text, so protect the audit
  file accordingly (`0600` by default).
- Upstream stderr can be logged at debug level; avoid putting secrets in child
  diagnostics.

There is no built-in rotation. Apply file-size and retention controls
externally.

## No policy or sandbox in this version

`0.0.1` includes an interceptor interface, but only the audit interceptor is
implemented. Specifically:

- Every authenticated agent can call every exposed tool, prompt and resource.
- There is no per-agent allow/deny list or capability scoping.
- Stdio upstreams run as ordinary child processes of Outpost, with Outpost's
  user privileges, working directory and environment. There is no Landlock,
  container, seccomp or filesystem sandbox.
- HTTP upstreams are called with Outpost's default HTTP client plus configured
  headers; there is no per-upstream TLS policy or client certificate setting.
- Tool output is forwarded as-is. Outpost does not detect prompt injection,
  tool poisoning, malicious resource content or multi-turn manipulation.
- There is no rate limiting, request-size limit, or content filter in the proxy
  layer.

Use OS-level containment for the Outpost process and its children, and restrict
which upstreams are configured. Do not treat Outpost as a security boundary
between mutually distrusting agents in this version.

## Deployment checklist

1. Bind HTTP to loopback, or put it behind a TLS reverse proxy.
2. Configure at least one agent before exposing `/mcp` beyond localhost.
3. Protect `/health`, `/metrics` and `/events` at the proxy if their metadata is
   sensitive.
4. Keep the config file mode `0600` and reference secrets with `${VAR}` where
   practical.
5. Run Outpost and its stdio children as a dedicated, least-privilege user.
6. Keep the audit trail on a protected filesystem and rotate it externally.
7. Review upstream instructions, tool descriptions and resource content before
   granting an agent access; Outpost forwards them without moderation.
8. Rotate or remove agent tokens through the CLI and restart Outpost after a
   suspected leak.
9. Update the Go MCP SDK dependency deliberately; protocol behavior and
   security-relevant defaults come from it.
