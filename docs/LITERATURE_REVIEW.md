# Outpost — Engineering Literature Review & Competitive Landscape

This document summarizes the threat research, benchmarks, defense architectures, and real open-source MCP security peers that shaped **Outpost v2.2.0**. It is written from a systems-engineering perspective: what attacks actually break MCP deployments today, which mechanisms work in practice, and where Outpost competes or deliberately makes trade-offs.

---

## 1. Why MCP Security Is Different from Traditional API Security

Traditional reverse proxies (Nginx, Envoy, Kong) assume callers issue intentional, authenticated requests and upstreams return passive data. The **Model Context Protocol (MCP)** breaks both assumptions:

1. **Shared token stream:** System prompts, tool descriptions, and external tool responses share one context window. Prompt-only rules cannot enforce privilege boundaries against indirect prompt injection.
2. **Mutable discovery metadata:** Tool names, descriptions, and schemas are loaded directly into the model context and can change between sessions ("rug pulls") or contradict declared advisory annotations (`readOnlyHint`, `destructiveHint`).
3. **Host-privilege local subprocesses:** Local `stdio` MCP servers run directly as the host user, inheriting filesystem, network, and environment access.
4. **Cross-turn data exfiltration:** An agent can read private data on turn 1, ingest attacker text on turn 2, and invoke an outbound tool on turn 3 — what Simon Willison calls the **Lethal Trifecta**.

---

## 2. Threat Taxonomies & Public Benchmarks

| Work | Year | Scope & Empirical Findings | What Outpost Takes From It |
|---|---|---|---|
| **Greshake et al.** — *Indirect Prompt Injection* (ACM AISec) | 2023 | Showed real-world LLM apps can be hijacked through untrusted retrieved data rather than user prompts. | Enforce deterministic policy and IFC *outside* the LLM. |
| **Song et al.** — *Beyond the Protocol* (`arXiv:2506.02040`) | 2025 | Defined 4 MCP attack classes: **Tool Poisoning**, **Puppet Attacks**, **Rug Pulls**, and **Malicious External Resources**. | Discovery sanitization, TOFU pinning, and per-upstream isolation. |
| **Wang et al.** — *MCPTox* (`arXiv:2508.14925`) | 2025 | 45 real MCP servers, 353 tools, 1,300+ TPA cases. Capable reasoning models suffered up to **72.8% ASR** on tool poisoning. | Direct evaluation corpus for Outpost's tool-descriptor defenses (see `EVALUATION.md`). |
| **Yang et al.** — *MCPSecBench* (`arXiv:2508.13220`) | 2025 | 17 attack types across 4 surfaces. **>85%** of attacks compromised at least one major host; native protections worked **<30%** of the time. | Confirms host-only guardrails are insufficient; covers DNS rebinding, rogue RPCs, and MITM. |
| **Willison** — *The Lethal Trifecta* | 2025 | Formalized the lethal combination of private data + untrusted input + external communication (echoed by Meta's *Rule of Two*). | Implemented directly as Outpost's monotonic session FSM + HITL suspension gate. |
| **OWASP Top 10 for LLM Apps** | 2025 | Highlights Prompt Injection (LLM01), Sensitive Info Disclosure (LLM02), Supply Chain (LLM03), Excessive Agency (LLM06). | Maps 1:1 to Outpost's detector, DLP, TOFU, and `max_tier` policy controls. |
| **InjecAgent / BIPIA / NotInject** | 2024 | Tool-output indirect injections (`InjecAgent`), RAG/doc injections (`BIPIA`), and **over-defense** benign trigger tests (`NotInject`). | Used in `EVALUATION.md` to quantify both TPR and false-positive over-defense. |

---

## 3. Academic Defense Architectures & Primitives

| System / Primitive | Core Idea | Trade-Off vs. Drop-In Gateway | Outpost Adoption |
|---|---|---|---|
| **ETDI** (Bhatt et al., `arXiv:2506.01333`) | OAuth-enhanced, versioned, signed tool definitions + policy access control. | Requires upstream server adoption; lacks OS sandboxing, byte DLP, and cross-turn taint. | Outpost enforces transparent proxy-side **RFC 8785 JCS + HMAC-SHA256 TOFU** without server changes. |
| **CaMeL** (Debenedetti et al., `arXiv:2503.18813`) | Dual-LLM separation (Privileged + Quarantined) + capability-tracked interpreter. | Requires rewriting the host agent planner itself. | Inspired strict separation between deterministic Go policy and untrusted tool data. |
| **FIDES** (Costa et al., `arXiv:2505.23643`) | Dual-axis Information-Flow Control (confidentiality × integrity) in agent planners. | Strongest guarantees require planner primitives; no OS sandbox or forensic audit. | Adapted into Outpost's `Trust × Sensitivity` lattice, taint store, and Lethal Trifecta FSM. |
| **Model2Vec** (Tulkens & van Dongen, 2024) | Distilled static token embeddings (`potion-base-8M`, 256-dim, ~29 MiB). | Trades deep contextual attention for tiny footprint and microsecond speed. | Re-implemented in **pure Go** (custom SafeTensors + WordPiece, zero CGO/ONNX). |
| **Winnowing** (Schleimer et al., SIGMOD 2003) | Local rolling-hash document fingerprinting (`w = 4`). | Exact substring/shingle sensitivity; misses heavy synonym paraphrasing. | Tier-1 cross-turn taint containment alongside Tier-2 Asymmetric MaxSim. |
| **Aho–Corasick** (1975) | Linear-time multi-pattern automaton. | Exact match only (needs encoding expansion). | Indexes vault secrets across plain, 4× Base64, URL, and hex forms in single pass. |
| **NIST SP 800-207** (2020) | Zero Trust Architecture (PEP/PDP, no implicit locality trust). | Architectural framework, not an MCP binary. | Loopback-hardened ingress, fail-closed policy, per-call verification, signed audit. |

---

## 4. Open-Source MCP Security Peers (Honest Comparison)

| Project | Form Factor | Core Strengths | Where Outpost Differs | Where Peer Is Stronger |
|---|---|---|---|---|
| **Docker MCP Gateway** | Container / Compose proxy | Strong container isolation, OCI image signing, catalog ergonomics, secret scanning. | Single static binary (**no Docker daemon needed**); adds RFC 8785 TOFU, multi-encoding ArgInspector, Model2Vec + taint IFC, HITL+TOTP, Ed25519 audit. | Mature OCI ecosystem, cross-platform Docker Desktop UX, wide pre-packaged catalog. |
| **Lasso `mcp-gateway`** | Python CLI / plugin gateway (MIT) | Extensible plugin framework, Microsoft Presidio NER PII redaction, optional cloud guardrails. | Pure-Go zero-dependency binary (**16 MiB**, <0.5 ms p50); adds Linux kernel sandbox (`bwrap`+`seccomp`+Landlock), TOFU, SQL/SSRF/path inspection, signed audit. | Full **NER-based PII masking** (Presidio) and easier Python guardrail plugins. |
| **Cisco DefenseClaw / Kong Plugin** | Agent hooks & enterprise Kong plugin | Tight coding-agent hook integration + centralized enterprise Kong API gateway inspection. | Self-hosted, air-gap/offline-capable, no external control plane or cloud dependency; kernel-level `stdio` isolation. | Enterprise fleet management, existing Kong deployments, vendor threat feeds. |
| **Invariant / `mcp-scan`** | Static scanner & guardrail tooling | Early pioneer of MCP tool-poisoning detection and descriptor analysis. | Inline runtime mediation + syscall isolation + cross-turn taint + tamper-evident logs. | Rich descriptor-level poisoning heuristics and dedicated static CI scanning UX. |

---

## 5. Key Takeaways for Outpost

1. **Outpost occupies a distinct, real niche:** no peer combines *single-binary zero-CGO deployment + Linux kernel sandboxing without Docker + RFC 8785 TOFU + offline semantic scoring + cross-turn IFC + Ed25519 audit* for unmodified MCP clients and servers.
2. **Where peers beat Outpost today:** NER-based PII redaction (vs regex/entropy/vault DLP), multilingual prompt-injection detection (the default `potion-base-8M` model is English-only; see `EVALUATION.md`), and cross-platform sandboxing beyond Linux. Description-level poisoning scoring is now wired into `discovery.Guard` at `0.70` (`37.3%` single-turn quarantine on `MCPTox`, `0/14` false quarantines on `@modelcontextprotocol/server-filesystem`).
3. **Why empirical evaluation matters:** As `NotInject` demonstrates, aggressive prompt-injection heuristics create painful false positives on benign developer text — see `EVALUATION.md` for Outpost's measured numbers.
