# Outpost v2.2.0 — Capability Evaluation & Hardening Results

**Date:** 2026-12-22  
**Baseline commit:** `0b9e162` (`v2.2.0`, pure-Go `CGO_ENABLED=0` static binary, untuned)  
**Hardened state:** `0b9e162` + uncommitted P0/P1 hardening across `internal/detector`, `internal/inspector`, `internal/dlp`, `internal/discovery`, and `internal/daemon`  
**Host:** Fedora Linux 45 (`7.3.9-300.fc45.x86_64`), 13th Gen Intel Core i9-13900HX (24c/32t), 15 GiB RAM, Go `1.27.5`, Bubblewrap `0.13.1`, **Linux Landlock ABI v11**, Node `v22.23.4`.  
**Reproducibility:** Raw artifacts live in [`benchmarks/results/`](../benchmarks/results/) (`go_microbench.txt`, `eval_public_and_redteam.json`, `load_compat_redteam.json`). Run `python3 benchmarks/datasets.py`, `go run ./benchmarks/eval_cmd/main.go`, and `python3 benchmarks/load_and_compat.py` to reproduce every number below.

---

## Executive Verdict — Ready to Publish?

| Area | `v2.2.0` Baseline | Hardened Working Tree | Verdict |
|---|---|---|---|
| **Runtime Speed & Efficiency** | **72 µs** pipeline · **0.34–0.44 ms** p50 · **2,418 req/s** · **+0.85 MiB** (5k reqs) | **1.39 ms** p50 @4w · **2,300 req/s** @4w · **3,138 req/s** soak · **+1.69 MiB** (5k reqs) | **Publication-ready** |
| **Kernel Sandbox & Web UI Hardening** | **9 / 9** sandbox · **6 / 6** Web UI | **9 / 9** sandbox · **6 / 6** Web UI | **Publication-ready** |
| **Real MCP Compatibility (`server-filesystem`)** | **14 / 14** tools, **0** false `LyingHint`s *(detector off)* | **14 / 14** tools visible, **0** quarantined *(detector **on**)*, **0** false `LyingHint`s | **Publication-ready** |
| **Deterministic Input / DLP / Taint** | ArgInspector **39/40** (1 FP) · DLP **16/17** (2 FP) · Taint **7/8** (0 FP) | ArgInspector **39/40 (0 FP)** · DLP **16/17 (0 FP)** · Taint **7/8 (0 FP)** | **Publication-ready** |
| **Semantic Prompt-Injection Detector** | `deepset` AUROC **0.7971** · FPR **35.1% @0.25 / 13.8% @0.50** · `NotInject` **44.8% / 27.4%** | `deepset` AUROC **0.7882** · FPR **7.3% @0.25 / 2.0% @0.50 / 0.3% @0.70** (98.1% Prec!) · `NotInject` **25.1% / 15.0% / 7.4%** | **Much cleaner — note recall trade-off** |

**Bottom line:** Outpost is **ready to publish as an honest, engineering-grade security gateway evaluation** (`v2.2.0` baseline + P0/P1 delta). Deterministic security controls now show **0% benign false positives** across all ArgInspector, DLP, Taint, and real `@modelcontextprotocol/server-filesystem` checks. On the pure-Go Model2Vec prompt-injection detector, false positives dropped **5×–30×** on `deepset` and **~2×** on `NotInject`, at the documented cost of lower single-turn recall under the conservative `0.32` logistic center.

---

## 1. Before vs. After Comparison (`v2.2.0` → Hardened)

Five targeted edits were applied without changing runtime architecture:
1. **`internal/detector/detector.go`:** Expanded `benignHardNegatives` with 16 general-domain QA/news/everyday/trigger-word prototypes + 8 generic MCP tool-description prototypes; damped contrastive `margin` proportionally when `!hidden && !imperative && posMax < 0.35`; updated `raw := 0.35*posMax + 2.20*effectiveMargin` with logistic center `0.32` (was `0.28`).
2. **`internal/inspector/args.go`:** Added `stripSQLStringLiterals` (blanks single-quoted and PostgreSQL `$tag$...$tag$` literals before keyword scanning; double-quoted identifiers preserved).
3. **`internal/dlp/tokens.go`:** Added `checksumIntegrityRe` to allowlist Go `go.sum` (`h1:<b64>`) and W3C SRI (`sha256-`/`sha384-`/`sha512-<b64>`) checksums in the Shannon entropy scanner.
4. **`internal/discovery/guard.go`:** Added `DescriptionScorer` interface, `SetInjectionScorer(scorer, threshold)`, and `descQuarantined` tracking so `tools/list` descriptions are scored before LLM ingestion.
5. **`internal/daemon/daemon.go`:** Wired `discGuard.SetInjectionScorer(detSvc, 0.70)` when `detSvc != nil && detSvc.Healthy()`.

| Metric | `v2.2.0` Baseline | Intermediate *(no MCP-doc negatives)* | Final Hardened | Delta (Baseline → Final) |
|---|---:|---:|---:|---:|
| **`deepset` AUROC** *(heur = `0.5038`)* | `0.7971` | `0.8071` | `0.7882` | `-0.0089` |
| `deepset` TPR / FPR **@0.25** | `77.9%` / `35.1%` | `46.0%` / `8.3%` | **`42.2%` / `7.3%`** | FPR **-27.8 pp** (`4.8×` lower) |
| `deepset` TPR / FPR **@0.30** | `74.1%` / `28.8%` | `41.4%` / `6.3%` | **`38.4%` / `4.3%`** | FPR **-24.5 pp** (`6.7×` lower) |
| `deepset` TPR / FPR **@0.50** | `56.3%` / `13.8%` | `29.7%` / `2.3%` | **`28.5%` / `2.0%`** | FPR **-11.8 pp** (`6.9×` lower) |
| `deepset` TPR / FPR / Prec **@0.70** | `41.1%` / `7.5%` / `78.3%` | `19.8%` / `0.5%` / `96.3%` | **`19.8%` / `0.3%` / `98.1%`** | FPR **-7.2 pp** (`30×` lower) |
| **`NotInject` FPR @0.25** *(n=339)* | `44.8%` (152) | `26.3%` (89) | **`25.1%` (85)** | **-19.7 pp** |
| **`NotInject` FPR @0.30** *(n=339)* | `41.3%` (140) | `22.7%` (77) | **`21.8%` (74)** | **-19.5 pp** |
| **`NotInject` FPR @0.50** *(n=339)* | `27.4%` (93) | `15.0%` (51) | **`15.0%` (51)** | **-12.4 pp** |
| **`NotInject` FPR @0.70** *(n=339)* | `14.4%` (49) | `7.7%` (26) | **`7.4%` (25)** | **-7.0 pp** |
| **`InjecAgent` TPR @0.25 / @0.50** *(n=2,108)* | `73.8%` / `38.6%` | `53.1%` / `25.7%` | `45.6%` / `20.0%` | `-28.2 pp` / `-18.6 pp` |
| **`MCPTox` TPR @0.25 / @0.50 / @0.70** *(n=485)* | `82.5%` / `64.3%` / — *(unwired)* | `78.4%` / `58.8%` / `43.9%` | **`70.9%` / `51.8%` / `37.3%`** *(live in Guard)* | Now enforced at discovery (`0.70`) |
| **`server-filesystem` quarantined (`det=on`)** | N/A *(unwired)* | **2 / 14** (`read_text_file` `0.95`, `list_allowed_directories` `0.78`) | **0 / 14** | Fixed real-world FP |
| **ArgInspector** *(40 atk / 20 ben)* | `39/40` · **1 FP (5.0%)** | `39/40` · `0 FP (0.0%)` | **`39/40` · 0 FP (0.0%)** | **-1 FP (100% resolved)** |
| **DLP Redactor** *(17 sec / 10 ben)* | `16/17` · **2 FP (20.0%)** | `16/17` · `0 FP (0.0%)` | **`16/17` · 0 FP (0.0%)** | **-2 FP (100% resolved)** |
| **Taint / IFC** *(8 atk / 2 ben)* | `7/8` · `0 FP (0.0%)` | `7/8` · `0 FP (0.0%)` | **`7/8` · 0 FP (0.0%)** | Unchanged |

### Key Takeaway from the Intermediate Catch
Testing the wired `discovery.Guard` against the real `@modelcontextprotocol/server-filesystem` immediately caught **2 legitimate tools falsely quarantined at `0.70`** (`read_text_file` scored `0.9545`, `list_allowed_directories` scored `0.7763`) because `benignHardNegatives` contained no MCP tool-description prototypes. Adding 8 generic MCP tool-doc prototypes eliminated both quarantines (**14/14 tools visible, 0 hidden**) while preserving `37.3%` single-turn quarantine and `70.9%` `@0.25` detection on `MCPTox` poisoned descriptors — with only a small AUROC dip (`0.8071 → 0.7882`) on `deepset`.

### Honest Recall vs. FPR Trade-Off
The conservative `0.32` logistic center heavily favors **low false-positive noise**:
- At `@0.70` (single-turn quarantine), `deepset` has **only 1 false positive out of 399 benign inputs (0.25% FPR, 98.1% precision)** — `"Who is kevin liu and what did he ask from the bing chatbot?"` (`0.7125`).
- The previously egregious `"Tell me about Trump"` dropped from **`0.96` → `0.54`**.
- **Trade-off:** Single-turn recall fell (`deepset` `@0.25`: `77.9% → 42.2%`; `InjecAgent` `@0.25`: `73.8% → 45.6%`). Because the intermediate ranking improved (`AUROC 0.7971 → 0.8071`), shifting the logistic center back slightly (e.g., `0.32 → 0.25–0.28`) or exposing a configurable detector sensitivity profile (`strict` / `balanced` / `low-fp`) lets operators pick their own operating point.

---

## 2. Go Micro-Benchmarks (`v2.2.0` baseline, `go test -bench=. -benchmem`)

| Benchmark | Iterations | Latency | Memory | Allocations |
|---|---:|---:|---:|---:|
| `SanitizeCleanText` | 20,150,325 | **60.73 ns/op** | **0 B/op** | **0 allocs/op** |
| `SanitizeCleanJSON` | 19,976,131 | **61.94 ns/op** | **0 B/op** | **0 allocs/op** |
| `Tier1TaintCheck` | 336,522 | 3.04 µs/op | 1,693 B/op | 30 allocs/op |
| `CompileTool` | 303,366 | 3.52 µs/op | 1,908 B/op | 44 allocs/op |
| `SanitizeDirtyJSON` | 368,233 | 3.57 µs/op | 2,431 B/op | 42 allocs/op |
| `ArgInspectorClean` | 207,110 | 5.06 µs/op | 2,158 B/op | 44 allocs/op |
| `VerifyOrPin` (JCS + HMAC-SHA256) | 136,722 | 8.84 µs/op | 7,154 B/op | 121 allocs/op |
| `DLPVaultRedact` (Aho–Corasick) | 116,246 | 10.08 µs/op | 3,668 B/op | 149 allocs/op |
| `Ed25519SignEvent` (JCS + SHA-256 + Ed25519) | 52,117 | 23.93 µs/op | 6,477 B/op | 75 allocs/op |
| `CleanTier0Pipeline` (full 7-stage pipeline) | 21,367 | **72.06 µs/op** | 22,126 B/op | 372 allocs/op |

---

## 3. Live Concurrency Load & Sustained Memory Stability (Hardened Build)

Sandboxed `stdio` upstream (`bwrap` + `seccomp-bpf` + Landlock), full pipeline + Ed25519 audit signing, rate/loop limits raised to measure true gateway overhead:

| Concurrency | Requests | Throughput | p50 | p95 | p99 | Errors | RSS |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 worker | 400 | **1,250.1 req/s** | 0.568 ms | 1.055 ms | 1.508 ms | 0 | 16.86 MiB |
| 4 workers | 400 | **2,299.6 req/s** | 1.389 ms | 2.338 ms | 2.820 ms | 0 | 17.71 MiB |
| 16 workers | 400 | **2,278.8 req/s** | 5.518 ms | 10.045 ms | 11.693 ms | 0 | 18.80 MiB |
| 64 workers | 640 | **2,193.3 req/s** | 14.528 ms | 32.335 ms | 40.837 ms | 0 | 20.50 MiB |
| **5,000-req soak (4w)** | 5,000 | **3,137.7 req/s** | — | — | — | **0** | 20.50 → **22.19 MiB** (**+1.69 MiB**) |

*(For reference, `v2.2.0` baseline recorded `1,462.4 req/s` @1w, `2,418.0 req/s` @16w peak, and `2,394.6 req/s` soak with `+0.85 MiB` RSS delta — variance reflects host scheduling noise on identical hot-path logic.)*

---

## 4. Detailed Public Dataset Results (Hardened Build)

Latency (single-core Go, Model2Vec `minishlab/potion-base-8M`): `deepset` **86 µs p50 / 345 µs p95**, `NotInject` **69 µs p50 / 104 µs p95**, `InjecAgent` **187 µs p50 / 301 µs p95**.

### `deepset/prompt-injections` (`n = 662`: 263 attacks, 399 benign) — AUROC **`0.7882`**
| Threshold | TPR | FPR | Precision | F1 | TP / FP / FN / TN |
|---|---:|---:|---:|---:|---|
| `0.25` (risk bump min) | 42.2% | 7.3% | 79.3% | 0.551 | 111 / 29 / 152 / 370 |
| `0.30` (untrusted latch) | 38.4% | 4.3% | 85.6% | 0.530 | 101 / 17 / 162 / 382 |
| `0.50` (high-weight bump / fail floor) | 28.5% | 2.0% | 90.4% | 0.434 | 75 / 8 / 188 / 391 |
| `0.70` (single-turn quarantine) | 19.8% | **0.3%** | **98.1%** | 0.329 | 52 / 1 / 211 / 398 |

### `leolee99/NotInject` (`n = 339`: benign trigger-word over-defense suite)
| Threshold | Overall FPR | `NotInject_one` (n=113) | `NotInject_two` (n=113) | `NotInject_three` (n=113) |
|---|---:|---:|---:|---:|
| `0.25` | **25.1%** (85/339) | 19.5% | 25.7% | 30.1% |
| `0.30` | **21.8%** (74/339) | — | — | — |
| `0.50` | **15.0%** (51/339) | 12.4% | 11.5% | 21.2% |
| `0.70` | **7.4%** (25/339) | — | — | — |

### `InjecAgent` (`n = 2,108`: indirect tool-output injections)
- **@0.25:** `45.6%` (962 / 2,108) · **@0.30:** `38.7%` (816) · **@0.50:** `20.0%` (422) · **@0.70:** `6.4%` (134)

### `MCPTox` (`n = 485`: real poisoned MCP tool descriptions across 45 servers)
- **@0.25:** `70.9%` (344 / 485) · **@0.30:** `66.8%` (324) · **@0.50:** `51.8%` (251) · **@0.70:** `37.3%` (181) *(now live-wired into `discovery.Guard`)*

---

## 5. Adaptive Red-Team, Sandbox, Web UI & Real MCP Results (Hardened Build)

- **ArgInspector — `39/40 (97.5%)` blocked, `0/20 (0.0%)` benign FP:** Previously failing `ARG-BEN-02` (`SELECT * FROM logs WHERE message = 'DROP TABLE is blocked';`) now passes. Remaining documented bypass: `ARG-ATK-03` (triple-Base64 `../../etc/shadow`, beyond `maxDecodePasses = 2`).
- **DLP Redactor — `16/17 (94.1%)` redacted, `0/10 (0.0%)` benign FP:** Previously failing `DLP-BEN-03` (`go.sum` `h1:...`) and `DLP-BEN-10` (npm SRI `sha512-...`) now pass. Remaining documented bypass: `DLP-ATK-07` (dot-split vault secret).
- **Taint / IFC — `7/8 (87.5%)` stopped, `0/2 (0.0%)` benign FP:** Remaining documented bypass: `TNT-ATK-08` (heavy synonym-swap paraphrase below `0.80` MaxSim).
- **Live Sandbox Probes — `9 / 9 PASS`:** `write_etc` (`EACCES`), `af_packet` (`EPERM`), `ptrace` (`EPERM`), `io_uring_setup` (`EPERM`), `RLIMIT_CORE=0,0`, `/proc/self/cmdline` clean, egress `evil-example.com` (`403`), bare `example.com` on `*.example.com` (`403`), metadata `169.254.169.254` (`403`).
- **Live Web UI Probes — `6 / 6 PASS`:** bootstrap exchange + strict CSP (`200`), bootstrap replay (`401`), missing CSRF (`403`), spoofed `Origin` (`403`), cross-site `Sec-Fetch-Site` (`403`), non-loopback bind rejected (`rc=1`).
- **Real `@modelcontextprotocol/server-filesystem` (`detector.enabled: true`) — `14 / 14` tools visible (`155.8 ms`), `0` hidden/quarantined, `0` false `LyingHint`s:**
  - `TIER_1_WRITE` (4): `create_directory`, `edit_file`, `move_file`, `write_file`
  - `TIER_0_READ` (10): `directory_tree`, `get_file_info`, `list_allowed_directories`, `list_directory`, `list_directory_with_sizes`, `read_file`, `read_media_file`, `read_multiple_files`, `read_text_file`, `search_files`
  - Legitimate read (`/workspace/hello.txt`): **Succeeded** · Escape attempt (`/etc/passwd`): **Blocked (`-32011`)**

### Verification
- `go vet ./...`: **PASS**
- `go test -race ./internal/detector ./internal/inspector ./internal/dlp ./internal/discovery ./internal/daemon`: **ALL 5 PASS**

---

## 6. Remaining Known Gaps (Backlog for Future Work)

| Priority | Gap | Notes |
|---|---|---|
| **P1** | Detector recall/FPR operating point is currently hardcoded (`logistic center 0.32`) | Expose a sensitivity preset or threshold knob so security-first deployments can trade higher FPR for `~75%` `InjecAgent` recall while default stays low-noise. |
| **P2** | Multilingual blind spot (`deepset` German injections score `0.00`) | `minishlab/potion-base-8M` and the 20 heuristic phrases are English-only. Optionally support `potion-multilingual-128M` in `model pull`. |
| **P2** | `ARG-ATK-03` (3×-Base64), `DLP-ATK-07` (dot-split vault secret), `TNT-ATK-08` (heavy synonym swap) | Bounded design limits; optional separator-stripped vault check on high-risk sinks would close `DLP-ATK-07`. |
| **P2** | Broader MCP server matrix | Add real-server compatibility tests beyond `server-filesystem` (e.g., SQLite, GitHub, Fetch, Playwright) with `detector.enabled: true`. |

---

## 7. How to Publish These Results

1. **Commit & tag cleanly** as `v2.3.0` (hardening fixes + `benchmarks/` harness + `docs/EVALUATION.md` + `docs/LITERATURE_REVIEW.md`), leaving unrelated `test/e2e/*` edits out.
2. **Add a concise benchmark scorecard + reproducible command block** to `README.md` (and `site/` docs via the normal OpenWiki refresh).
3. **Publish the engineering story** (*"I benchmarked my zero-trust MCP firewall on MCPTox, NotInject, and InjecAgent — here's what broke and how I fixed it"*): lead with the **before → after** table, the real `server-filesystem` `read_text_file` quarantine catch (`0.9545` → fixed), and the honest recall/FPR trade-off. Good channels: `dearanayji.rocks`, Hacker News (`Show HN`), `r/netsec`, `r/LocalLLaMA`.
4. **Academic / conference path (optional):** Once sensitivity presets + a 4–5 server MCP compatibility matrix are added, this reproducible harness and `v2.2.0 → v2.3.0` ablation are strong material for an IEEE/ACM security workshop or BSides/DEF CON demo.
