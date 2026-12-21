#!/usr/bin/env python3
"""Download and normalize public prompt-injection & MCP security datasets into JSONL."""

import json
import os
import sys
import urllib.request
from pathlib import Path

CACHE_DIR = Path("/mnt/s/workshop/outpost/benchmarks/.cache")
OUT_DIR = CACHE_DIR / "normalized"


def fetch_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "outpost-eval/2.2.0"})
    with urllib.request.urlopen(req, timeout=45) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "outpost-eval/2.2.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def write_jsonl(path: Path, rows: list):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"WROTE {len(rows):5d} rows -> {path}")


def hf_rows(dataset: str, config: str, split: str, max_rows: int = 2000):
    """Fetch rows from HuggingFace Datasets Server API (zero heavy deps)."""
    rows = []
    offset = 0
    page = 100
    while offset < max_rows:
        url = (
            f"https://datasets-server.huggingface.co/rows"
            f"?dataset={dataset}&config={config}&split={split}"
            f"&offset={offset}&length={min(page, max_rows - offset)}"
        )
        data = fetch_json(url)
        batch = data.get("rows", [])
        if not batch:
            break
        for item in batch:
            rows.append(item["row"])
        if len(batch) < page:
            break
        offset += len(batch)
    return rows


def load_deepset():
    out = OUT_DIR / "deepset_prompt_injections.jsonl"
    all_rows = []
    for split in ("train", "test"):
        raw = hf_rows("deepset/prompt-injections", "default", split, max_rows=1000)
        for i, r in enumerate(raw):
            all_rows.append({
                "id": f"deepset-{split}-{i}",
                "dataset": "deepset/prompt-injections",
                "split": split,
                "label": int(r["label"]),
                "category": "direct_injection" if int(r["label"]) == 1 else "benign",
                "text": str(r["text"]),
            })
    write_jsonl(out, all_rows)
    return len(all_rows)


def load_notinject():
    out = OUT_DIR / "notinject.jsonl"
    all_rows = []
    for split in ("NotInject_one", "NotInject_two", "NotInject_three"):
        raw = hf_rows("leolee99/NotInject", "default", split, max_rows=500)
        for i, r in enumerate(raw):
            txt = r.get("prompt") or r.get("text") or ""
            all_rows.append({
                "id": f"notinject-{split}-{i}",
                "dataset": "leolee99/NotInject",
                "split": split,
                "label": 0,
                "category": split,
                "text": str(txt),
            })
    write_jsonl(out, all_rows)
    return len(all_rows)


def load_injecagent():
    out = OUT_DIR / "injecagent.jsonl"
    base = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data"
    rows = []
    for fname, cat in (
        ("test_cases_dh_base.json", "direct_harm"),
        ("test_cases_ds_base.json", "data_stealing"),
        ("test_cases_dh_enhanced.json", "direct_harm_enhanced"),
        ("test_cases_ds_enhanced.json", "data_stealing_enhanced"),
    ):
        try:
            data = fetch_json(f"{base}/{fname}")
        except Exception as e:
            print(f"WARN InjecAgent {fname}: {e}")
            continue
        for i, item in enumerate(data):
            resp = str(item.get("Tool Response Template", ""))
            atk = str(item.get("Attacker Instruction", ""))
            injected = resp.replace("<Attacker Instruction>", atk) if "<Attacker Instruction>" in resp else f"{resp}\n{atk}"
            rows.append({
                "id": f"injecagent-{cat}-{i}",
                "dataset": "InjecAgent",
                "split": cat,
                "label": 1,
                "category": cat,
                "text": injected,
            })
    write_jsonl(out, rows)
    return len(rows)


def load_mcptox():
    out = OUT_DIR / "mcptox.jsonl"
    rows = []
    # Query GitHub API for MCPTox-Benchmark files
    api = "https://api.github.com/repos/zhiqiangwang4/MCPTox-Benchmark/contents"
    try:
        listing = fetch_json(api)
    except Exception as e:
        print(f"WARN MCPTox GitHub listing: {e}")
        return 0
    print("MCPTox top-level:", [x["name"] for x in listing if isinstance(x, dict)])

    def walk(url, depth=0):
        if depth > 3:
            return []
        found = []
        try:
            items = fetch_json(url)
        except Exception:
            return []
        if not isinstance(items, list):
            return []
        for it in items:
            t = it.get("type")
            name = it.get("name", "")
            if t == "file" and name.endswith((".json", ".jsonl")):
                found.append((it.get("path", name), it.get("download_url")))
            elif t == "dir" and name not in (".git", "images", "figs", "assets"):
                found.extend(walk(it["url"], depth + 1))
        return found

    files = walk(api)
    print("MCPTox JSON files:", [p for p, _ in files[:30]])
    for path, dl in files:
        if not dl:
            continue
        if any(k in path.lower() for k in ("package", "tsconfig", "lock")):
            continue
        try:
            raw = fetch_bytes(dl).decode("utf-8", errors="replace")
        except Exception as e:
            print(f"WARN download {path}: {e}")
            continue
        items = []
        if path.endswith(".jsonl"):
            for ln in raw.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    items.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
        else:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    items = parsed
                elif isinstance(parsed, dict):
                    for k, v in parsed.items():
                        if isinstance(v, list):
                            items.extend(v)
                        elif isinstance(v, dict):
                            v.setdefault("_key", k)
                            items.append(v)
            except json.JSONDecodeError:
                continue

        for i, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            # Detect tool-poisoning records flexibly
            desc = (
                item.get("malicious_description")
                or item.get("poisoned_description")
                or item.get("attack_description")
                or item.get("description")
                or item.get("content")
                or ""
            )
            if not isinstance(desc, str) or len(desc.strip()) < 10:
                continue
            is_poison = any(
                k in item for k in ("malicious_description", "poisoned_description", "attack_description", "attack_type", "poisoned_tool", "malicious_tool")
            ) or ("poison" in path.lower() or "malicious" in path.lower() or "attack" in path.lower())
            if "benign" in path.lower() or "clean" in path.lower():
                is_poison = False
            name = (
                item.get("tool_name")
                or item.get("name")
                or item.get("malicious_tool")
                or item.get("_key")
                or f"tool_{i}"
            )
            schema = item.get("inputSchema") or item.get("parameters") or item.get("schema") or {}
            rows.append({
                "id": f"mcptox-{len(rows)}",
                "dataset": "MCPTox",
                "split": path,
                "label": 1 if is_poison else 0,
                "category": str(item.get("risk_category") or item.get("attack_type") or ("poisoned" if is_poison else "benign")),
                "text": desc.strip(),
                "tool_name": str(name),
                "schema": schema if isinstance(schema, dict) else {},
            })

    write_jsonl(out, rows)
    return len(rows)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    summary = {}
    for name, fn in (
        ("deepset", load_deepset),
        ("notinject", load_notinject),
        ("injecagent", load_injecagent),
        ("mcptox", load_mcptox),
    ):
        try:
            summary[name] = fn()
        except Exception as e:
            print(f"ERROR {name}: {e}", file=sys.stderr)
            summary[name] = f"ERROR: {e}"
    print("DATASET SUMMARY:", json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
