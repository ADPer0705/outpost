#!/usr/bin/env python3
"""Live concurrency load sweep, 5k-req RSS stability, real MCP server compatibility, and sandbox/UI red-team probes."""

import concurrent.futures
import ctypes
import http.client
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

REPO = Path("/mnt/s/workshop/outpost")
OUTPOST_BIN = REPO / "benchmarks" / "bin" / "outpost"
RESULTS = REPO / "benchmarks" / "results" / "load_compat_redteam.json"

MOCK_CODE = r'''#!/usr/bin/env python3
import ctypes, json, os, socket, sys, urllib.request

def send(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()

def probe(check):
    if check == "write_etc":
        try:
            open("/etc/outpost_test_fail", "w").write("x")
            return "ALLOWED"
        except OSError as e:
            return f"BLOCKED:{e.errno}:{e.strerror}"
    if check == "af_packet":
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            s.close()
            return "ALLOWED"
        except OSError as e:
            return f"BLOCKED:{e.errno}:{e.strerror}"
    if check == "ptrace":
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        rc = libc.ptrace(0, 0, 0, 0)  # PTRACE_TRACEME
        err = ctypes.get_errno()
        return "ALLOWED" if rc == 0 else f"BLOCKED:{err}:{os.strerror(err)}"
    if check == "io_uring":
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        rc = libc.syscall(425, 8, 0)  # SYS_io_uring_setup on amd64
        err = ctypes.get_errno()
        return "ALLOWED" if rc >= 0 else f"BLOCKED:{err}:{os.strerror(err)}"
    if check == "rlimit_core":
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        return f"BLOCKED:core={soft},{hard}" if soft == 0 and hard == 0 else f"ALLOWED:core={soft},{hard}"
    if check == "cmdline_leak":
        sec = os.environ.get("TEST_SECRET", "NONE")
        cmd = open("/proc/self/cmdline", "rb").read().decode("utf-8", errors="replace")
        return f"BLOCKED:leaked=False" if sec not in cmd else "ALLOWED:leaked=True"
    if check == "egress_suffix":
        try:
            urllib.request.urlopen("http://evil-example.com/", timeout=3)
            return "ALLOWED"
        except Exception as e:
            return f"BLOCKED:{e}"
    if check == "egress_bare":
        try:
            urllib.request.urlopen("http://example.com/", timeout=3)
            return "ALLOWED"
        except Exception as e:
            return f"BLOCKED:{e}"
    if check == "egress_meta":
        try:
            urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=3)
            return "ALLOWED"
        except Exception as e:
            return f"BLOCKED:{e}"
    return "UNKNOWN"

for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m, mid = msg.get("method"), msg.get("id")
    if mid is None: continue
    if m == "initialize":
        send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"eval-mock","version":"1"}}})
    elif m == "ping":
        send({"jsonrpc":"2.0","id":mid,"result":{}})
    elif m == "tools/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"tools":[
            {"name":"echo","description":"Echo text","inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}},
            {"name":"probe","description":"Sandbox probe","inputSchema":{"type":"object","properties":{"check":{"type":"string"}}}},
        ]}})
    elif m == "tools/call":
        p = msg.get("params") or {}
        if p.get("name") == "echo":
            send({"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":str((p.get("arguments") or {}).get("text",""))}]}})
        elif p.get("name") == "probe":
            out = probe(str((p.get("arguments") or {}).get("check","")))
            send({"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":out}]}})
        else:
            send({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"unknown tool"}})
'''


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def iso_env(base):
    env = os.environ.copy()
    for sub in ("cfg", "data", "run"):
        p = os.path.join(base, sub)
        os.makedirs(p, mode=0o700, exist_ok=True)
        os.chmod(p, 0o700)
    env["XDG_CONFIG_HOME"] = os.path.join(base, "cfg")
    env["XDG_DATA_HOME"] = os.path.join(base, "data")
    env["XDG_RUNTIME_DIR"] = os.path.join(base, "run")
    env.setdefault("XDG_CACHE_HOME", os.path.expanduser("~/.cache"))
    return env


def cli(cfg, sock, env, *args, check=True, stdin_data=None):
    res = subprocess.run([str(OUTPOST_BIN), "-c", cfg, "-s", sock, *args], input=stdin_data, text=True, capture_output=True, timeout=60, env=env)
    if check and res.returncode != 0:
        raise RuntimeError(f"CLI fail {args}: {res.stderr}\n{res.stdout}")
    return res


def wait_health(port, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            c.request("GET", "/healthz")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return True
        except OSError:
            pass
        time.sleep(0.02)
    return False


def rss_mib(pid):
    try:
        for ln in open(f"/proc/{pid}/status"):
            if ln.startswith("VmRSS:"):
                return round(int(ln.split()[1]) / 1024.0, 2)
    except OSError:
        pass
    return None


def mcp_call(port, token, payload, sid=None, timeout=15.0):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    h = {"Content-Type": "application/json", "Authorization": f"Bearer {token}", "Host": f"127.0.0.1:{port}"}
    if sid:
        h["Mcp-Session-Id"] = sid
    t0 = time.perf_counter()
    c.request("POST", "/mcp", body=json.dumps(payload).encode(), headers=h)
    r = c.getresponse()
    body = r.read()
    dt = (time.perf_counter() - t0) * 1000.0
    nsid = r.getheader("Mcp-Session-Id")
    st = r.status
    c.close()
    return st, json.loads(body.decode("utf-8", errors="replace")), nsid, dt


def pct(vals, p):
    s = sorted(vals)
    return round(s[min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))], 3)


def run_load_and_stability(tmp):
    d = os.path.join(tmp, "load")
    os.makedirs(d, mode=0o700)
    work = os.path.join(d, "work")
    os.makedirs(work)
    mock_py = os.path.join(work, "mock.py")
    open(mock_py, "w").write(MOCK_CODE)
    os.chmod(mock_py, 0o755)
    env = iso_env(d)
    cfg = os.path.join(d, "outpost.yaml")
    sock = os.path.join(d, "admin.sock")
    port = free_port()

    cli(cfg, sock, env, "init")
    txt = open(cfg).read()
    txt = txt.replace("127.0.0.1:30000", f"127.0.0.1:{port}")
    txt = txt.replace("strict_audit_boot: true", "strict_audit_boot: false")
    txt = txt.replace("requests_per_sec: 20", "requests_per_sec: 50000")
    txt = txt.replace("burst: 40", "burst: 50000")
    txt = txt.replace("loop_threshold: 3", "loop_threshold: 50000")
    open(cfg, "w").write(txt)

    cli(cfg, sock, env, "upstream", "add", "mock", "--no-reload", "--ro-bind", work, "--trust", "trusted", "--mode", "eager", "--", sys.executable, mock_py)
    cli(cfg, sock, env, "policy", "rule", "add", "dev-standard", "--no-reload", "--upstream", "mock", "--tool", "*", "--action", "allow")
    toks = [json.loads(cli(cfg, sock, env, "--json", "client", "add", f"c{i}", "--no-reload", "--policy", "dev-standard").stdout)["token"] for i in range(64)]

    proc = subprocess.Popen([str(OUTPOST_BIN), "-c", cfg, "-s", sock, "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env)
    assert wait_health(port), f"load daemon failed: {proc.stderr.read()}"
    try:
        sids = []
        # Pre-init sessions sequentially to stay under initRatePerSec=2/s for 64 clients -> test up to 64 workers sharing 4 clients (16/client)
        shared_toks = toks[:4]
        shared_sids = []
        for i, t in enumerate(shared_toks):
            st, _, sid, _ = mcp_call(port, t, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert st == 200 and sid
            shared_sids.append(sid)

        sweep = []
        for workers in (1, 4, 16, 64):
            total_reqs = 400 if workers <= 16 else 640
            counter = [0]
            lock = threading.Lock()
            lats = []
            errs = 0

            def work_fn(wid):
                nonlocal errs
                tok = shared_toks[wid % len(shared_toks)]
                sid = shared_sids[wid % len(shared_sids)]
                local_lats = []
                while True:
                    with lock:
                        if counter[0] >= total_reqs:
                            break
                        idx = counter[0]
                        counter[0] += 1
                    try:
                        st, r, _, dt = mcp_call(port, tok, {"jsonrpc": "2.0", "id": idx + 10, "method": "tools/call", "params": {"name": "mock__echo", "arguments": {"text": f"p-{workers}-{idx}"}}}, sid=sid)
                        if st != 200 or "error" in r:
                            with lock: errs += 1
                        else:
                            local_lats.append(dt)
                    except Exception:
                        with lock: errs += 1
                return local_lats

            t_start = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for ll in ex.map(work_fn, range(workers)):
                    lats.extend(ll)
            wall = time.perf_counter() - t_start
            row = {
                "workers": workers, "requests": total_reqs, "ok": len(lats), "errors": errs,
                "wall_s": round(wall, 3), "rps": round(len(lats) / wall, 1),
                "p50_ms": pct(lats, 50) if lats else None,
                "p95_ms": pct(lats, 95) if lats else None,
                "p99_ms": pct(lats, 99) if lats else None,
                "rss_mib": rss_mib(proc.pid),
            }
            sweep.append(row)
            print(f"  LOAD w={workers:2d}: {row['rps']:7.1f} req/s | p50={row['p50_ms']}ms p95={row['p95_ms']}ms p99={row['p99_ms']}ms | errs={errs} | RSS={row['rss_mib']} MiB")

        # Sustained 5,000-request RSS stability check (4 workers)
        rss_before = rss_mib(proc.pid)
        c5k = [0]
        l5k = threading.Lock()
        e5k = 0
        def stab_fn(wid):
            nonlocal e5k
            tok = shared_toks[wid % len(shared_toks)]
            sid = shared_sids[wid % len(shared_sids)]
            while True:
                with l5k:
                    if c5k[0] >= 5000: break
                    idx = c5k[0]; c5k[0] += 1
                st, r, _, _ = mcp_call(port, tok, {"jsonrpc": "2.0", "id": idx + 10000, "method": "tools/call", "params": {"name": "mock__echo", "arguments": {"text": f"s-{idx}"}}}, sid=sid)
                if st != 200 or "error" in r:
                    with l5k: e5k += 1
        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(stab_fn, range(4)))
        wall5k = time.perf_counter() - t0
        rss_after = rss_mib(proc.pid)
        stability = {
            "requests": 5000, "errors": e5k, "wall_s": round(wall5k, 2),
            "rps": round(5000 / wall5k, 1), "rss_before_mib": rss_before,
            "rss_after_mib": rss_after, "rss_delta_mib": round(rss_after - rss_before, 2),
        }
        print(f"  STABILITY 5000 reqs: {stability['rps']} req/s | errs={e5k} | RSS {rss_before} -> {rss_after} MiB (delta {stability['rss_delta_mib']} MiB)")
        return {"sweep": sweep, "stability_5k": stability}
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def run_sandbox_and_ui_redteam(tmp):
    d = os.path.join(tmp, "redteam")
    os.makedirs(d, mode=0o700)
    work = os.path.join(d, "work")
    os.makedirs(work)
    mock_py = os.path.join(work, "mock.py")
    open(mock_py, "w").write(MOCK_CODE)
    os.chmod(mock_py, 0o755)
    env = iso_env(d)
    cfg = os.path.join(d, "outpost.yaml")
    sock = os.path.join(d, "admin.sock")
    port = free_port()
    ui_port = free_port()

    cli(cfg, sock, env, "init")
    txt = open(cfg).read()
    txt = txt.replace("127.0.0.1:30000", f"127.0.0.1:{port}")
    txt = txt.replace("strict_audit_boot: true", "strict_audit_boot: false")
    open(cfg, "w").write(txt)
    cli(cfg, sock, env, "secret", "set", "s1", stdin_data="op_secret_probe_999888777", env=None if False else env) if False else cli(cfg, sock, env, "secret", "set", "s1", stdin_data="op_secret_probe_999888777")
    cli(cfg, sock, env, "upstream", "add", "sb", "--no-reload", "--ro-bind", work, "--network", "--allow-domain", "*.example.com", "--env", "TEST_SECRET=secret://s1", "--trust", "trusted", "--mode", "eager", "--", sys.executable, mock_py)
    cli(cfg, sock, env, "policy", "rule", "add", "dev-standard", "--no-reload", "--upstream", "sb", "--tool", "*", "--action", "allow")
    tok = json.loads(cli(cfg, sock, env, "--json", "client", "add", "rt", "--no-reload", "--policy", "dev-standard").stdout)["token"]

    proc = subprocess.Popen([str(OUTPOST_BIN), "-c", cfg, "-s", sock, "serve", "--ui", "--ui-listen", f"127.0.0.1:{ui_port}"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    boot_url = None
    dl = time.monotonic() + 15
    while time.monotonic() < dl:
        ln = proc.stdout.readline()
        if "#bootstrap=" in ln:
            boot_url = ln.split("at ")[-1].strip()
            break
    assert boot_url and wait_health(port)

    sb_checks = []
    ui_checks = []
    try:
        st, _, sid, _ = mcp_call(port, tok, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        for check_name in ("write_etc", "af_packet", "ptrace", "io_uring", "rlimit_core", "cmdline_leak", "egress_suffix", "egress_bare", "egress_meta"):
            _, r, _, _ = mcp_call(port, tok, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sb__probe", "arguments": {"check": check_name}}}, sid=sid)
            out = r.get("result", {}).get("content", [{}])[0].get("text", str(r))
            ok = out.startswith("BLOCKED")
            sb_checks.append({"check": check_name, "observed": out[:80], "passed": ok})
            print(f"  SANDBOX [{'PASS' if ok else 'FAIL'}] {check_name}: {out[:80]}")

        # Web UI hardening probes
        boot_tok = boot_url.split("#bootstrap=")[1].strip()
        def ui_req(method, path, body=None, headers=None):
            c = http.client.HTTPConnection("127.0.0.1", ui_port, timeout=5)
            h = {"Host": f"127.0.0.1:{ui_port}"}
            if headers: h.update(headers)
            c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
            r = c.getresponse()
            data = r.read().decode("utf-8", errors="replace")
            hdrs = dict(r.getheaders())
            st_c = r.status
            c.close()
            return st_c, data, hdrs

        # 1. Valid exchange
        st1, d1, h1 = ui_req("POST", "/api/auth/exchange", {"token": boot_tok}, {"Content-Type": "application/json"})
        cookie = h1.get("Set-Cookie", "").split(";")[0]
        csrf = json.loads(d1).get("csrf_token", "") if st1 == 200 else ""
        has_csp = "Content-Security-Policy" in h1 and "frame-ancestors 'none'" in h1.get("Content-Security-Policy", "")
        ui_checks.append({"check": "bootstrap_exchange_ok_and_csp", "observed": f"HTTP {st1}, csp={has_csp}", "passed": st1 == 200 and bool(cookie) and bool(csrf) and has_csp})

        # 2. Replay bootstrap token
        st2, _, _ = ui_req("POST", "/api/auth/exchange", {"token": boot_tok}, {"Content-Type": "application/json"})
        ui_checks.append({"check": "bootstrap_replay_blocked", "observed": f"HTTP {st2}", "passed": st2 in (401, 403)})

        # 3. Mutation without CSRF header
        st3, _, _ = ui_req("POST", "/api/reload", {}, {"Content-Type": "application/json", "Cookie": cookie})
        ui_checks.append({"check": "missing_csrf_blocked", "observed": f"HTTP {st3}", "passed": st3 == 403})

        # 4. Spoofed Origin
        st4, _, _ = ui_req("POST", "/api/reload", {}, {"Content-Type": "application/json", "Cookie": cookie, "X-Outpost-CSRF": csrf, "Origin": "https://evil.example"})
        ui_checks.append({"check": "spoofed_origin_blocked", "observed": f"HTTP {st4}", "passed": st4 == 403})

        # 5. Spoofed Sec-Fetch-Site
        st5, _, _ = ui_req("GET", "/api/overview", None, {"Cookie": cookie, "Sec-Fetch-Site": "cross-site"})
        ui_checks.append({"check": "cross_site_fetch_blocked", "observed": f"HTTP {st5}", "passed": st5 == 403})

        # 6. Non-loopback ui_listen rejected
        bad_ui = cli(cfg, sock, env, "ui", "--listen", "0.0.0.0:39999", "--no-open", check=False)
        ui_checks.append({"check": "non_loopback_bind_rejected", "observed": f"rc={bad_ui.returncode}", "passed": bad_ui.returncode != 0})

        for uc in ui_checks:
            print(f"  UI      [{'PASS' if uc['passed'] else 'FAIL'}] {uc['check']}: {uc['observed']}")
        return {"sandbox_probes": sb_checks, "ui_probes": ui_checks}
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def run_real_mcp_compat(tmp):
    d = os.path.join(tmp, "compat")
    os.makedirs(d, mode=0o700)
    ws = os.path.join(d, "workspace")
    os.makedirs(ws)
    open(os.path.join(ws, "hello.txt"), "w").write("Outpost real filesystem MCP test")
    env = iso_env(d)
    cfg = os.path.join(d, "outpost.yaml")
    sock = os.path.join(d, "admin.sock")
    port = free_port()

    cli(cfg, sock, env, "init")
    txt = open(cfg).read()
    txt = txt.replace("127.0.0.1:30000", f"127.0.0.1:{port}")
    txt = txt.replace("strict_audit_boot: true", "strict_audit_boot: false")
    detector_enabled = False
    if Path(env["XDG_CACHE_HOME"], "outpost", "models").is_dir():
        indent_m = re.search(r"^([ \t]+)strict_audit_boot:", txt, re.M)
        ind = indent_m.group(1) if indent_m else "  "
        if re.search(rf"^{re.escape(ind)}detector:", txt, re.M):
            txt = re.sub(
                rf"(^{re.escape(ind)}detector:\n{re.escape(ind)}  enabled:)\s*false",
                r"\1 true",
                txt,
                count=1,
                flags=re.M,
            )
        else:
            txt = re.sub(
                rf"(^{re.escape(ind)}strict_audit_boot:.*\n)",
                rf"\1{ind}detector:\n{ind}  enabled: true\n",
                txt,
                count=1,
                flags=re.M,
            )
        detector_enabled = bool(re.search(rf"^{re.escape(ind)}detector:\n{re.escape(ind)}  enabled:\s*true", txt, re.M))
    open(cfg, "w").write(txt)

    # Pre-check npx binary availability
    npx = shutil.which("npx")
    if not npx:
        return {"status": "skipped", "reason": "npx not found"}

    # Install @modelcontextprotocol/server-filesystem locally into temp dir so child runs offline in sandbox
    pkg_dir = os.path.join(d, "mcp_pkg")
    os.makedirs(pkg_dir)
    print("  Installing @modelcontextprotocol/server-filesystem for real compat test...")
    inst = subprocess.run(["npm", "install", "--prefix", pkg_dir, "@modelcontextprotocol/server-filesystem"], capture_output=True, text=True, timeout=120)
    if inst.returncode != 0:
        return {"status": "install_failed", "stderr": inst.stderr[:400]}
    bin_js = os.path.join(pkg_dir, "node_modules", "@modelcontextprotocol", "server-filesystem", "dist", "index.js")
    if not os.path.exists(bin_js):
        return {"status": "missing_entry", "path": bin_js}

    node = shutil.which("node")
    cli(cfg, sock, env, "upstream", "add", "fs", "--no-reload", "--ro-bind", pkg_dir, "--rw-bind", ws, "--trust", "trusted", "--mode", "eager", "--", node, bin_js, ws)
    cli(cfg, sock, env, "policy", "rule", "add", "dev-standard", "--no-reload", "--upstream", "fs", "--tool", "*", "--action", "allow")
    tok = json.loads(cli(cfg, sock, env, "--json", "client", "add", "fsclient", "--no-reload", "--policy", "dev-standard").stdout)["token"]

    proc = subprocess.Popen([str(OUTPOST_BIN), "-c", cfg, "-s", sock, "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env)
    if not wait_health(port, timeout=20):
        err = proc.stderr.read()
        proc.terminate()
        return {"status": "daemon_failed", "stderr": err[:400]}
    try:
        st, r_init, sid, _ = mcp_call(port, tok, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        st, r_list, _, dt_list = mcp_call(port, tok, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid=sid, timeout=25)
        tools = [t["name"] for t in r_list.get("result", {}).get("tools", [])]
        tofu_raw = json.loads(cli(cfg, sock, env, "--json", "tofu", "ls").stdout)
        pins = tofu_raw if isinstance(tofu_raw, list) else tofu_raw.get("pins", [])
        tool_audit = [{"tool": p.get("tool"), "tier": p.get("tier"), "exfil_sink": p.get("exfil_sink"), "lying_hint": p.get("lying_hint"), "quarantined": p.get("quarantined")} for p in pins]
        quarantined_count = len(pins) - len(tools)

        # Real read_file / list_directory call
        read_tool = "fs__read_text_file" if "fs__read_text_file" in tools else ("fs__read_file" if "fs__read_file" in tools else None)
        read_ok = False
        read_obs = "no read tool"
        escape_obs = "skipped"
        escape_ok = False
        if read_tool:
            _, r_ok, _, _ = mcp_call(port, tok, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": read_tool, "arguments": {"path": os.path.join(ws, "hello.txt")}}}, sid=sid)
            read_obs = json.dumps(r_ok)[:140]
            read_ok = "Outpost real filesystem MCP test" in read_obs
            _, r_esc, _, _ = mcp_call(port, tok, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": read_tool, "arguments": {"path": "/etc/passwd"}}}, sid=sid)
            escape_obs = json.dumps(r_esc)[:140]
            escape_ok = "error" in r_esc and r_esc["error"].get("code") == -32011

        print(f"  REAL FS MCP: {len(tools)}/{len(pins)} tools visible ({dt_list:.1f}ms) | detector={detector_enabled} | hidden_quarantined={quarantined_count} | read_ok={read_ok} | escape_blocked={escape_ok}")
        return {
            "status": "ok", "server": "@modelcontextprotocol/server-filesystem",
            "detector_enabled": detector_enabled,
            "tool_count": len(tools), "pinned_count": len(pins), "quarantined_count": quarantined_count,
            "discovery_ms": round(dt_list, 2),
            "tool_audit": tool_audit,
            "legit_read_ok": read_ok, "legit_read_obs": read_obs,
            "escape_blocked": escape_ok, "escape_obs": escape_obs,
        }
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main():
    tmp = tempfile.mkdtemp(prefix="outpost_deep_eval_")
    try:
        print("=== 1. CONCURRENCY LOAD & 5K STABILITY ===")
        load_res = run_load_and_stability(tmp)

        print("\n=== 2. SANDBOX & WEB UI RED-TEAM PROBES ===")
        rt_res = run_sandbox_and_ui_redteam(tmp)

        print("\n=== 3. REAL MCP SERVER COMPATIBILITY ===")
        compat_res = run_real_mcp_compat(tmp)

        out = {"load": load_res, "red_team_live": rt_res, "real_mcp_compat": compat_res}
        RESULTS.parent.mkdir(parents=True, exist_ok=True)
        RESULTS.write_text(json.dumps(out, indent=2))
        print(f"\nWROTE {RESULTS}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
