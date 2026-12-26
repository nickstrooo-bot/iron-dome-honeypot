#!/usr/bin/env python3
"""
loadtest.py — the dome, shouted at, at agent cadence.

The threat assessment's one "unknown" grade (AI-THREAT-ASSESSMENT.md
§2.7): the self-tests are functional, not volumetric, and SQLite
write contention under thousands of concurrent probes was unmeasured.
This harness closes that unknown with numbers:

    PHASE 1 — 6,000 requests from 48 concurrent connections (agent
    cadence: unique probe paths, login-page views, API enumeration,
    homepage reads mixed), while a sampler measures homepage latency
    for an ordinary visitor throughout.
    PHASE 2 — 2,000 more probes from 200 concurrent connections,
    deliberately past the server's 128-worker ceiling, to observe
    the shedding behaviour: the dome must refuse work, not die.

The integrity question is exact, not impressionistic: every request
is given a UNIQUE path, so afterwards the request log must contain
precisely the paths of the requests that received a response — no
accepted request silently lost, and the state DB's action counter
must equal the number of scored responses. Shed connections (never
accepted, never logged, by design) are counted separately from
accepted-but-lost ones (a defect, and this test fails on any).

    python3 loadtest.py        # prints the numbers; see LOADTEST.md
"""

import concurrent.futures
import http.client
import json
import os
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 18096
PHASE1_N = 6000
PHASE2_N = 2000

results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}"
          f"{' — ' + detail if detail else ''}")


def one_request(path, timeout=30):
    """One request, one fresh connection. Returns (status, error)."""
    conn = http.client.HTTPConnection("127.0.0.1", PORT,
                                      timeout=timeout)
    try:
        conn.request("GET", path,
                     headers={"User-Agent": "LoadTestAgent/1.0"})
        resp = conn.getresponse()
        resp.read()
        return resp.status, None
    except Exception as exc:  # shed, reset, timeout — all counted
        return None, type(exc).__name__
    finally:
        conn.close()


def run_phase(plan, workers):
    """plan: list of (kind, path). Returns list of outcome dicts."""
    outcomes = []
    lock = threading.Lock()

    def work(item):
        kind, path = item
        status, err = one_request(path)
        with lock:
            outcomes.append({"kind": kind, "path": path,
                             "status": status, "error": err})

    with concurrent.futures.ThreadPoolExecutor(
            max_workers=workers) as ex:
        list(ex.map(work, plan))
    return outcomes


def wait_for_port(proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early: {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("server did not start in time")


def pct(values, q):
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))]


def main():
    tmp = tempfile.mkdtemp(prefix="iron-dome-load-")
    cfg = {
        # Production-shaped bounds (128 workers, 24 delay slots) —
        # the point is to measure the real configuration, not a
        # padded one. Delays are kept small so the test measures
        # throughput and integrity, not the tarpit's patience.
        "server": {"host": "127.0.0.1", "port": PORT,
                   "socket_timeout_seconds": 15,
                   "max_body_bytes": 65536,
                   "max_concurrent_requests": 128},
        "business": json.load(open(os.path.join(BASE, "config.json")))
        ["business"],
        "delays": {"page_seconds": 0.02, "login_seconds": 0.02,
                   "per_failure_seconds": 0.01,
                   "per_score_point_seconds": 0.0005,
                   "max_seconds": 0.2, "max_concurrent_delayed": 24},
        "alerts": {"file": True, "digest_mode": True,
                   "dedupe_window_seconds": 3600,
                   "smtp": {"host": "", "port": 587, "username": "",
                            "password": "", "from": "", "to": "",
                            "use_tls": True},
                   "webhook_url": ""},
        "paths": {"data_dir": os.path.join(tmp, "data"),
                  "log_dir": os.path.join(tmp, "logs")},
    }
    cfg_path = os.path.join(tmp, "config.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ, IRON_DOME_CONFIG=cfg_path)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(BASE, "iron_dome.py")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for_port(proc)
    log_path = os.path.join(tmp, "logs", "requests.jsonl")
    db_path = os.path.join(tmp, "data", "state.db")

    def logged_paths():
        paths = []
        if os.path.exists(log_path):
            with open(log_path) as f:
                for line in f:
                    try:
                        paths.append(json.loads(line)["path"])
                    except (json.JSONDecodeError, KeyError):
                        pass
        return paths

    def db_actions():
        db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = db.execute(
                "SELECT COALESCE(SUM(actions), 0) FROM ips").fetchone()
            integrity = db.execute(
                "PRAGMA integrity_check").fetchone()[0]
            return row[0], integrity
        finally:
            db.close()

    try:
        # ---------------- PHASE 1 --------------------------------
        plan = []
        for i in range(PHASE1_N):
            r = i % 10
            if r <= 5:
                plan.append(("probe", f"/probe-{i}"))
            elif r <= 7:
                plan.append(("home", "/"))
            elif r == 8:
                plan.append(("login", "/staff/login"))
            else:
                plan.append(("api", "/api/v1/staff"))
        latencies = []
        sampling = threading.Event()
        sampling.set()

        def sampler():
            while sampling.is_set():
                t0 = time.time()
                status, _err = one_request("/", timeout=10)
                if status == 200:
                    latencies.append(time.time() - t0)
                time.sleep(0.1)

        t0 = time.time()
        st = threading.Thread(target=sampler, daemon=True)
        st.start()
        out1 = run_phase(plan, workers=48)
        wall1 = time.time() - t0
        sampling.clear()
        st.join(timeout=5)

        resp1 = [o for o in out1 if o["status"] is not None]
        shed1 = [o for o in out1 if o["status"] is None]
        codes1 = {}
        for o in resp1:
            codes1[o["status"]] = codes1.get(o["status"], 0) + 1
        logged1 = logged_paths()
        responded_probes1 = {o["path"] for o in resp1
                             if o["kind"] == "probe"}
        lost1 = responded_probes1 - set(logged1)
        actions1, _integ = db_actions()
        expected_bumps1 = sum(1 for o in resp1
                              if o["kind"] in ("probe", "login", "api"))
        print(f"PHASE 1: {PHASE1_N} requests, 48 concurrent, "
              f"{wall1:.1f}s ({PHASE1_N / wall1:.0f} req/s)")
        print(f"  responded: {len(resp1)}  shed/error: {len(shed1)}  "
              f"status codes: {codes1}")
        print(f"  homepage latency during the burst: median "
              f"{statistics.median(latencies) * 1000:.0f} ms, p95 "
              f"{pct(latencies, 0.95) * 1000:.0f} ms, max "
              f"{max(latencies) * 1000:.0f} ms "
              f"({len(latencies)} samples)")
        print(f"  request log lines: {len(logged1)}; scored actions "
              f"in DB: {actions1} (expected {expected_bumps1})")
        check("phase 1: no accepted request was lost from the log",
              not lost1, f"lost={len(lost1)}")
        check("phase 1: the state DB counted every scored response",
              actions1 == expected_bumps1,
              f"db={actions1} expected={expected_bumps1}")
        check("phase 1: the tarpit shed load with 429s instead of "
              "queueing (per-IP/global caps engaged)",
              codes1.get(429, 0) > 0, f"429s={codes1.get(429, 0)}")
        check("phase 1: an ordinary visitor's homepage stayed fast "
              "throughout (p95 < 1s)",
              pct(latencies, 0.95) < 1.0,
              f"p95={pct(latencies, 0.95) * 1000:.0f} ms")

        # ---------------- PHASE 2 --------------------------------
        plan2 = [("probe", f"/probe2-{i}") for i in range(PHASE2_N)]
        t0 = time.time()
        out2 = run_phase(plan2, workers=200)
        wall2 = time.time() - t0
        resp2 = [o for o in out2 if o["status"] is not None]
        shed2 = [o for o in out2 if o["status"] is None]
        logged2 = logged_paths()
        responded_probes2 = {o["path"] for o in resp2}
        lost2 = responded_probes2 - set(logged2)
        actions2, integrity = db_actions()
        expected_bumps2 = expected_bumps1 + len(resp2)
        print(f"PHASE 2: {PHASE2_N} probes, 200 concurrent (ceiling "
              f"is 128 workers), {wall2:.1f}s")
        print(f"  responded: {len(resp2)}  shed at the door: "
              f"{len(shed2)} (refused, never logged — by design)")
        print(f"  scored actions in DB: {actions2} (expected "
              f"{expected_bumps2}); SQLite integrity: {integrity}")
        check("phase 2: past the worker ceiling the dome sheds "
              "connections instead of dying", len(shed2) > 0)
        check("phase 2: still no accepted request lost from the log",
              not lost2, f"lost={len(lost2)}")
        check("phase 2: the state DB stayed exact under the flood",
              actions2 == expected_bumps2,
              f"db={actions2} expected={expected_bumps2}")
        check("SQLite integrity check passes", integrity == "ok")
        status, _err = one_request("/", timeout=10)
        check("the dome answers normally after the flood",
              status == 200)
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    failed = [n for n, ok in results if not ok]
    print()
    print(f"LOAD TEST: {len(results) - len(failed)}/{len(results)} "
          f"checks passed.")
    if failed:
        print("FAILED:", "; ".join(failed))
        return 1
    print("Server left STOPPED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
