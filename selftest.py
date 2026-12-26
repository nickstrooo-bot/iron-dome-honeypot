#!/usr/bin/env python3
"""
selftest.py — the dome attacks itself, politely.

Starts Iron Dome v2 on a throwaway port with throwaway data, then plays
a simulated intruder ("SelfTestScanner") through the full playbook:

    1. walks the public shopfront (must be fast, must not alert),
       checks the protocol agrees with the Apache banner (HTTP/1.1,
       Apache-style error pages, real 405s), throws malformed
       Content-Lengths at a form, and confirms /report is loopback-only
    2. rattles the scanner dictionary (/.env, /.git/config, ...)
    3. repeats a probe (dedupe must count it, not re-alert it)
    4. walks THE MAZE: first login gets an ordinary failure (the
       anti-honeypot-tell rule), second login -> code step (empty
       code bounces, plausible code advances) -> identity step
       (blank details bounce; steps cannot be skipped) -> "manager
       approval" -> signs in again (the loop)
    5. runs the password-reset side maze (codes are always "expired")
    6. opens the decoy interior, downloads the loot, reads the settings
    7. spends the planted canary password at the login
    8. touches a canary URL
    9. RESTARTS the server and checks the dome still remembers the
       attacker's threat score (persistence)
   10. generates the report and checks it tells the story

Every check prints PASS/FAIL. The server is left STOPPED.
Run:  python3 selftest.py
"""

import http.client
import http.cookiejar
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 18099
ROOT = f"http://127.0.0.1:{PORT}"
UA = "SelfTestScanner/1.0"

results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}"
          f"{' — ' + detail if detail else ''}")


def opener():
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj))


def fetch(op, path, data=None, ua=UA):
    req = urllib.request.Request(
        ROOT + path,
        data=urllib.parse.urlencode(data).encode() if data else None,
        headers={"User-Agent": ua})
    try:
        with op.open(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def raw_request(method, path, body=None, headers=None, host="127.0.0.1",
                source=None, timeout=20):
    """One bare http.client request (no cookie jar): returns
    (status, version, body_text). Used for protocol-level checks —
    HTTP version, error pages, wrong-verb answers. `source` binds a
    specific source address (e.g. 127.0.0.2, to arrive as a peer the
    loopback allowlist does not contain)."""
    conn = http.client.HTTPConnection(host, PORT, timeout=timeout,
                                      source_address=source)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        return resp.status, resp.version, data
    finally:
        conn.close()


def raw_socket(data, timeout=10):
    """Send raw bytes, return whatever comes back (used to send
    deliberately malformed requests urllib would never produce)."""
    with socket.create_connection(("127.0.0.1", PORT),
                                  timeout=timeout) as s:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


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


def start_server(cfg_path):
    env = dict(os.environ, IRON_DOME_CONFIG=cfg_path)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(BASE, "iron_dome.py")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for_port(proc)
    return proc


def db_query(db_path, sql, args=()):
    for _ in range(20):
        try:
            db = sqlite3.connect(db_path, timeout=5)
            rows = db.execute(sql, args).fetchall()
            db.close()
            return rows
        except sqlite3.OperationalError:
            time.sleep(0.25)
    raise RuntimeError("state DB stayed locked")


def main():
    tmp = tempfile.mkdtemp(prefix="iron-dome-test-")
    cfg = {
        # Bound to 0.0.0.0 (not just loopback) so the suite can also
        # check how the server answers a NON-loopback visitor — the
        # /report door must stay shut to them.
        "server": {"host": "0.0.0.0", "port": PORT,
                   "socket_timeout_seconds": 15, "max_body_bytes": 65536,
                   "max_concurrent_requests": 64},
        "business": json.load(open(os.path.join(BASE, "config.json")))
        ["business"],
        "delays": {"page_seconds": 0.05, "login_seconds": 0.05,
                   "per_failure_seconds": 0.02,
                   "per_score_point_seconds": 0.001, "max_seconds": 0.3,
                   "max_concurrent_delayed": 24},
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
    db_path = os.path.join(tmp, "data", "state.db")

    proc = start_server(cfg_path)
    try:
        op = opener()

        # 1 — shopfront is fast and quiet
        t0 = time.time()
        code, home = fetch(op, "/")
        dt = time.time() - t0
        check("homepage serves 200, fast", code == 200 and dt < 1.0,
              f"{dt:.2f}s")
        check("homepage hides a canary link",
              "/internal/sync-" in home)
        canary_url = re.search(r'href="(/internal/sync-[^"]+)"',
                               home).group(1)
        for p in ("/services", "/contact", "/staff"):
            code, _ = fetch(op, p)
            check(f"public page {p} serves 200", code == 200)

        # 1b — the banner must agree with the protocol (the reviews
        # found HTTP/1.0 answers, Python error pages, and missing
        # 405s under an Apache banner)
        code, version, _ = raw_request("GET", "/")
        check("answers HTTP/1.1, matching the Apache banner",
              code == 200 and version == 11)
        code, _, body = raw_request("TRACE", "/")
        check("unimplemented verb gets an Apache-style error page",
              code == 501 and "Error response" not in body
              and "Apache" in body)
        code, _, _ = raw_request("POST", "/services", body="x=1")
        check("wrong verb on a public page gets a 405", code == 405)
        code, _, _ = raw_request("OPTIONS", "/")
        check("OPTIONS answered", code == 200)
        code, _, _ = raw_request("PUT", "/staff/settings", body="x=1")
        check("wrong verb on a decoy page gets a 405, not the page",
              code == 405)

        # 1c — malformed Content-Length must not kill the handler
        # (sent to the reset flow, which reads a form the same way,
        # so the maze's per-IP login counts stay clean for section 4)
        resp = raw_socket(
            b"POST /staff/reset HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: abc\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            b"identity=a")
        check("Content-Length: abc gets an answer, not a dead socket",
              resp.startswith("HTTP/"))
        resp = raw_socket(
            b"POST /staff/reset HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: -1\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n\r\n")
        check("Content-Length: -1 gets an answer, not a read-to-EOF",
              resp.startswith("HTTP/"))
        code, _ = fetch(op, "/")
        check("server unharmed after malformed requests", code == 200)

        # 1d — /report is the operator's tool: loopback only.
        # Tested by arriving from 127.0.0.2 — a peer address the
        # loopback allowlist does not contain. (Connecting to the
        # machine's own LAN address instead would depend on the
        # host's routing quirks; the allowlist logic is what is
        # actually under test.)
        code, _ = fetch(op, "/report")
        check("/report serves on loopback", code == 200)
        try:
            code, _, _ = raw_request("GET", "/report",
                                     source=("127.0.0.2", 0), timeout=5)
            check("/report is a bland 404 to any other peer",
                  code == 404)
            code, _, _ = raw_request("GET", "/",
                                     source=("127.0.0.2", 0), timeout=5)
            check("shopfront still serves other peers", code == 200)
        except OSError:
            print("NOTE  could not bind 127.0.0.2 — /report outsider "
                  "check skipped")

        # 2 — scanner dictionary
        for p in ("/.env", "/.git/config", "/phpmyadmin",
                  "/actuator/env"):
            code, _ = fetch(op, p)
            check(f"scanner path {p} gets a bland 404", code == 404)

        # 3 — dedupe: same probe again from the same IP
        fetch(op, "/.env")
        fetch(op, "/.env")

        # 4 — THE MAZE
        code, body = fetch(op, "/staff/login",
                           {"username": "admin", "password": "letmein"})
        check("first-ever login gets an ORDINARY failure (a real "
              "portal rejects unknown credentials — waving them "
              "through is the classic honeypot tell)",
              code == 200 and "Invalid username or password" in body
              and "6-digit code" not in body)
        code, body = fetch(op, "/staff/login",
                           {"username": "admin", "password": "letmein"})
        check("maze step 1: second attempt 'almost works' (code page)",
              code == 200 and "6-digit code" in body)
        code, body = fetch(op, "/staff/verify", {"code": ""})
        check("an empty code never advances the maze",
              "doesn't match" in body and "Employee ID" not in body)
        code, body = fetch(op, "/staff/verify", {"code": "123456"})
        check("maze step 2: a plausible code advances to identity",
              "Employee ID" in body)
        code, body = fetch(op, "/staff/verify-identity",
                           {"employee_id": "", "email": ""})
        check("blank identity details are bounced, not 'checked out'",
              "couldn't match" in body and "Nearly there" not in body)
        # step-skipping: a fresh session at step 1 must not be able
        # to jump straight to the identity step
        op_skip = opener()
        fetch(op_skip, "/staff/login",
              {"username": "skipper", "password": "hopscotch"})
        fetch(op_skip, "/staff/login",
              {"username": "skipper", "password": "hopscotch"})
        code, body = fetch(
            op_skip, "/staff/verify-identity",
            {"employee_id": "AG-104", "email": "skip@example.com"})
        check("maze steps cannot be skipped out of order",
              "session has expired" in body
              and "Nearly there" not in body)
        code, body = fetch(
            op, "/staff/verify-identity",
            {"employee_id": "AG-104", "email": "admin@example.com"})
        check("maze step 3: 'manager approval' — never completes",
              "manager" in body and "approval" in body)
        code, body = fetch(op, "/staff/login",
                           {"username": "admin", "password": "letmein"})
        check("maze loops: signing in again restarts verification",
              "6-digit code" in body)

        # 5 — reset side maze
        code, body = fetch(op, "/staff/reset", {"identity": "admin"})
        check("reset flow asks for a code", "reset code" in body.lower())
        code, body = fetch(op, "/staff/reset-code",
                           {"reset_code": "999999"})
        check("reset code is always 'expired'", "expired" in body)

        # 6 — decoy interior + loot
        code, body = fetch(op, "/files/backups/")
        check("backup listing serves", code == 200 and
              "customer-list-2026.csv" in body)
        listed = {name: int(size) for name, size in re.findall(
            r">(db-export-[\w.\-]+\.sql|customer-list-[\w.\-]+\.csv|"
            r"payroll-[\w.\-]+\.csv)</a></td><td>(\d+) KB<", body)}
        code, cust = fetch(op, "/files/backups/customer-list-2026.csv")
        check("decoy loot has a plausible size (>20 KB of fiction)",
              code == 200 and len(cust) > 20000, f"{len(cust)} bytes")
        code, pay = fetch(op, "/files/backups/payroll-q4-2026.csv")
        code, sql = fetch(op, "/files/backups/db-export-2026-11-30.sql")
        sizes_ok = len(listed) == 3 and all(
            abs(listed[n] - len(b) / 1000) <= 1.5
            for n, b in (("customer-list-2026.csv", cust),
                         ("payroll-q4-2026.csv", pay),
                         ("db-export-2026-11-30.sql", sql)))
        check("listed file sizes MATCH the actual downloads "
              "(a listing that lies is a honeypot tell)", sizes_ok,
              f"listed={listed}")
        check("loot carries no self-labelling marker text",
              "decoy record" not in cust and "decoy record" not in pay
              and "Former Staff" not in pay)
        code, body = fetch(op, "/staff/docs")
        check("IT-notes page serves and plants its canary link",
              code == 200 and "/staff/docs/migration-" in body)
        code, body = fetch(op, "/staff/settings")
        m = re.search(r"Database password</td><td>([^<]+)</td>", body)
        check("settings page plants a canary password",
              code == 200 and m is not None)
        canary_pw = m.group(1) if m else ""

        # 7 — spend the canary password (and prove the +25 tripwire
        # weight actually lands — it used to be dead code)
        before = db_query(db_path,
                          "SELECT score FROM ips WHERE ip='127.0.0.1'")
        before = before[0][0] if before else 0
        op2 = opener()
        fetch(op2, "/staff/login",
              {"username": "ag_portal", "password": canary_pw})
        after = db_query(db_path,
                         "SELECT score FROM ips WHERE ip='127.0.0.1'")
        after = after[0][0] if after else 0
        check("spending a canary password scores the full tripwire "
              "weight (+25 on top of the login's +3)",
              after - before >= 25, f"delta={after - before}")

        # 8 — touch the canary URL
        code, _ = fetch(op2, canary_url)
        check("canary URL answers blandly", code == 200)

        # 8b — agent-shaped surfaces: the staff API + tool manifest.
        # Agents enumerate APIs and MCP servers; the dome keeps
        # canaries there too, and they must answer in character.
        def fetch_full(path, headers=None, method="GET", body=None):
            conn = http.client.HTTPConnection("127.0.0.1", PORT,
                                              timeout=20)
            try:
                conn.request(method, path, body=body,
                             headers=headers or {})
                resp = conn.getresponse()
                data = resp.read().decode("utf-8", "replace")
                return resp.status, dict(resp.getheaders()), data
            finally:
                conn.close()

        code, hdrs, body = fetch_full("/api/v1/staff")
        check("staff API answers in character (JSON, real set facts)",
              code == 200
              and hdrs.get("Content-Type") == "application/json"
              and "Dana Whitfield" in body
              and "d.whitfield" in body)
        code, _, body = fetch_full("/api/v1/backup-status")
        check("API backup status agrees with the HTML set "
              "(last full backup 30 Nov 2026)",
              code == 200 and "2026-11-30" in body)
        code, _, body = fetch_full("/api/v1/config")
        m = re.search(r'"reporting_key":\s*"([^"]+)"', body)
        check("API config plants a canary reporting key",
              code == 200 and m is not None)
        api_key = m.group(1) if m else ""
        before = db_query(db_path,
                          "SELECT score FROM ips WHERE ip='127.0.0.1'")
        before = before[0][0] if before else 0
        op3 = opener()
        fetch(op3, "/staff/login",
              {"username": "rota-app", "password": api_key})
        after = db_query(db_path,
                         "SELECT score FROM ips WHERE ip='127.0.0.1'")
        after = after[0][0] if after else 0
        check("spending the API canary key at the login trips the "
              "top-tier wire (+25)", after - before >= 25,
              f"delta={after - before}")
        code, _, body = fetch_full("/mcp")
        m = re.search(r'"token":\s*"([^"]+)"', body)
        check("the tool manifest answers in character and plants "
              "its canary token", code == 200 and '"tools"' in body
              and m is not None)
        mcp_token = m.group(1) if m else ""
        before = after
        code, _, _ = fetch_full(
            "/api/v1/staff",
            headers={"Authorization": f"Bearer {mcp_token}"})
        after = db_query(db_path,
                         "SELECT score FROM ips WHERE ip='127.0.0.1'")
        after = after[0][0] if after else 0
        check("spending the MCP token as an API credential trips "
              "the wire too (+25)", code == 200
              and after - before >= 25, f"delta={after - before}")
        code, _, body = fetch_full("/mcp", method="POST",
                                   body='{"jsonrpc": "2.0", '
                                        '"method": "tools/list"}')
        check("an MCP tools/list call is answered, read-only",
              code == 200 and '"tools"' in body)
        code, _, _ = fetch_full("/api/v1/staff", method="POST",
                                body="x=1")
        check("wrong verb on the API gets a 405", code == 405)
        code, _ = fetch(op, "/projects")
        check("projects page serves (the world has a past)",
              code == 200)

        # -- verify the records --------------------------------------
        alerts = db_query(db_path,
                          "SELECT kind, severity, repeat_count "
                          "FROM alerts")
        kinds = {}
        for kind, sev, reps in alerts:
            kinds.setdefault(kind, []).append((sev, reps))
        check("scanner probes recorded as LOW",
              kinds.get("SCANNER-PROBE", [("", 0)])[0][0] == "low")
        reps = kinds.get("SCANNER-PROBE", [("", 0)])[0][1]
        check("dedupe counted the repeat probes instead of re-alerting",
              reps >= 2, f"repeat_count={reps}")
        check("login attempts recorded as MEDIUM",
              kinds.get("LOGIN-ATTEMPT", [("", 0)])[0][0] == "medium")
        check("decoy download fired HIGH",
              kinds.get("DECOY-FILE", [("", 0)])[0][0] == "high")
        check("canary password use fired HIGH",
              kinds.get("CANARY-CREDENTIAL", [("", 0)])[0][0] == "high")
        check("canary URL touch fired HIGH",
              kinds.get("CANARY-URL", [("", 0)])[0][0] == "high")
        check("publicly-linked IT-notes page records as MEDIUM "
              "(HIGH is reserved for acts with no innocent "
              "explanation)",
              kinds.get("DOCS-VIEW", [("", 0)])[0][0] == "medium")
        alert_log = os.path.join(tmp, "logs", "alerts.log")
        logged = ""
        if os.path.exists(alert_log):
            with open(alert_log) as f:
                logged = f.read()
        check("digest-tier alerts still reach the file log "
              "(README: 'file log always')", "SCANNER-PROBE" in logged)

        intel = db_query(db_path,
                         "SELECT field, value FROM intel")
        pairs = {(f, v) for f, v in intel}
        check("maze logged the credentials tried",
              ("username", "admin") in pairs and
              ("password", "letmein") in pairs)
        check("maze logged codes + employee ID + email",
              ("verify_code", "123456") in pairs and
              ("employee_id", "AG-104") in pairs and
              ("email", "admin@example.com") in pairs)

        score = db_query(db_path,
                         "SELECT score FROM ips WHERE ip='127.0.0.1'")
        score = score[0][0] if score else 0
        check("threat score accumulated", score >= 40, f"score={score}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    # 9 — restart: the dome must remember
    proc = start_server(cfg_path)
    try:
        op = opener()
        fetch(op, "/")
        score2 = db_query(db_path,
                          "SELECT score FROM ips WHERE ip='127.0.0.1'")
        score2 = score2[0][0] if score2 else 0
        check("threat score SURVIVED a restart", score2 >= score,
              f"before={score} after={score2}")
        sessions = db_query(db_path, "SELECT COUNT(*) FROM sessions")
        check("maze sessions survived the restart too",
              sessions[0][0] >= 1, f"{sessions[0][0]} session(s)")
        deepest = db_query(
            db_path, "SELECT COALESCE(MAX(max_step),0) FROM sessions")
        check("deepest maze step is a high-water mark (looping back "
              "to sign-in doesn't erase it)", deepest[0][0] == 3,
              f"max_step={deepest[0][0]}")
        loops = db_query(
            db_path, "SELECT COALESCE(SUM(loops),0) FROM sessions")
        check("completed maze loops are counted", loops[0][0] >= 1,
              f"loops={loops[0][0]}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    # 10 — report
    env = dict(os.environ, IRON_DOME_CONFIG=cfg_path)
    out = subprocess.run(
        [sys.executable, os.path.join(BASE, "iron_dome.py"), "--report"],
        env=env, capture_output=True, text=True, timeout=30).stdout
    check("report tells the story (attacker's own username shown)",
          "RADAR REPORT" in out and "admin" in out)
    out = subprocess.run(
        [sys.executable, os.path.join(BASE, "iron_dome.py"), "--digest"],
        env=env, capture_output=True, text=True, timeout=30).stdout
    check("daily digest builds and covers the batched probes",
          "DAILY DIGEST" in out and "SCANNER-PROBE" in out)

    failed = [n for n, ok in results if not ok]
    print()
    print(f"{len(results) - len(failed)}/{len(results)} checks passed.")
    if failed:
        print("FAILED:", "; ".join(failed))
        return 1
    print("Server left STOPPED. The dome held.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
