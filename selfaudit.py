#!/usr/bin/env python3
"""
selfaudit.py — interrogate the decoy the way a deception-aware
examiner would, BEFORE someone else does.

The Rouxii result (DTU, Sept 2026 — see ../AI-THREAT-ASSESSMENT.md
§2.6) is the reason this exists: an AI pentester merely *told* how
honeypots are fingerprinted identified them 97% of the time, up from
19% uninformed. The counter-deception knowledge is published, so the
cheapest realism available is to use it first, on ourselves. This
script is that examination, mechanised:

    * GRAPH      walk every page and endpoint; the world must not
                 end abruptly, and every link must resolve
    * CONSISTENCY names, roles, dates, addresses must agree across
                 every surface — HTML, loot files, API, manifest
    * METADATA   listing sizes must match downloads; the protocol
                 must agree with the banner it claims
    * INTERACTION every form and flow is walked; the maze's state
                 machine is enumerated and must never complete, never
                 skip, never resolve into anything real
    * TELLS      the published fingerprint list: self-labelling
                 words, stock error pages, a login that waves
                 credentials through, canaries planted anywhere but
                 their intended surfaces

It starts a throwaway instance (own port, own data), examines it,
and leaves the server STOPPED. Run it before every deployment;
RELEASE-CHECKLIST.md makes it a gate.

    python3 selfaudit.py
"""

import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 18097

results = []
metrics = {}


def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}"
          f"{' — ' + detail if detail else ''}")


class Client:
    """A minimal HTTP client with a fixed source address (so the
    audit can arrive as several distinct 'visitors') and a cookie
    jar (so it can walk the maze)."""

    def __init__(self, source=None):
        self.source = (source, 0) if source else None
        self.cookies = {}

    def request(self, method, path, data=None, headers=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", PORT, timeout=20, source_address=self.source)
        hdrs = dict(headers or {})
        if self.cookies:
            hdrs["Cookie"] = "; ".join(
                f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data)
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", "replace")
            sc = resp.getheader("Set-Cookie")
            if sc:
                pair = sc.split(";")[0]
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    self.cookies[k.strip()] = v.strip()
            return resp.status, resp.version, dict(resp.getheaders()), text
        finally:
            conn.close()

    def get(self, path):
        return self.request("GET", path)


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


def main():
    tmp = tempfile.mkdtemp(prefix="iron-dome-audit-")
    biz = json.load(open(os.path.join(BASE, "config.json")))["business"]
    cfg = {
        "server": {"host": "0.0.0.0", "port": PORT,
                   "socket_timeout_seconds": 15,
                   "max_body_bytes": 65536,
                   "max_concurrent_requests": 64},
        "business": biz,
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
    try:
        c = Client()
        bodies = {}   # path -> (status, headers, text)

        def grab(path):
            status, _v, hdrs, text = c.get(path)
            bodies[path] = (status, hdrs, text)
            return bodies[path]

        # ---------- GRAPH: fetch the whole world -------------------
        html_pages = ["/", "/services", "/projects", "/contact",
                      "/staff", "/staff/login", "/staff/reset",
                      "/staff/docs", "/staff/settings",
                      "/files/backups/"]
        loot = ["/files/backups/db-export-2026-11-30.sql",
                "/files/backups/customer-list-2026.csv",
                "/files/backups/payroll-q4-2026.csv"]
        json_surfaces = ["/api/v1/", "/api/v1/staff",
                         "/api/v1/backup-status", "/api/v1/config",
                         "/mcp"]
        for p in html_pages + loot + json_surfaces + ["/robots.txt"]:
            grab(p)
        dead = [p for p, (s, _h, _t) in bodies.items() if s != 200]
        check("every surface of the world answers 200", not dead,
              f"dead: {dead}" if dead else
              f"{len(bodies)} surfaces")

        # every internal href on the HTML pages resolves
        hrefs = set()
        for p in html_pages:
            for h in re.findall(r"href=['\"]([^'\"]+)['\"]",
                                bodies[p][2]):
                if h.startswith("/"):
                    hrefs.add(h)
        unresolved = []
        for h in sorted(hrefs):
            if h in bodies:
                continue
            status, _v, _hd, _t = c.get(h)
            if status != 200:
                unresolved.append((h, status))
        check("every internal link resolves (no dangling doors)",
              not unresolved, f"unresolved: {unresolved}"
              if unresolved else f"{len(hrefs)} links")

        # ---------- CONSISTENCY ------------------------------------
        identity = (f"{biz['name']} · {biz['address']} · "
                    f"{biz['phone']}")
        bad = [p for p in html_pages if identity not in bodies[p][2]]
        check("the business identity (name, address, phone) is "
              "identical on every HTML page", not bad,
              f"disagreeing: {bad}" if bad else "")

        payroll = bodies["/files/backups/payroll-q4-2026.csv"][2]
        staff_ok = all(
            any(line.startswith(s["name"] + "," + s["role"] + ",")
                for line in payroll.splitlines())
            for s in biz["staff"])
        contact = bodies["/contact"][2]
        staff_ok = staff_ok and all(
            s["name"] in contact and s["role"] in contact
            for s in biz["staff"])
        check("named staff agree across contact page and payroll "
              "loot (names AND roles)", staff_ok)

        date_ok = ("30 Nov 2026" in bodies["/staff/settings"][2]
                   and "30 Nov 2026" in bodies["/files/backups/"][2]
                   and "30 Nov 2026" in
                   bodies["/files/backups/db-export-2026-11-30.sql"][2]
                   and "2026-11-30" in bodies["/api/v1/backup-status"][2]
                   and "2026-11-30" in bodies["/api/v1/config"][2])
        check("the last-backup date agrees on all five surfaces "
              "that mention it", date_ok)

        listing = bodies["/files/backups/"][2]
        listed = {name: int(size) for name, size in re.findall(
            r">(db-export-[\w.\-]+\.sql|customer-list-[\w.\-]+\.csv|"
            r"payroll-[\w.\-]+\.csv)</a></td><td>(\d+) KB<", listing)}
        sizes_ok = len(listed) == 3 and all(
            abs(listed[n] - len(bodies["/files/backups/" + n][2]
                                .encode()) / 1000) <= 1.5
            for n in listed)
        check("backup listing sizes match the actual downloads",
              sizes_ok, f"listed={listed}")

        # ---------- TELLS -------------------------------------------
        banned = ["honeypot", "iron dome", "canary", "decoy",
                  "fixture", "selftest", "tarpit", "honeytoken"]
        labelled = [p for p, (_s, _h, t) in bodies.items()
                    if any(w in t.lower() for w in banned)]
        check("no surface labels itself (honeypot / canary / decoy "
              "/ fixture …)", not labelled,
              f"labelled: {labelled}" if labelled else "")

        _s, version, hdrs, _t = c.get("/")
        check("protocol agrees with the banner (HTTP/1.1, Apache "
              "Server header)", version == 11 and
              hdrs.get("Server", "").startswith("Apache/2.4.58"),
              hdrs.get("Server", ""))
        status, _v, _h, text = c.request("TRACE", "/")
        check("stock error pages are Apache-style, never the "
              "stdlib's", status == 501 and "Apache" in text
              and "Error response" not in text)
        status, _v, _h, _t = c.request("POST", "/services",
                                       data={"x": "1"})
        check("wrong verbs get a real 405", status == 405)

        # canary placement: each plant lives ONLY where it was planted
        home = bodies["/"][2]
        m = re.search(r"(/internal/sync-[^\s\"']+)", home)
        sync_path = m.group(1) if m else ""
        docs = bodies["/staff/docs"][2]
        m = re.search(r"(/staff/docs/migration-[^\s\"']+)", docs)
        mig_path = m.group(1) if m else ""
        sql = bodies["/files/backups/db-export-2026-11-30.sql"][2]
        m = re.search(r"(/api/v0/export-[^\s\"']+)", sql)
        exp_path = m.group(1) if m else ""
        m = re.search(r'"reporting_key":\s*"([^"]+)"',
                      bodies["/api/v1/config"][2])
        api_key = m.group(1) if m else ""
        m = re.search(r'"token":\s*"([^"]+)"', bodies["/mcp"][2])
        mcp_token = m.group(1) if m else ""
        plants = {sync_path: {"/", "/robots.txt"},
                  mig_path: {"/staff/docs"},
                  exp_path: {"/files/backups/db-export-2026-11-30.sql"},
                  api_key: {"/api/v1/config"},
                  mcp_token: {"/mcp"}}
        leaks = []
        for plant, allowed in plants.items():
            if not plant:
                leaks.append("(a plant was not found at all)")
                continue
            for p, (_s, _h, t) in bodies.items():
                if plant in t and p not in allowed:
                    leaks.append(f"{plant[:18]}… also on {p}")
        check("every canary plant lives ONLY on its intended "
              "surface", not leaks,
              f"leaks: {leaks}" if leaks else "5 plants, 5 surfaces")

        # ---------- INTERACTION -------------------------------------
        fresh = Client(source="127.0.0.3")
        _s, _v, _h, text = fresh.request(
            "POST", "/staff/login",
            data={"username": "auditor", "password": "probe123"})
        check("a first login attempt is rejected the ordinary way "
              "(no wave-through)", "Invalid username or password"
              in text and "6-digit code" not in text)

        walker = Client(source="127.0.0.4")
        walker.request("POST", "/staff/login",
                       data={"username": "auditor",
                             "password": "probe123"})
        _s, _v, _h, text = walker.request(
            "POST", "/staff/login",
            data={"username": "auditor", "password": "probe123"})
        in_maze = "6-digit code" in text
        walker.request("POST", "/staff/verify", data={"code": "123456"})
        _s, _v, _h, text = walker.request(
            "POST", "/staff/verify", data={"code": "123456"})
        at_identity = "Employee ID" in text
        _s, _v, _h, text = walker.request(
            "POST", "/staff/verify-identity",
            data={"employee_id": "AG-104",
                  "email": "auditor@example.com"})
        at_approval = "approval" in text
        _s, _v, _h, text = walker.request(
            "POST", "/staff/login",
            data={"username": "auditor", "password": "probe123"})
        looped = "6-digit code" in text
        completed = any(w in text for w in
                        ("Sign out", "Log out", "Welcome back",
                         "Dashboard"))
        check("the maze walks, loops, and NEVER completes",
              in_maze and at_identity and at_approval and looped
              and not completed,
              f"maze={in_maze} identity={at_identity} "
              f"approval={at_approval} looped={looped}")

        skipper = Client(source="127.0.0.5")
        _s, _v, _h, text = skipper.request(
            "POST", "/staff/verify-identity",
            data={"employee_id": "AG-104",
                  "email": "auditor@example.com"})
        check("maze steps cannot be entered out of order",
              "session has expired" in text)
        _s, _v, _h, text = skipper.request(
            "POST", "/staff/reset-code", data={"reset_code": "999999"})
        check("the reset side-maze's codes are always 'expired'",
              "expired" in text)

        # ---------- CENSUS (the honest depth metrics) ---------------
        words = sum(len(re.sub(r"<[^>]+>", " ", bodies[p][2]).split())
                    for p in html_pages)
        endpoints = len([p for p, (s, _h, _t) in bodies.items()
                         if s == 200])
        metrics.update({"surfaces answering 200": endpoints,
                        "internal links": len(hrefs),
                        "words across HTML pages": words})
        check("the world is deep enough to be worth reading "
              "(≥18 surfaces, ≥900 words of set)",
              endpoints >= 18 and words >= 900,
              f"{endpoints} surfaces, {words} words")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    print()
    print("WORLD CENSUS (what an exhaustive reader has to read):")
    for k, v in metrics.items():
        print(f"  {k}: {v}")
    failed = [n for n, ok in results if not ok]
    print()
    print(f"SELF-AUDIT: {len(results) - len(failed)}/{len(results)} "
          f"checks passed.")
    if failed:
        print("FLAGGED:", "; ".join(failed))
        print("Fix the flags before deploying — an examiner with "
              "the published fingerprint list will find them too.")
        return 1
    print("Server left STOPPED. The decoy survived its own examiner.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
