#!/usr/bin/env python3
"""
ledger.py — the Ledger: Iron Dome's cross-deployment intelligence layer.

One dome catches an attacker. The Ledger is where several domes'
memories meet, so the same attacker can be recognised at every door:

    CATCHES   each dome, on its own box, logs who probed it (state.py)
    REMEMBERS the Ledger imports those sightings, stitches them into
              ACTOR files, and enriches each address from LOCAL data
    BARS      the Shield Feed exports the proven-bad addresses, in a
              form a real site's firewall tooling can eat
    WARNS     three aimed alerts only (a known actor at the real
              door, a campaign sweeping the area, a watched name in
              the harvested lists) — everything else stays digest-tier

It also builds AUTHORITY PACKETS: one self-contained evidence file per
actor, with a SHA-256 manifest, that the owner may choose to hand to a
hosting provider's abuse desk or to law enforcement. Whether a packet
is ever sent, and to whom, is always the owner's decision — the Ledger
only prepares it.

THE RAILS (unchanged from the dome; see SAFETY.md):
    * Passive only. Every sighting in this database is a record of
      traffic that voluntarily arrived at a decoy the operator runs.
      The Ledger makes NO network calls: no lookups, no scans, no
      contact with any actor's machine, ever.
    * Enrichment reads LOCAL files only (a GeoIP/ASN database the
      operator supplies, or the bundled test fixture). Geolocation
      values are estimates of where the *infrastructure* sits, and
      are labelled as estimates, with their source, everywhere they
      are printed. An IP address is not a person.
    * Nothing here fires back. The worst the Ledger does to an
      attacker is remember him accurately.

Run it (operator-side, NOT on the decoy box — see DEPLOY.md):
    python3 ledger.py --import-dome /path/to/dome --site dome-a
    python3 ledger.py --import-jsonl sightings.jsonl --site shop-main \
        --site-kind protected
    python3 ledger.py --report
    python3 ledger.py --feed            # writes shield-feed.txt/.json
    python3 ledger.py --packet ACTOR-0001

Configuration lives in config.json under "ledger" (thresholds,
watchlist patterns, enrichment database path). The same
IRON_DOME_CONFIG environment override as the dome applies.

Only the Python standard library is used.
"""

import csv
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import statistics
import sys
from datetime import datetime, timedelta, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from alerts import AlertDispatcher          # noqa: E402  (path set above)
from state import SCORE_WEIGHTS, State      # noqa: E402

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
LEDGER_DEFAULTS = {
    # Shield Feed: an actor's address is listed when the actor touched
    # a canary, OR was seen at 2+ domes, OR scored at least this much.
    # One-probe tourists are excluded on purpose: a single rattled
    # door is background weather, and blocklists that cry wolf get
    # uninstalled. See shield_feed().
    "feed_score_threshold": 50,
    # An address with no sighting for this many days drops off the
    # feed on its own. Addresses get reassigned; hijacked machines get
    # cleaned. The Ledger's memory for patterns is long; its memory
    # for addresses is deliberately merciful.
    "feed_decay_days": 90,
    # "Known actor" for the at-the-door alert: a canary event, OR a
    # score at least this, OR sightings at 2+ domes. Anything less is
    # a stranger, and strangers at the real door are the real site's
    # own logs' business, not an alarm.
    "door_min_score": 25,
    # Campaign detector: the same path probed at >= campaign_min_domes
    # domes, >= campaign_min_hits times, inside this window (seconds).
    "campaign_window_seconds": 3600,
    "campaign_min_domes": 2,
    "campaign_min_hits": 6,
    # …and the spike must come from at least this many DISTINCT actor
    # clusters. One actor hammering two domes is a nuisance, not a
    # campaign — and a deception-aware visitor who has read this code
    # could otherwise manufacture a "campaign" alone to cry wolf
    # (Ledger poisoning, see HARDENING.md item 1).
    "campaign_min_actors": 2,
    # Intermediary recognition (borrowed infrastructure — web-archive
    # egress, URL scanners, screenshot services: the Cygient swarm's
    # traffic arrived wearing the Internet Archive's addresses).
    # Matched against LOCAL enrichment data only: substrings of the
    # provider/org name, and exact ip_class values. An intermediary
    # address is tagged, never becomes an actor, and never lists on
    # the Shield Feed. STARTER LIST — extend it from your own
    # enrichment data; an org name that merely contains a pattern is
    # a reason to look, and the tag is visible everywhere it applies.
    "intermediary_org_patterns": [],
    "intermediary_ip_classes": [],
    # Regexes for the protected business's staff login pattern
    # (e.g. ["^j\\.smith$", "smith"]). If a harvested username matches,
    # the dragnet may be getting personal — alert. Empty = disabled.
    "watchlist_patterns": [],
    # Local GeoIP/ASN database: a .json in the enrichment_fixture.json
    # shape, or a .csv with columns
    # network,country,region,city,asn,org,abuse_contact,ip_class.
    # Blank = enrichment skipped (and reports say so).
    "enrichment_db": "",
    # Where --feed writes shield-feed.txt / shield-feed.json, and
    # --packet writes its packet directories. Relative to paths.data_dir
    # unless absolute.
    "output_dir": "",
}


def load_config():
    path = os.environ.get(
        "IRON_DOME_CONFIG", os.path.join(BASE_DIR, "config.json"))
    with open(path) as f:
        cfg = json.load(f)
    return cfg, path


def ledger_cfg(cfg):
    merged = dict(LEDGER_DEFAULTS)
    merged.update(cfg.get("ledger", {}))
    return merged


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _clean(value, limit=500):
    """Same discipline as state.py/alerts.py: attacker-supplied text
    must not forge log lines or reach a terminal raw."""
    return "".join(ch for ch in str(value)
                   if ch == "\t" or (ord(ch) >= 32 and ord(ch) != 127)
                   )[:limit]


# ---------------------------------------------------------------------------
# Sighting kinds. Dome alert kinds (alerts.jsonl) map onto the dome's
# own scoring events (state.SCORE_WEIGHTS) so a Ledger score means the
# same thing as a dome score.
# ---------------------------------------------------------------------------
ALERT_KIND_MAP = {
    "SCANNER-PROBE": "scanner",
    "UNKNOWN-PATH": "probe",
    "LOGIN-PAGE-VIEW": "probe",
    "DOCS-VIEW": "probe",
    "LOGIN-ATTEMPT": "login_attempt",
    "MAZE-STEP": "maze_step",
    "RESET-ATTEMPT": "reset_attempt",
    "RESET-CODE": "reset_attempt",
    "BACKUP-LISTING": "listing_view",
    "CONFIG-VIEW": "config_view",
    "DECOY-FILE": "decoy_download",
    "CANARY-URL": "canary_url",
    "CANARY-CREDENTIAL": "canary_credential",
}
CANARY_KINDS = ("canary_url", "canary_credential")
PROBE_KINDS = ("probe", "scanner")


def sighting_weight(kind):
    return SCORE_WEIGHTS.get(kind, 1)


def _dedupe_key(s):
    raw = "\x1f".join(str(s.get(k, "") or "") for k in
                      ("site", "time", "ip", "kind", "path",
                       "username", "password", "detail"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------------------
# The store
# ---------------------------------------------------------------------------
class Ledger:
    """Sightings, actors, enrichments — one SQLite file, operator-side.

    Actors are a DERIVED view: stitch() rebuilds them from sightings
    deterministically, so the stitching rules can be re-run (and
    audited) at any time. Sightings are the evidence; actors are the
    current best reading of it.
    """

    def __init__(self, cfg):
        self.cfg = cfg
        self.lcfg = ledger_cfg(cfg)
        paths = cfg.get("paths", {})
        data_dir = os.path.join(
            BASE_DIR, paths.get("data_dir", "data"))
        self.ledger_dir = os.path.join(data_dir, "ledger")
        os.makedirs(self.ledger_dir, exist_ok=True)
        self.db_path = os.path.join(self.ledger_dir, "ledger.db")
        self._db = sqlite3.connect(self.db_path)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=30000")
        with self._db:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS sightings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedupe_key TEXT UNIQUE,
                    site TEXT, site_kind TEXT, time TEXT, ip TEXT,
                    kind TEXT, severity TEXT, path TEXT, ua TEXT,
                    detail TEXT, username TEXT, password TEXT,
                    maze_step INTEGER
                );
                CREATE TABLE IF NOT EXISTS actors (
                    id INTEGER PRIMARY KEY,
                    label TEXT, basis TEXT, confidence TEXT,
                    first_seen TEXT, last_seen TEXT,
                    score INTEGER NOT NULL DEFAULT 0,
                    fingerprint TEXT, tool_signature TEXT
                );
                CREATE TABLE IF NOT EXISTS actor_ips (
                    actor_id INTEGER, ip TEXT,
                    PRIMARY KEY (actor_id, ip)
                );
                CREATE TABLE IF NOT EXISTS actor_sites (
                    actor_id INTEGER, site TEXT,
                    PRIMARY KEY (actor_id, site)
                );
                CREATE TABLE IF NOT EXISTS actor_links (
                    actor_id INTEGER, other_actor_id INTEGER,
                    reason TEXT,
                    PRIMARY KEY (actor_id, other_actor_id)
                );
                CREATE TABLE IF NOT EXISTS enrichments (
                    ip TEXT PRIMARY KEY,
                    country TEXT, region TEXT, city TEXT,
                    asn TEXT, org TEXT, abuse_contact TEXT,
                    ip_class TEXT, source TEXT, enriched_at TEXT
                );
                CREATE TABLE IF NOT EXISTS imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT, source_desc TEXT, site TEXT,
                    added INTEGER, skipped INTEGER
                );
                CREATE TABLE IF NOT EXISTS intermediary_lists (
                    fingerprint TEXT, ip TEXT, site TEXT,
                    PRIMARY KEY (fingerprint, ip, site)
                );
                """)
            # --- migrations for databases created by earlier builds --
            # sightings.intermediary: this sighting arrived via
            # borrowed infrastructure (see intermediary_reason()).
            # actors.corroboration / actors.behaviour: the hardening
            # pass's per-actor labels (HARDENING.md items 1 and 3).
            self._ensure_column(
                "sightings", "intermediary",
                "ALTER TABLE sightings ADD COLUMN intermediary "
                "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(
                "actors", "corroboration",
                "ALTER TABLE actors ADD COLUMN corroboration TEXT")
            self._ensure_column(
                "actors", "behaviour",
                "ALTER TABLE actors ADD COLUMN behaviour TEXT")
        # Alert bookkeeping reuses the dome's own State + dispatcher —
        # same dedupe discipline, separate database, operator-side.
        self._alert_state = State(
            os.path.join(self.ledger_dir, "alert-state"))
        log_dir = os.path.join(
            BASE_DIR, paths.get("log_dir", "logs"), "ledger")
        self.alerts = AlertDispatcher(
            cfg.get("alerts", {}), log_dir, self._alert_state)

    def _ensure_column(self, table, column, ddl):
        cols = [r[1] for r in
                self._db.execute(f"PRAGMA table_info({table})")]
        if column not in cols:
            self._db.execute(ddl)

    def close(self):
        self._db.close()
        self._alert_state.close()

    # -- sightings ------------------------------------------------------
    def add_sightings(self, sightings):
        """Insert sightings, skipping exact duplicates (same site,
        time, IP, kind, path, credentials, detail). Returns
        (added, skipped, new_rows) — new_rows carry their DB ids."""
        added, skipped, new_rows = 0, 0, []
        with self._db:
            for s in sightings:
                s = dict(s)
                s.setdefault("site_kind", "dome")
                s["dedupe_key"] = _dedupe_key(s)
                cur = self._db.execute(
                    "INSERT OR IGNORE INTO sightings(dedupe_key, site, "
                    "site_kind, time, ip, kind, severity, path, ua, "
                    "detail, username, password, maze_step) VALUES("
                    "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (s["dedupe_key"], s.get("site", ""),
                     s["site_kind"], s.get("time", ""), s.get("ip", ""),
                     s.get("kind", "probe"), s.get("severity", ""),
                     _clean(s.get("path", ""), 300),
                     _clean(s.get("ua", ""), 300),
                     _clean(s.get("detail", "")),
                     _clean(s.get("username", ""), 200),
                     _clean(s.get("password", ""), 200),
                     s.get("maze_step")))
                if cur.rowcount:
                    added += 1
                    s["id"] = cur.lastrowid
                    new_rows.append(s)
                else:
                    skipped += 1
        return added, skipped, new_rows

    def record_import(self, source_desc, site, added, skipped):
        with self._db:
            self._db.execute(
                "INSERT INTO imports(time, source_desc, site, added, "
                "skipped) VALUES(?, ?, ?, ?, ?)",
                (now_iso(), source_desc, site, added, skipped))

    def all_sightings(self, site_kind=None):
        sql = "SELECT * FROM sightings"
        args = ()
        if site_kind:
            sql += " WHERE site_kind=?"
            args = (site_kind,)
        sql += " ORDER BY time, id"
        return [dict(r) for r in self._db.execute(sql, args)]

    def sightings_for_ips(self, ips):
        if not ips:
            return []
        marks = ",".join("?" * len(ips))
        return [dict(r) for r in self._db.execute(
            f"SELECT * FROM sightings WHERE ip IN ({marks}) "
            "ORDER BY time, id", tuple(ips))]

    # -- actors -----------------------------------------------------------
    def actors(self):
        return [dict(r) for r in self._db.execute(
            "SELECT * FROM actors ORDER BY score DESC, id")]

    def actor(self, label_or_id):
        row = self._db.execute(
            "SELECT * FROM actors WHERE label=? OR id=?",
            (str(label_or_id), label_or_id
             if str(label_or_id).isdigit() else -1)).fetchone()
        return dict(row) if row else None

    def actor_ips(self, actor_id):
        return [r["ip"] for r in self._db.execute(
            "SELECT ip FROM actor_ips WHERE actor_id=? ORDER BY ip",
            (actor_id,))]

    def actor_sites(self, actor_id):
        return [r["site"] for r in self._db.execute(
            "SELECT site FROM actor_sites WHERE actor_id=? "
            "ORDER BY site", (actor_id,))]

    def actor_for_ip(self, ip):
        row = self._db.execute(
            "SELECT a.* FROM actors a JOIN actor_ips ai "
            "ON ai.actor_id = a.id WHERE ai.ip=?", (ip,)).fetchone()
        return dict(row) if row else None

    # -- enrichments ------------------------------------------------------
    def enrichment(self, ip):
        row = self._db.execute(
            "SELECT * FROM enrichments WHERE ip=?", (ip,)).fetchone()
        return dict(row) if row else None

    def save_enrichment(self, ip, rec, source):
        with self._db:
            self._db.execute(
                "INSERT INTO enrichments(ip, country, region, city, "
                "asn, org, abuse_contact, ip_class, source, "
                "enriched_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET country=excluded.country,"
                " region=excluded.region, city=excluded.city, "
                "asn=excluded.asn, org=excluded.org, "
                "abuse_contact=excluded.abuse_contact, "
                "ip_class=excluded.ip_class, source=excluded.source, "
                "enriched_at=excluded.enriched_at",
                (ip, rec.get("country", ""), rec.get("region", ""),
                 rec.get("city", ""), rec.get("asn", ""),
                 rec.get("org", ""), rec.get("abuse_contact", ""),
                 rec.get("ip_class", ""), source, now_iso()))


# ---------------------------------------------------------------------------
# Importers — turning a dome's records into sightings.
#
# A "source" is one (site, ip) pair at one dome. Sightings are the raw
# events; sources are what stitch() reasons about.
# ---------------------------------------------------------------------------
def import_dome_dir(ledger, dome_dir, site):
    """Import from a dome's own directory: logs/alerts.jsonl (events),
    logs/requests.jsonl (user-agents + probe sequences), and
    data/state.db if present (credentials typed, maze depth — read
    read-only; the dome is never modified)."""
    sightings = []
    log_dir = os.path.join(dome_dir, "logs")
    alerts_path = os.path.join(log_dir, "alerts.jsonl")
    if os.path.exists(alerts_path):
        with open(alerts_path) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                kind = ALERT_KIND_MAP.get(e.get("kind", ""))
                if not kind:
                    continue
                sightings.append({
                    "site": site, "site_kind": "dome",
                    "time": e.get("time", ""), "ip": e.get("ip", ""),
                    "kind": kind, "severity": e.get("severity", ""),
                    "path": e.get("path", ""),
                    "detail": e.get("detail", "")})
    # user-agents: attach each IP's most frequent UA to its sightings
    ua_by_ip = {}
    req_path = os.path.join(log_dir, "requests.jsonl")
    if os.path.exists(req_path):
        with open(req_path) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ua = e.get("ua", "")
                if ua:
                    ua_by_ip.setdefault(e.get("ip", ""), {})
                    ua_by_ip[e["ip"]][ua] = \
                        ua_by_ip[e["ip"]].get(ua, 0) + 1
    best_ua = {ip: max(m, key=m.get) for ip, m in ua_by_ip.items() if m}
    for s in sightings:
        if not s.get("ua"):
            s["ua"] = best_ua.get(s["ip"], "")

    # credentials + maze depth from the dome's state DB (read-only)
    db_path = os.path.join(dome_dir, "data", "state.db")
    if os.path.exists(db_path):
        sightings.extend(_sightings_from_state_db(db_path, site))
    return sightings


def _sightings_from_state_db(db_path, site):
    """Pair up the dome's intel rows: a username row followed (same IP,
    'login' context) by a password row is one credential tried. Maze
    depth comes from the sessions table's high-water mark per IP."""
    out = []
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        pending_user = {}
        for r in db.execute(
                "SELECT * FROM intel ORDER BY id"):
            ip, field, value = r["ip"], r["field"], r["value"]
            if field == "username":
                pending_user[ip] = (value, r["time"])
            elif field == "password" and ip in pending_user:
                user, _t = pending_user.pop(ip)
                out.append({
                    "site": site, "site_kind": "dome",
                    "time": r["time"], "ip": ip,
                    "kind": "login_attempt", "severity": "medium",
                    "path": "/staff/login",
                    "detail": "credential pair harvested by the maze "
                              "(from the dome's intel log)",
                    "username": user, "password": value})
        for r in db.execute(
                "SELECT ip, MAX(max_step) AS depth, MIN(created) AS t "
                "FROM sessions GROUP BY ip"):
            if r["depth"]:
                out.append({
                    "site": site, "site_kind": "dome",
                    "time": r["t"] or "", "ip": r["ip"],
                    "kind": "maze_step", "severity": "medium",
                    "path": "/staff/verify",
                    "detail": f"deepest maze step reached: {r['depth']}",
                    "maze_step": r["depth"]})
    finally:
        db.close()
    return out


def import_jsonl(ledger, path, site, site_kind):
    """Import canonical sighting records (one JSON object per line).
    This is the format a protected site's logs are converted into, and
    the format one dome can export for another operator's Ledger.
    Fields: time, ip, kind, path, ua, detail, username, password,
    maze_step, severity — all optional except time/ip/kind."""
    sightings = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            e = json.loads(line)
            sightings.append({
                "site": site, "site_kind": site_kind,
                "time": e.get("time", ""), "ip": e.get("ip", ""),
                "kind": e.get("kind", "probe"),
                "severity": e.get("severity", ""),
                "path": e.get("path", ""), "ua": e.get("ua", ""),
                "detail": e.get("detail", ""),
                "username": e.get("username", ""),
                "password": e.get("password", ""),
                "maze_step": e.get("maze_step")})
    return sightings


# ---------------------------------------------------------------------------
# Stitching — grouping sightings into actors.
#
# Sources (one IP at one dome) are merged into one actor ONLY on:
#   * the same IP seen at several domes          — CERTAIN: an address
#     is an address; the actor behind it may change over months, but
#     sightings close in time from one address are one file.
#   * an identical CREDENTIAL-LIST FINGERPRINT   — STRONG: the ordered
#     set of username/password pairs a source tried. Attackers carry
#     one list to many targets; the same non-trivial list at two domes
#     is the same kit, almost certainly the same hand. (A single
#     trivial pair — admin/admin and friends — proves nothing and
#     never merges anyone.)
# Sources are NEVER merged on the tool signature alone (same
# user-agent + same probe order) — half the internet's bots share a
# toolkit. A shared tool signature is recorded as a POSSIBLE LINK
# between actor files: suggestive, labelled as such, nothing more.
# ---------------------------------------------------------------------------
TRIVIAL_PAIRS = {
    ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
    ("root", "root"), ("root", "toor"), ("user", "user"),
    ("test", "test"), ("admin", ""), ("", ""),
}


def credential_fingerprint(pairs):
    """pairs: ordered [(username, password), ...] one source tried.
    Returns (fingerprint_hash, is_strong)."""
    if not pairs:
        return None, False
    raw = json.dumps([[u, p] for u, p in pairs], ensure_ascii=False)
    fp = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
    strong = len(pairs) >= 2 or pairs[0] not in TRIVIAL_PAIRS
    return fp, strong


def tool_signature(ua, probe_paths):
    if not ua and not probe_paths:
        return None
    raw = json.dumps([ua, list(probe_paths)], ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


class _UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _source_stats(sightings):
    """Per (site, ip): ordered credential pairs, probe-path sequence,
    user-agent, event list."""
    sources = {}
    for s in sightings:
        if s["site_kind"] != "dome":
            continue
        key = (s["site"], s["ip"])
        st = sources.setdefault(key, {
            "pairs": [], "pair_seen": set(), "probe_paths": [],
            "path_seen": set(), "ua": "", "events": []})
        st["events"].append(s)
        if s.get("ua") and not st["ua"]:
            st["ua"] = s["ua"]
        if s["kind"] in PROBE_KINDS and s.get("path"):
            if s["path"] not in st["path_seen"]:
                st["path_seen"].add(s["path"])
                st["probe_paths"].append(s["path"])
        if s["kind"] == "login_attempt" and \
                (s.get("username") or s.get("password")):
            pair = (s.get("username", ""), s.get("password", ""))
            if pair not in st["pair_seen"]:
                st["pair_seen"].add(pair)
                st["pairs"].append(pair)
    return sources


def corroboration_label(n_domes, merged):
    """How much independent support an actor file has. This is the
    Ledger-poisoning defence made visible (HARDENING.md item 1): a
    stitch that rests on ONE dome's records can be manufactured by a
    deception-aware visitor feeding that dome a crafted list, so it
    is labelled unverified wherever it appears — actor file, report,
    feed decision, authority packet."""
    if n_domes >= 2:
        return ("corroborated — supported by " + str(n_domes) +
                " independent domes")
    if merged:
        return ("single-source stitch — UNVERIFIED (rests on one "
                "dome's records only)")
    return "single-source (one dome, one address — no stitch)"


# ---------------------------------------------------------------------------
# Behavioural signatures — the third possible-link signal.
#
# An actor's MANNER: how fast it knocks (median gap between its
# requests), which doors it tries (the breadth of scanner-dictionary
# paths it covers), and the rhythm of its walk through the maze.
# Two actors with near-identical manners AND at least one weak
# identity signal (a shared credential username, or addresses that
# were ever in the same /24) earn a POSSIBLE LINK labelled
# behavioural. Behaviour NEVER merges anyone — it is a mannerism,
# not an identity, and mannerisms are shared by every user of the
# same toolkit. Same discipline as the tool signature.
# ---------------------------------------------------------------------------
def _behaviour_signature(events):
    """events: one actor's dome sightings. Returns a signature dict,
    or None when there is too little timed activity to characterise
    (fewer than 4 timed events — a tourist has no manner to read)."""
    timed = sorted(t for t in (_parse(s["time"]) for s in events) if t)
    if len(timed) < 4:
        return None
    gaps = [(b - a).total_seconds()
            for a, b in zip(timed, timed[1:])]
    coverage = sorted({s["path"] for s in events
                       if s["kind"] in PROBE_KINDS and s.get("path")})
    maze_times = sorted(t for s in events if s["kind"] == "maze_step"
                        for t in [_parse(s["time"])] if t)
    rhythm = None
    if len(maze_times) >= 2:
        rhythm = statistics.median(
            (b - a).total_seconds()
            for a, b in zip(maze_times, maze_times[1:]))
    return {"cadence_seconds": statistics.median(gaps),
            "coverage": coverage,
            "rhythm_seconds": rhythm,
            "events": len(timed)}


def _close(a, b):
    """Are two timing medians 'the same manner'? Within ~30% of each
    other; two sub-second medians both count as machine-instant."""
    if a is None or b is None:
        return False
    if a == b:
        return True
    lo, hi = min(a, b), max(a, b)
    if lo <= 0:
        return hi <= 1.0
    return lo / hi >= 0.7


def _shared_subnet(ips_a, ips_b):
    """The first shared neighbourhood (/24 for IPv4, /64 for IPv6)
    between two address sets, as a string, or None."""
    for x in ips_a:
        for y in ips_b:
            try:
                ax = ipaddress.ip_address(x)
                ay = ipaddress.ip_address(y)
            except ValueError:
                continue
            if ax.version != ay.version:
                continue
            bits = 24 if ax.version == 4 else 64
            if ipaddress.ip_network(f"{x}/{bits}", strict=False) == \
                    ipaddress.ip_network(f"{y}/{bits}", strict=False):
                return f"{x}/{bits}"
    return None


def stitch(ledger):
    """Rebuild the actor tables from the sightings. Deterministic:
    the same sightings always produce the same actors."""
    sightings = ledger.all_sightings()
    sources = _source_stats(sightings)
    # Intermediary sources (borrowed infrastructure — a web archive's
    # egress browser, a URL scanner) NEVER become actors: the address
    # belongs to the borrowing service, not to whoever borrowed it.
    # Their sightings stay on file, tagged. Their credential-list
    # fingerprints are kept separately (intermediary_lists), so a
    # list seen arriving via an intermediary can still be recognised
    # when the same list arrives from an address of its own.
    intermediary_keys = {k for k in sources
                         if intermediary_reason(ledger, k[1])}
    intermediary_fps = {}
    for k in sorted(intermediary_keys):
        fp, _strong = credential_fingerprint(sources[k]["pairs"])
        if fp:
            intermediary_fps.setdefault(fp, []).append(k)
    keys = sorted(k for k in sources if k not in intermediary_keys)
    uf = _UnionFind()
    merge_reasons = {}   # (root_a, root_b) -> reason text

    def union(a, b, reason):
        ra, rb = uf.find(a), uf.find(b)
        if ra != rb:
            uf.union(a, b)
            merge_reasons.setdefault(uf.find(a), []).append(reason)

    # 1 — same IP at several domes (certain)
    by_ip = {}
    for k in keys:
        by_ip.setdefault(k[1], []).append(k)
    for ip, ks in by_ip.items():
        for other in ks[1:]:
            union(ks[0], other,
                  f"same address {ip} seen at {len(ks)} domes")

    # 2 — identical strong credential-list fingerprint (strong)
    by_fp = {}
    fingerprints = {}
    for k in keys:
        fp, strong = credential_fingerprint(sources[k]["pairs"])
        fingerprints[k] = fp
        if fp and strong:
            by_fp.setdefault(fp, []).append(k)
    for fp, ks in by_fp.items():
        for other in ks[1:]:
            union(ks[0], other,
                  "identical credential list tried at more than one "
                  "dome (fingerprint " + fp[:12] + "…)")

    # group sources by root
    groups = {}
    for k in keys:
        groups.setdefault(uf.find(k), []).append(k)

    # tool signatures for the possible-link pass
    sigs = {k: tool_signature(sources[k]["ua"],
                              sources[k]["probe_paths"]) for k in keys}

    with ledger._db:
        ledger._db.execute("DELETE FROM actors")
        ledger._db.execute("DELETE FROM actor_ips")
        ledger._db.execute("DELETE FROM actor_sites")
        ledger._db.execute("DELETE FROM actor_links")
        ledger._db.execute("DELETE FROM intermediary_lists")
        for fp, iks in intermediary_fps.items():
            for (site, ip) in iks:
                ledger._db.execute(
                    "INSERT OR IGNORE INTO intermediary_lists"
                    "(fingerprint, ip, site) VALUES(?, ?, ?)",
                    (fp, ip, site))
        # deterministic order: earliest first sighting, then key
        ordered = sorted(
            groups.values(),
            key=lambda ks: (min(s["time"] for k in ks
                                for s in sources[k]["events"]), ks[0]))
        actor_of_source = {}
        behaviour_by_actor = {}   # actor_id -> (signature, usernames)
        for idx, ks in enumerate(ordered, start=1):
            label = f"ACTOR-{idx:04d}"
            events = [s for k in ks for s in sources[k]["events"]]
            events.sort(key=lambda s: (s["time"], s["id"]))
            score = sum(sighting_weight(s["kind"]) for s in events)
            ips = sorted({k[1] for k in ks})
            sites = sorted({k[0] for k in ks})
            fps = {fingerprints[k] for k in ks if fingerprints[k]}
            reasons = merge_reasons.get(uf.find(ks[0]), [])
            if len(ks) == 1:
                basis = ("Seen at one dome (" + sites[0] + ") from one "
                         "address (" + ips[0] + ").")
                confidence = "single source"
            else:
                basis = ("Linked across " + str(len(sites)) +
                         " dome(s) and " + str(len(ips)) +
                         " address(es): " +
                         "; ".join(sorted(set(reasons))) + ".")
                confidence = ("strong" if any(
                    "credential list" in r for r in reasons)
                    else "certain (shared address)")
            behaviour = _behaviour_signature(events)
            usernames = {u for k in ks
                         for (u, _p) in sources[k]["pairs"] if u}
            cur = ledger._db.execute(
                "INSERT INTO actors(label, basis, confidence, "
                "first_seen, last_seen, score, fingerprint, "
                "tool_signature, corroboration, behaviour) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (label, basis, confidence,
                 events[0]["time"], events[-1]["time"], score,
                 sorted(fps)[0] if fps else None,
                 sigs[ks[0]],
                 corroboration_label(len(sites), len(ks) > 1),
                 json.dumps(behaviour) if behaviour else None))
            actor_id = cur.lastrowid
            behaviour_by_actor[actor_id] = (behaviour, usernames,
                                            ips)
            # actors.id is the rowid; label uses the same sequence
            ledger._db.execute(
                "UPDATE actors SET label=? WHERE id=?",
                (f"ACTOR-{actor_id:04d}", actor_id))
            for ip in ips:
                ledger._db.execute(
                    "INSERT INTO actor_ips(actor_id, ip) VALUES(?, ?)",
                    (actor_id, ip))
            for site in sites:
                ledger._db.execute(
                    "INSERT INTO actor_sites(actor_id, site) "
                    "VALUES(?, ?)", (actor_id, site))
            for k in ks:
                actor_of_source[k] = actor_id

        # 3 — possible links: shared tool signature, NEVER a merge
        by_sig = {}
        for k in keys:
            if sigs[k]:
                by_sig.setdefault(sigs[k], set()).add(actor_of_source[k])
        for sig, actor_ids in by_sig.items():
            ids = sorted(actor_ids)
            for i, a in enumerate(ids):
                for b in ids[i + 1:]:
                    ledger._db.execute(
                        "INSERT OR IGNORE INTO actor_links(actor_id, "
                        "other_actor_id, reason) VALUES(?, ?, ?)",
                        (a, b, "same tool signature (user-agent + "
                               "probe order) — suggestive only, NOT "
                               "merged: shared toolkits are common"))

        # 4 — possible links: behavioural similarity + a weak
        # identity signal, NEVER a merge. Manners alone link nobody
        # (every user of one toolkit knocks alike); manners plus a
        # shared username or a shared /24 are worth an operator's
        # glance, labelled for exactly what they are.
        actor_ids = sorted(behaviour_by_actor)
        for i, a in enumerate(actor_ids):
            sig_a, users_a, ips_a = behaviour_by_actor[a]
            if sig_a is None:
                continue
            for b in actor_ids[i + 1:]:
                sig_b, users_b, ips_b = behaviour_by_actor[b]
                if sig_b is None:
                    continue
                if not _close(sig_a["cadence_seconds"],
                              sig_b["cadence_seconds"]):
                    continue
                cov_a, cov_b = (set(sig_a["coverage"]),
                                set(sig_b["coverage"]))
                if not cov_a or not cov_b:
                    continue
                jaccard = len(cov_a & cov_b) / len(cov_a | cov_b)
                if jaccard < 0.6:
                    continue
                if sig_a["rhythm_seconds"] is not None and \
                        sig_b["rhythm_seconds"] is not None and \
                        not _close(sig_a["rhythm_seconds"],
                                   sig_b["rhythm_seconds"]):
                    continue
                weak = None
                shared_users = sorted(users_a & users_b)
                if shared_users:
                    weak = ("shared credential username(s): " +
                            ", ".join(shared_users[:3]))
                else:
                    subnet = _shared_subnet(ips_a, ips_b)
                    if subnet:
                        weak = ("addresses in the same neighbourhood "
                                "(" + subnet + ")")
                if not weak:
                    continue
                reason = ("behavioural similarity (request cadence "
                          "~" + str(round(
                              sig_a["cadence_seconds"], 1)) +
                          "s, matching path coverage) plus a weak "
                          "signal — " + weak + " — suggestive only, "
                          "NOT merged: behaviour is a mannerism, "
                          "not an identity")
                cur = ledger._db.execute(
                    "INSERT OR IGNORE INTO actor_links(actor_id, "
                    "other_actor_id, reason) VALUES(?, ?, ?)",
                    (a, b, reason))
                if not cur.rowcount:
                    # a tool-signature link already joins this pair;
                    # one row per pair — append, don't duplicate
                    ledger._db.execute(
                        "UPDATE actor_links SET reason = reason || "
                        "' ALSO: ' || ? WHERE actor_id=? AND "
                        "other_actor_id=?", (reason, a, b))
    return len(ordered)


def actor_detail(ledger, actor):
    """Everything the Ledger knows about one actor, assembled for the
    report / packet / feed."""
    sightings = ledger.sightings_for_ips(ledger.actor_ips(actor["id"]))
    dome = [s for s in sightings if s["site_kind"] == "dome"]
    protected = [s for s in sightings if s["site_kind"] == "protected"]
    pairs, seen = [], set()
    for s in dome:
        if s["kind"] == "login_attempt" and \
                (s.get("username") or s.get("password")):
            pair = (s.get("username", ""), s.get("password", ""))
            if pair not in seen:
                seen.add(pair)
                pairs.append(pair)
    depths = [s["maze_step"] for s in dome if s.get("maze_step")]
    canary = [s for s in dome if s["kind"] in CANARY_KINDS]
    links = [dict(r) for r in ledger._db.execute(
        "SELECT * FROM actor_links WHERE actor_id=? OR "
        "other_actor_id=?", (actor["id"], actor["id"]))]
    # The same credential list, seen arriving via borrowed
    # infrastructure: the list is linked in this file, the
    # intermediary's address is NOT — it identifies the borrowing
    # service, not the borrower.
    inter_matches = []
    if actor.get("fingerprint"):
        inter_matches = [dict(r) for r in ledger._db.execute(
            "SELECT ip, site FROM intermediary_lists "
            "WHERE fingerprint=? ORDER BY ip",
            (actor["fingerprint"],))]
    behaviour = None
    if actor.get("behaviour"):
        try:
            behaviour = json.loads(actor["behaviour"])
        except ValueError:
            behaviour = None
    return {
        "actor": actor,
        "ips": ledger.actor_ips(actor["id"]),
        "sites": ledger.actor_sites(actor["id"]),
        "sightings": dome,
        "protected_sightings": protected,
        "credentials": pairs,
        "maze_depth": max(depths) if depths else None,
        "maze_events": sum(1 for s in dome
                           if s["kind"] == "maze_step"),
        "canary_events": canary,
        "links": links,
        "corroboration": actor.get("corroboration") or "",
        "intermediary_matches": inter_matches,
        "behaviour": behaviour,
        "enrichments": {ip: ledger.enrichment(ip)
                        for ip in ledger.actor_ips(actor["id"])},
    }


# ---------------------------------------------------------------------------
# Enrichment — LOCAL data only. Two loaders:
#   .json  the shape of enrichment_fixture.json ({"entries": {ip: rec}})
#   .csv   network,country,region,city,asn,org,abuse_contact,ip_class
# Every stored value carries its source string, and the fixture's
# source string says FIXTURE in it — honesty is data-driven: whatever
# file the operator points at is what the outputs name.
# ---------------------------------------------------------------------------
def load_enrichment_db(path):
    """Returns (lookup_fn, source_label). lookup_fn(ip) -> rec or None."""
    if path.endswith(".json"):
        with open(path) as f:
            data = json.load(f)
        entries = data.get("entries", {})
        if data.get("_fixture"):
            source = ("FIXTURE DATA (" + os.path.basename(path) +
                      ") — test values only, not real-world data")
        else:
            source = "operator database: " + os.path.basename(path)

        def lookup(ip, _entries=entries):
            return _entries.get(ip)
        return lookup, source

    if path.endswith(".csv"):
        nets = []
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                try:
                    net = ipaddress.ip_network(row["network"].strip())
                except (KeyError, ValueError):
                    continue
                nets.append((net, {
                    "country": row.get("country", "").strip(),
                    "region": row.get("region", "").strip(),
                    "city": row.get("city", "").strip(),
                    "asn": row.get("asn", "").strip(),
                    "org": row.get("org", "").strip(),
                    "abuse_contact": row.get("abuse_contact", "").strip(),
                    "ip_class": row.get("ip_class", "").strip()}))
        source = "operator database: " + os.path.basename(path)

        def lookup(ip, _nets=nets):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return None
            best = None
            for net, rec in _nets:
                if addr in net and (best is None or
                                    net.prefixlen > best[0].prefixlen):
                    best = (net, rec)
            return best[1] if best else None
        return lookup, source

    raise ValueError(
        "enrichment_db must be a .json or .csv file: " + path)


def _enrichment_lookup(ledger):
    """Resolve the configured LOCAL enrichment database once.
    Returns (lookup_fn, source_label) or (None, None) when no
    database is configured."""
    path = ledger.lcfg.get("enrichment_db", "")
    if not path:
        return None, None
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    return load_enrichment_db(path)


def enrich(ledger, force=False):
    """Enrich every actor IP from the configured LOCAL database.
    Returns (enriched_count, source_label or None)."""
    lookup, source = _enrichment_lookup(ledger)
    if lookup is None:
        return 0, None
    count = 0
    for actor in ledger.actors():
        for ip in ledger.actor_ips(actor["id"]):
            if not force and ledger.enrichment(ip):
                continue
            rec = lookup(ip)
            if rec:
                ledger.save_enrichment(ip, rec, source)
                count += 1
    return count, source


def enrich_sightings(ledger):
    """Enrich EVERY sighting address (not just actor addresses).
    Intermediary recognition reads enrichment, and it has to happen
    before stitching decides what may become an actor at all."""
    lookup, source = _enrichment_lookup(ledger)
    if lookup is None:
        return 0
    count = 0
    ips = [r["ip"] for r in ledger._db.execute(
        "SELECT DISTINCT ip FROM sightings")]
    for ip in ips:
        if ledger.enrichment(ip):
            continue
        rec = lookup(ip)
        if rec:
            ledger.save_enrichment(ip, rec, source)
            count += 1
    return count


# ---------------------------------------------------------------------------
# Intermediaries — borrowed infrastructure.
#
# Some traffic arrives wearing a third party's address: an AI agent
# borrowing a web archive's browser (the Cygient pattern), a URL
# scanner fetching a page for its user, a screenshot service. The
# BEHAVIOUR is real and is recorded; the ADDRESS belongs to the
# borrowing service, and attributing the behaviour to it would be
# the Ledger's most embarrassing possible packet. So an address the
# operator's enrichment data identifies as an intermediary class is
# tagged: its sightings stay on file and searchable, but the address
# never becomes an actor, never lists on the Shield Feed, and is
# described everywhere as borrowed infrastructure.
# ---------------------------------------------------------------------------
def intermediary_reason(ledger, ip):
    """Why this address counts as borrowed infrastructure, or None.
    Reads LOCAL enrichment only (org-name patterns and ip_class
    values from config) — no network, no guessing."""
    rec = ledger.enrichment(ip)
    if not rec:
        return None
    org = (rec.get("org") or "").lower()
    for pat in ledger.lcfg.get("intermediary_org_patterns", []):
        if pat and pat.lower() in org:
            return ("provider name '" + str(rec.get("org")) +
                    "' matches the intermediary pattern '" +
                    str(pat) + "'")
    cls = (rec.get("ip_class") or "").lower()
    for c in ledger.lcfg.get("intermediary_ip_classes", []):
        if c and c.lower() == cls:
            return ("address class '" + str(rec.get("ip_class")) +
                    "' is configured as an intermediary class")
    return None


def tag_intermediaries(ledger):
    """(Re)tag every sighting whose address is an intermediary.
    Returns how many sightings are tagged."""
    ips = [r["ip"] for r in ledger._db.execute(
        "SELECT DISTINCT ip FROM sightings")]
    tagged = 0
    with ledger._db:
        for ip in ips:
            flag = 1 if intermediary_reason(ledger, ip) else 0
            cur = ledger._db.execute(
                "UPDATE sightings SET intermediary=? WHERE ip=?",
                (flag, ip))
            if flag:
                tagged += cur.rowcount
    return tagged


# ---------------------------------------------------------------------------
# The Shield Feed — blocklist-ready addresses.
#
# An address is listed only when its actor earned it:
#   * touched a canary (no innocent explanation), OR
#   * was seen at 2+ domes (a pattern, not an accident), OR
#   * scored at/above the configured threshold.
# One-probe tourists are excluded — they are the weather, and a feed
# that lists the weather gets uninstalled. Decay is PER ADDRESS: an
# address with no sighting inside feed_decay_days drops off, even if
# its actor was seen elsewhere recently from a different address.
# ---------------------------------------------------------------------------
# One more rule, the poisoning gate: an actor whose ONLY claim is a
# credential-fingerprint stitch resting on ONE dome's records — no
# canary touch, no protected-site appearance — does not list. That
# pattern is exactly what a deception-aware visitor manufactures by
# feeding one dome a crafted list (the list stitches two addresses
# together and inflates the score past the threshold). Corroboration
# is cheap for a real repeat offender — he shows up somewhere else,
# or touches something — and impossible to fake from one dome alone.
# Withheld actors are reported (feed_withheld), never silently
# dropped: the operator should see the gate working.
# ---------------------------------------------------------------------------
def _feed_analysis(ledger):
    lcfg = ledger.lcfg
    threshold = int(lcfg["feed_score_threshold"])
    decay_days = int(lcfg["feed_decay_days"])
    cutoff = datetime.now(timezone.utc) - timedelta(days=decay_days)
    entries = []
    withheld = []
    for actor in ledger.actors():
        detail = actor_detail(ledger, actor)
        reasons = []
        if detail["canary_events"]:
            reasons.append("touched a canary tripwire")
        if len(detail["sites"]) >= 2:
            reasons.append("seen at " + str(len(detail["sites"])) +
                           " domes")
        if actor["score"] >= threshold:
            reasons.append("threat score " + str(actor["score"]) +
                           " (threshold " + str(threshold) + ")")
        if not reasons:
            continue
        if len(detail["sites"]) == 1 and len(detail["ips"]) >= 2 \
                and actor.get("confidence") == "strong" \
                and not detail["canary_events"] \
                and not detail["protected_sightings"]:
            withheld.append({
                "actor": actor["label"], "ips": detail["ips"],
                "score": actor["score"],
                "reason": "single-source credential-fingerprint "
                          "stitch: one dome only, no canary touch, "
                          "no protected-site appearance — withheld "
                          "pending corroboration (Ledger poisoning "
                          "defence)"})
            continue
        # per-address freshness
        last_by_ip = {}
        first_by_ip = {}
        for s in detail["sightings"]:
            t = _parse(s["time"])
            if t is None:
                continue
            if s["ip"] not in last_by_ip or t > last_by_ip[s["ip"]]:
                last_by_ip[s["ip"]] = t
            if s["ip"] not in first_by_ip or t < first_by_ip[s["ip"]]:
                first_by_ip[s["ip"]] = t
        for ip in detail["ips"]:
            last = last_by_ip.get(ip)
            if last is None or last < cutoff:
                continue  # decayed: quiet too long, off the list
            entries.append({
                "ip": ip, "actor": actor["label"],
                "score": actor["score"], "reasons": reasons,
                "corroboration": detail["corroboration"],
                "first_seen": first_by_ip[ip].isoformat(
                    timespec="seconds"),
                "last_seen": last.isoformat(timespec="seconds"),
                "domes": len(detail["sites"])})
    entries.sort(key=lambda e: (-e["score"], e["ip"]))
    return entries, withheld


def feed_entries(ledger):
    return _feed_analysis(ledger)[0]


def feed_withheld(ledger):
    """Actors the poisoning gate kept OFF the feed, with the reason.
    Transparency is the point: a gate nobody can see working will be
    assumed broken — or bypassed."""
    return _feed_analysis(ledger)[1]


def write_feed(ledger, out_dir=None):
    lcfg = ledger.lcfg
    if out_dir is None:
        out_dir = lcfg.get("output_dir", "")
        if not out_dir:
            out_dir = os.path.join(
                BASE_DIR, ledger.cfg.get("paths", {}).get(
                    "data_dir", "data"))
        elif not os.path.isabs(out_dir):
            out_dir = os.path.join(BASE_DIR, out_dir)
    os.makedirs(out_dir, exist_ok=True)
    entries = feed_entries(ledger)
    txt_path = os.path.join(out_dir, "shield-feed.txt")
    json_path = os.path.join(out_dir, "shield-feed.json")
    with open(txt_path, "w") as f:
        f.write("# Iron Dome — Shield Feed\n")
        f.write("# Addresses that earned a block: canary touch, "
                "multi-dome pattern, or high threat score.\n")
        f.write("# Entries expire after " +
                str(lcfg["feed_decay_days"]) +
                " quiet days. Generated " + now_iso() + ".\n")
        for e in entries:
            f.write(e["ip"] + "\n")
    with open(json_path, "w") as f:
        json.dump({
            "generated": now_iso(),
            "score_threshold": int(lcfg["feed_score_threshold"]),
            "decay_days": int(lcfg["feed_decay_days"]),
            "entries": entries,
            "withheld_single_source": feed_withheld(ledger)}, f,
            indent=2)
        f.write("\n")
    return txt_path, json_path, entries


# ---------------------------------------------------------------------------
# Owner alerts — three triggers ONLY (the owner's design). Everything
# else is digest-tier noise and stays there. All three go through the
# dome's own AlertDispatcher, so dedupe and delivery discipline are
# identical to the dome's.
# ---------------------------------------------------------------------------
def check_watchlist(ledger, new_sightings):
    """(c) A WATCHED NAME IN THEIR LISTS: a harvested username matches
    a configured pattern for the protected business's staff logins."""
    patterns = [p for p in ledger.lcfg.get("watchlist_patterns", [])
                if p]
    if not patterns:
        return 0
    compiled = [re.compile(p) for p in patterns]
    fired = 0
    for s in new_sightings:
        user = s.get("username", "")
        if not user or s["kind"] != "login_attempt":
            continue
        for pat, raw in zip(compiled, patterns):
            if pat.search(user):
                ledger.alerts.emit(
                    "WATCHLIST-NAME", "medium", s["ip"], s.get(
                        "path", ""),
                    "username '" + user + "' tried at " + s["site"] +
                    " matches the protected business's staff pattern '" +
                    raw + "' — the dragnet may be getting personal")
                fired += 1
                break
    return fired


# What a probed path is *for* — the plain-language software class a
# campaign alert names. Deliberately coarse: the alert tells the owner
# what kind of door is being rattled across the area, not a CVE essay.
PATH_CLASSES = [
    ("/.env", "configuration and secret files (.env)"),
    ("/.git", "source-code repository files (.git)"),
    ("/wp-", "WordPress sites"),
    ("phpmyadmin", "phpMyAdmin database panels"),
    ("/actuator", "Java/Spring management endpoints (actuator)"),
    ("/vendor/phpunit", "PHP development tools left exposed"),
    ("/.aws", "cloud credential files (.aws)"),
    ("/xmlrpc", "WordPress XML-RPC endpoints"),
]


def path_class(path):
    for needle, label in PATH_CLASSES:
        if needle in path:
            return label
    return "web server paths"


def check_campaigns(ledger):
    """(b) A CAMPAIGN IN THE AREA: the same path probed at several
    domes, many times, inside a short window, by at least
    campaign_min_actors DISTINCT actor clusters — a wave moving
    through, worth warning every protected owner about the same
    day. (The actor-cluster requirement is a poisoning defence:
    one actor hammering is a nuisance, not a wave, and a lone
    visitor must not be able to manufacture a campaign.)"""
    window = int(ledger.lcfg["campaign_window_seconds"])
    min_domes = int(ledger.lcfg["campaign_min_domes"])
    min_hits = int(ledger.lcfg["campaign_min_hits"])
    min_actors = int(ledger.lcfg.get("campaign_min_actors", 2))
    by_path = {}
    for s in ledger.all_sightings(site_kind="dome"):
        if s["kind"] in PROBE_KINDS and s.get("path"):
            by_path.setdefault(s["path"], []).append(s)
    fired = 0
    for path, hits in sorted(by_path.items()):
        timed = sorted(((_parse(h["time"]), h) for h in hits
                        if _parse(h["time"])),
                       key=lambda x: x[0])
        for i in range(len(timed)):
            j = i
            domes = set()
            while j < len(timed) and \
                    (timed[j][0] - timed[i][0]).total_seconds() <= window:
                domes.add(timed[j][1]["site"])
                j += 1
            if j - i >= min_hits and len(domes) >= min_domes:
                # …and the hits must belong to at least
                # campaign_min_actors DISTINCT actor clusters.
                # One actor hammering from several addresses is a
                # nuisance with a loud voice, not a wave — and a
                # lone visitor must not be able to manufacture a
                # "campaign" to cry wolf with (poisoning defence).
                actor_ids = set()
                for _t, h in timed[i:j]:
                    a = ledger.actor_for_ip(h["ip"])
                    if a:
                        actor_ids.add(a["id"])
                if len(actor_ids) < min_actors:
                    continue
                ledger.alerts.emit(
                    "CAMPAIGN", "medium", "-",
                    path,
                    "campaign in the area: " + path + " (" +
                    path_class(path) + ") probed " + str(j - i) +
                    " times across " + str(len(domes)) +
                    " domes by " + str(len(actor_ids)) +
                    " distinct actors inside " +
                    str(window // 60) + " minutes — if the protected "
                    "site uses this software, check its locks today")
                fired += 1
                break
    return fired


def check_door(ledger, new_sightings):
    """(a) A KNOWN ACTOR AT THE REAL DOOR: a protected-site sighting
    whose address belongs to an actor with real Ledger history (a
    canary event, a solid score, or multi-dome presence)."""
    minimum = int(ledger.lcfg["door_min_score"])
    fired = 0
    seen_ips = set()
    for s in new_sightings:
        if s["site_kind"] != "protected" or s["ip"] in seen_ips:
            continue
        seen_ips.add(s["ip"])
        actor = ledger.actor_for_ip(s["ip"])
        if not actor:
            continue
        detail = actor_detail(ledger, actor)
        qualifies = bool(detail["canary_events"]) or \
            actor["score"] >= minimum or len(detail["sites"]) >= 2
        if not qualifies:
            continue
        ledger.alerts.emit(
            "KNOWN-ACTOR-AT-DOOR", "high", s["ip"], s.get("path", ""),
            "known actor " + actor["label"] + " (score " +
            str(actor["score"]) + ", seen at " +
            ", ".join(detail["sites"]) +
            ("; touched a canary" if detail["canary_events"] else "") +
            ") appeared at the protected site " + s["site"] +
            " — this address has a history; it was not a stranger")
        fired += 1
    return fired


def run_import(ledger, sightings, source_desc, site):
    """The full import rhythm: store, enrich every address, tag the
    intermediaries, stitch, enrich the actors, then run the three
    aimed-alert checks over what just arrived."""
    added, skipped, new_rows = ledger.add_sightings(sightings)
    ledger.record_import(source_desc, site, added, skipped)
    enrich_sightings(ledger)
    tag_intermediaries(ledger)
    stitch(ledger)
    enrich(ledger)
    check_watchlist(ledger, new_rows)
    check_campaigns(ledger)
    check_door(ledger, new_rows)
    return added, skipped


# ---------------------------------------------------------------------------
# Plain-language rendering (the report.py voice)
# ---------------------------------------------------------------------------
def describe_sighting(s):
    kind = s["kind"]
    where = ("the protected site " if s["site_kind"] == "protected"
             else "dome ") + s["site"]
    if kind == "login_attempt" and (s.get("username") or
                                    s.get("password")):
        return (f"tried username '{s.get('username', '')}' with "
                f"password '{s.get('password', '')}' at the staff "
                f"login of {where}")
    if kind == "canary_credential":
        return f"SPENT A PLANTED CANARY PASSWORD at {where}"
    if kind == "canary_url":
        return f"touched a secret canary URL at {where}"
    if kind == "decoy_download":
        return f"downloaded a decoy file ({s.get('path', '')}) " \
               f"from {where}"
    if kind == "maze_step":
        depth = (f" (deepest step {s['maze_step']})"
                 if s.get("maze_step") else "")
        return f"walked a step deeper into the maze at {where}{depth}"
    if kind in PROBE_KINDS:
        return f"probed {s.get('path', '')} at {where}"
    return f"{kind} at {where} ({s.get('path', '')})"


def geo_line(rec):
    """One enrichment record as a sentence — always labelled an
    estimate of the infrastructure, always naming its source."""
    if not rec:
        return "no local enrichment data for this address"
    bits = [b for b in (rec.get("city"), rec.get("region"),
                        rec.get("country")) if b]
    place = ", ".join(bits) if bits else "unknown location"
    org = rec.get("org") or "unknown provider"
    asn = rec.get("asn") or "unknown ASN"
    cls = rec.get("ip_class") or "unknown class"
    return (f"infrastructure geolocates to {place} (ESTIMATE — this "
            f"locates the network equipment, not the person); "
            f"provider: {org} ({asn}, {cls}); abuse contact: "
            f"{rec.get('abuse_contact') or 'not listed'}; "
            f"source: {rec.get('source')}")


def build_ledger_report(ledger):
    actors = ledger.actors()
    entries = feed_entries(ledger)
    sightings = ledger.all_sightings()
    domes = sorted({s["site"] for s in sightings
                    if s["site_kind"] == "dome"})
    out = ["IRON DOME — THE LEDGER (all domes, one memory)",
           f"Generated: {now_iso()}", ""]
    out.append(f"Domes reporting: {len(domes)}"
               f" ({', '.join(domes) if domes else 'none yet'})")
    out.append(f"Sightings on file: {len(sightings)}")
    out.append(f"Actors stitched together: {len(actors)}")
    out.append(f"Addresses on the Shield Feed right now: "
               f"{len(entries)}")
    out.append("")
    if not actors:
        out.append("No actors yet. The Ledger is quiet — import a "
                   "dome's logs and it will start remembering.")
        return "\n".join(out) + "\n"
    out.append("Actors, worst first:")
    for a in actors:
        d = actor_detail(ledger, a)
        canary = (" — TOUCHED A CANARY" if d["canary_events"] else "")
        depth = (f", maze depth {d['maze_depth']}"
                 if d["maze_depth"] else "")
        out.append(
            f"  - {a['label']}: score {a['score']}, "
            f"{len(d['ips'])} address(es) "
            f"({', '.join(d['ips'])}), domes: "
            f"{', '.join(d['sites'])}, {a['first_seen']} → "
            f"{a['last_seen']}{depth}{canary}")
        out.append(f"      basis: {a['basis']} "
                   f"[confidence: {a['confidence']}]")
        out.append(f"      corroboration: {d['corroboration']}")
        if d["intermediary_matches"]:
            out.append(
                "      the same credential list also arrived via "
                "borrowed infrastructure (" +
                ", ".join(m["ip"] for m in
                          d["intermediary_matches"]) +
                ") — that traffic is linked by its list only; the "
                "intermediary's address identifies the borrowing "
                "service, not the borrower")
        for ip in d["ips"]:
            out.append(f"      {ip}: {geo_line(d['enrichments'][ip])}")
        for link in d["links"]:
            other = (link["other_actor_id"]
                     if link["actor_id"] == a["id"]
                     else link["actor_id"])
            out.append(f"      possible link to actor #{other}: "
                       f"{link['reason']}")
    withheld = feed_withheld(ledger)
    if withheld:
        out.append("")
        out.append("Withheld from the Shield Feed by the poisoning "
                   "gate (single-source stitches awaiting "
                   "corroboration):")
        for w in withheld:
            out.append(f"  - {w['actor']}: {', '.join(w['ips'])} "
                       f"(score {w['score']}) — {w['reason']}")
    tagged = [dict(r) for r in ledger._db.execute(
        "SELECT ip, COUNT(*) AS n, COUNT(DISTINCT site) AS sites "
        "FROM sightings WHERE intermediary=1 GROUP BY ip "
        "ORDER BY n DESC")]
    if tagged:
        out.append("")
        out.append("Borrowed infrastructure (intermediaries) — "
                   "recorded, never blamed:")
        for t in tagged:
            out.append(
                f"  - {t['ip']}: {t['n']} sighting(s) across "
                f"{t['sites']} dome(s) arrived via this address "
                f"({intermediary_reason(ledger, t['ip'])}). It is "
                "a shared service's egress address: the actor "
                "behind the traffic is not identified by it, it "
                "forms no actor file, and it never lists on the "
                "Shield Feed.")
    out.append("")
    out.append("Plain-language read: an actor file is a pattern, not "
               "a person. Addresses are infrastructure — often rented "
               "or hijacked — and geolocation is an estimate of where "
               "the equipment sits. What the Ledger swears to is the "
               "behaviour: who knocked, where, with what list, and "
               "what they touched.")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# The authority packet — one actor, self-contained, hash-manifested.
# ---------------------------------------------------------------------------
def build_packet(ledger, label):
    actor = ledger.actor(label)
    if not actor:
        return None
    d = actor_detail(ledger, actor)
    out_dir = ledger.lcfg.get("output_dir", "")
    if not out_dir:
        out_dir = os.path.join(
            BASE_DIR, ledger.cfg.get("paths", {}).get("data_dir",
                                                      "data"))
    elif not os.path.isabs(out_dir):
        out_dir = os.path.join(BASE_DIR, out_dir)
    packet_dir = os.path.join(out_dir, "packets", actor["label"])
    os.makedirs(packet_dir, exist_ok=True)

    lines = []
    lines.append("IRON DOME — AUTHORITY PACKET")
    lines.append("Evidence summary prepared by the operator of a "
                 "passive defensive honeypot network (Iron Dome).")
    lines.append("Prepared: " + now_iso())
    lines.append("")
    lines.append("WHAT THIS IS")
    lines.append(
        "Every record below describes traffic that voluntarily "
        "arrived at decoy websites the operator runs (honeypots: "
        "fictional businesses with no real data, no real accounts, "
        "and nothing to steal). The system is passive: it serves "
        "decoy pages, logs what arrives, and never connects to, "
        "scans, or accesses any visitor's computer. This packet "
        "summarises one stitched 'actor' — a pattern of activity "
        "linked by the rules stated below — for the operator to "
        "share, at the operator's sole discretion, with a hosting "
        "provider's abuse desk or a law-enforcement agency.")
    lines.append("")
    lines.append("THE ACTOR: " + actor["label"])
    lines.append("Stitching basis: " + actor["basis"])
    lines.append("Stitching confidence: " + actor["confidence"] +
                 " (exact address match = certain; identical "
                 "credential list = strong; tool signature alone is "
                 "NEVER used to merge — see possible links)")
    lines.append("Corroboration: " + d["corroboration"])
    if d["corroboration"].startswith("single-source stitch"):
        lines.append(
            "SINGLE-SOURCE — TREAT AS UNVERIFIED: this actor's "
            "stitch rests on one dome's records alone, with no "
            "independent corroboration. A deception-aware visitor "
            "can manufacture exactly this pattern by feeding one "
            "dome a crafted credential list (Ledger poisoning). Do "
            "not act on this file without a second source.")
    lines.append(f"First seen: {actor['first_seen']}   "
                 f"Last seen: {actor['last_seen']}   "
                 f"Total threat score: {actor['score']}")
    lines.append(f"Domes visited: {', '.join(d['sites'])}")
    if d["protected_sightings"]:
        lines.append("ALSO APPEARED AT THE PROTECTED (REAL) SITE: " +
                     ", ".join(sorted({s['site'] for s in
                                       d['protected_sightings']})))
    if d["maze_depth"]:
        lines.append(f"Deepest maze step reached: {d['maze_depth']}")
    if d["links"]:
        lines.append("Possible links (suggestive only, NOT merged):")
        for link in d["links"]:
            other = (link["other_actor_id"]
                     if link["actor_id"] == actor["id"]
                     else link["actor_id"])
            lines.append(f"  - actor #{other}: {link['reason']}")
    lines.append("")
    lines.append("INFRASTRUCTURE (addresses this actor used)")
    for ip in d["ips"]:
        lines.append(f"  {ip}")
        lines.append(f"    {geo_line(d['enrichments'][ip])}")
    if d["intermediary_matches"]:
        lines.append("The same credential list was also seen "
                     "arriving via BORROWED INFRASTRUCTURE:")
        for m in d["intermediary_matches"]:
            lines.append(
                f"  {m['ip']} (at {m['site']}) — a shared service's "
                "egress address (web archive / scanner class). The "
                "actor behind that traffic is not identified by "
                "this address; it is recorded here only because "
                "the credential list matches this actor's.")
    lines.append("")
    lines.append("TIMELINE (all times UTC)")
    timeline = sorted(d["sightings"] + d["protected_sightings"],
                      key=lambda s: (s["time"], s["id"]))
    for s in timeline:
        lines.append(f"  [{s['time']}] {s['ip']} — "
                     f"{describe_sighting(s)}")
    lines.append("")
    if d["canary_events"]:
        lines.append("CANARY EVENTS (planted tripwires — no "
                     "legitimate visitor can trigger these)")
        for s in d["canary_events"]:
            lines.append(f"  [{s['time']}] {describe_sighting(s)}")
        lines.append("")
    lines.append("CREDENTIAL FINGERPRINT")
    if actor["fingerprint"]:
        lines.append("SHA-256 of the ordered credential list: " +
                     actor["fingerprint"])
    lines.append("The full list is in the appendix file "
                 "(appendix-sightings.jsonl carries every raw "
                 "sighting, credentials included). The credentials "
                 "are ATTACKER-SUPPLIED DATA: they are what this "
                 "actor typed into a decoy login. They are evidence "
                 "of the actor's toolkit, not of any real account.")
    if d["credentials"]:
        lines.append("Pairs tried (username / password):")
        for u, p in d["credentials"]:
            lines.append(f"  - {u} / {p}")
    lines.append("")
    lines.append("FILES IN THIS PACKET")
    lines.append("  packet.txt                 this summary")
    lines.append("  appendix-sightings.jsonl every raw sighting for "
                 "this actor, as recorded")
    lines.append("  manifest.json              SHA-256 of each file "
                 "above, for chain-of-custody verification")
    lines.append("")
    lines.append("A NOTE ON LIMITS")
    lines.append(
        "An IP address identifies a network connection, not a "
        "person; addresses are routinely rented servers, VPN exits, "
        "or compromised machines belonging to third parties. "
        "Geolocation figures are estimates of where the "
        "infrastructure is registered/situated, sourced as labelled, "
        "and are not the location of any individual. The operator "
        "makes no claim about the identity of the person or persons "
        "behind this activity — only about the activity itself, "
        "which the attached records document.")
    packet_text = "\n".join(lines) + "\n"

    appendix = "".join(
        json.dumps({k: s.get(k) for k in
                    ("site", "site_kind", "time", "ip", "kind",
                     "severity", "path", "ua", "detail", "username",
                     "password", "maze_step")}) + "\n"
        for s in timeline)

    packet_path = os.path.join(packet_dir, "packet.txt")
    appendix_path = os.path.join(packet_dir, "appendix-sightings.jsonl")
    with open(packet_path, "w") as f:
        f.write(packet_text)
    with open(appendix_path, "w") as f:
        f.write(appendix)
    manifest = {
        "actor": actor["label"],
        "generated": now_iso(),
        "files": {
            "packet.txt": hashlib.sha256(
                packet_text.encode()).hexdigest(),
            "appendix-sightings.jsonl": hashlib.sha256(
                appendix.encode()).hexdigest(),
        },
        "note": "SHA-256 of every other file in this packet, so any "
                "later alteration is detectable. Verify with: "
                "sha256sum -c <(python3 -c \"import json;"
                "m=json.load(open('manifest.json'));"
                "[print(v+'  '+k) for k,v in m['files'].items()]\")",
    }
    with open(os.path.join(packet_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    return packet_dir


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv):
    cfg, _path = load_config()
    ledger = Ledger(cfg)
    try:
        if "--import-dome" in argv:
            i = argv.index("--import-dome")
            dome_dir = argv[i + 1]
            site = argv[argv.index("--site") + 1] \
                if "--site" in argv else os.path.basename(
                    os.path.abspath(dome_dir))
            sightings = import_dome_dir(ledger, dome_dir, site)
            added, skipped = run_import(
                ledger, sightings,
                "dome directory " + dome_dir, site)
            print(f"Imported from {dome_dir} as '{site}': "
                  f"{added} new sighting(s), {skipped} duplicate(s) "
                  f"skipped.")
            return 0
        if "--import-jsonl" in argv:
            i = argv.index("--import-jsonl")
            path = argv[i + 1]
            site = argv[argv.index("--site") + 1] \
                if "--site" in argv else "imported"
            kind = "dome"
            if "--site-kind" in argv:
                kind = argv[argv.index("--site-kind") + 1]
            sightings = import_jsonl(ledger, path, site, kind)
            added, skipped = run_import(
                ledger, sightings, "jsonl file " + path, site)
            print(f"Imported {path} as '{site}' ({kind}): "
                  f"{added} new sighting(s), {skipped} duplicate(s) "
                  f"skipped.")
            return 0
        if "--stitch" in argv:
            enrich_sightings(ledger)
            tag_intermediaries(ledger)
            n = stitch(ledger)
            enrich(ledger)
            print(f"Stitched sightings into {n} actor(s).")
            return 0
        if "--feed" in argv:
            txt, js, entries = write_feed(ledger)
            print(f"Shield Feed: {len(entries)} address(es) listed.")
            print("  " + txt)
            print("  " + js)
            return 0
        if "--packet" in argv:
            label = argv[argv.index("--packet") + 1]
            packet_dir = build_packet(ledger, label)
            if not packet_dir:
                print("No such actor: " + label)
                return 1
            print("Authority packet written to " + packet_dir)
            return 0
        if "--report" in argv:
            sys.stdout.write(build_ledger_report(ledger))
            return 0
        print(__doc__)
        return 2
    finally:
        ledger.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
