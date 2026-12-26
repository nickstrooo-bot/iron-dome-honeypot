"""
state.py — Iron Dome v2's memory.

Everything the dome learns is kept in one SQLite database so it SURVIVES
RESTARTS (v1 kept tarpit state in RAM; a restart wiped the dome's memory
of who had been probing it — a real deployment cannot work that way).

Tables:
    ips       — one row per source IP: threat score, counters, first/last seen
    intel     — everything typed into the maze (usernames, passwords, codes,
                employee IDs, emails). This is the intelligence gold: the
                credential lists attackers actually use.
    alerts    — every alert event, with severity and delivery state
                (immediate / digest / suppressed-repeat) for dedupe + digest
    sessions  — maze progress per visitor session (which step they reached)
    tokens    — the canary tokens minted for this deployment (persist so a
                restart doesn't change the tripwires)

Only the Python standard library is used.
"""

import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone

# Threat-score weights. A probe is background noise; a canary touch means
# someone is deep inside the decoys and means it.
SCORE_WEIGHTS = {
    "probe": 1,           # unknown path, robots lure, login-page view
    "scanner": 2,         # known scanner dictionary path (/.env, /.git, ...)
    "login_attempt": 3,   # a credential was actually submitted
    "maze_step": 2,       # each further step walked into the maze
    "reset_attempt": 3,   # password-reset flow used
    "listing_view": 4,    # decoy backup listing opened
    "config_view": 8,     # page carrying planted credentials opened
    "decoy_download": 10, # decoy "loot" file downloaded
    "canary_url": 25,     # a secret canary URL was requested
    "canary_credential": 25,  # a planted fake credential was used
}


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# A maze session dies after this long without activity — the pages
# already tell visitors their codes and sessions expire; the state now
# agrees with the story. Old session rows are pruned at startup so a
# credential-stuffing bot cannot grow the database one row per guess
# forever.
SESSION_TTL_SECONDS = 1800          # 30 minutes, like a real portal
SESSION_PRUNE_DAYS = 7


def _clean(value):
    """Strip control characters from attacker-supplied text before it
    is stored or printed: a newline in a username must not be able to
    forge a log line, and an escape code must not reach a terminal."""
    return "".join(ch for ch in str(value)
                   if ch == "\t" or (ord(ch) >= 32 and ord(ch) != 127))


class State:
    def __init__(self, data_dir):
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "state.db")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            # WAL lets the operator's --report / --digest processes read
            # while the server writes (the default journal mode can
            # surface "database is locked" under contention), and a
            # generous busy_timeout rides out brief write bursts.
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA busy_timeout=30000")
        with self._lock, self._db:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS ips (
                    ip TEXT PRIMARY KEY,
                    score INTEGER NOT NULL DEFAULT 0,
                    probes INTEGER NOT NULL DEFAULT 0,
                    logins INTEGER NOT NULL DEFAULT 0,
                    maze_steps INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT, last_seen TEXT
                );
                CREATE TABLE IF NOT EXISTS intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT, ip TEXT, field TEXT, value TEXT, context TEXT
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT, kind TEXT, severity TEXT, ip TEXT,
                    path TEXT, detail TEXT,
                    delivered TEXT DEFAULT 'immediate',
                    repeat_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    ip TEXT, step INTEGER NOT NULL DEFAULT 0,
                    loops INTEGER NOT NULL DEFAULT 0,
                    data TEXT DEFAULT '{}',
                    created TEXT, updated TEXT
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    name TEXT PRIMARY KEY, value TEXT
                );
                """
            )
            # --- migrations for databases created by earlier builds --
            # sessions.max_step: the deepest step EVER reached (the
            # current step resets to 1 when the maze loops, so MAX(step)
            # alone understates how deep a visitor got).
            # ips.actions: a count of ALL scored events (the named
            # counters only track probes/logins/maze steps, so the
            # report could show "score 55 (0 probes, 0 logins...)").
            self._ensure_column(
                "sessions", "max_step",
                "ALTER TABLE sessions ADD COLUMN max_step "
                "INTEGER NOT NULL DEFAULT 0")
            self._db.execute(
                "UPDATE sessions SET max_step = MAX(max_step, step)")
            self._ensure_column(
                "ips", "actions",
                "ALTER TABLE ips ADD COLUMN actions "
                "INTEGER NOT NULL DEFAULT 0")
            self._db.execute(
                "UPDATE ips SET actions = probes + logins + maze_steps "
                "WHERE actions = 0 AND probes + logins + maze_steps > 0")
            # --- prune long-dead sessions (bounded growth) -----------
            cutoff = datetime.fromtimestamp(
                datetime.now(timezone.utc).timestamp()
                - SESSION_PRUNE_DAYS * 86400, timezone.utc
            ).isoformat(timespec="seconds")
            self._db.execute(
                "DELETE FROM sessions WHERE updated < ?", (cutoff,))

    def _ensure_column(self, table, column, ddl):
        cols = [r[1] for r in
                self._db.execute(f"PRAGMA table_info({table})")]
        if column not in cols:
            self._db.execute(ddl)

    # -- canary tokens -------------------------------------------------
    def token(self, name, prefix):
        """Fetch a persisted canary token, minting it on first use.
        Tokens must survive restarts — a tripwire that moves is useless."""
        with self._lock, self._db:
            row = self._db.execute(
                "SELECT value FROM tokens WHERE name=?", (name,)).fetchone()
            if row:
                return row["value"]
            value = prefix + secrets.token_urlsafe(18)
            self._db.execute(
                "INSERT INTO tokens(name, value) VALUES(?, ?)", (name, value))
            return value

    # -- per-IP threat state -------------------------------------------
    def bump(self, ip, event):
        """Record an event against an IP, raise its threat score, and
        return the IP's current totals (used to tune the tarpit)."""
        weight = SCORE_WEIGHTS.get(event, 1)
        ts = now_iso()
        with self._lock, self._db:
            self._db.execute(
                """INSERT INTO ips(ip, score, probes, logins, maze_steps,
                                   actions, first_seen, last_seen)
                   VALUES(?, ?, ?, ?, ?, 1, ?, ?)
                   ON CONFLICT(ip) DO UPDATE SET
                       score = score + excluded.score,
                       probes = probes + excluded.probes,
                       logins = logins + excluded.logins,
                       maze_steps = maze_steps + excluded.maze_steps,
                       actions = actions + excluded.actions,
                       last_seen = excluded.last_seen""",
                (ip, weight,
                 1 if event in ("probe", "scanner") else 0,
                 1 if event == "login_attempt" else 0,
                 1 if event == "maze_step" else 0,
                 ts, ts))
            row = self._db.execute(
                "SELECT * FROM ips WHERE ip=?", (ip,)).fetchone()
            return dict(row)

    def ip_info(self, ip):
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM ips WHERE ip=?", (ip,)).fetchone()
            return dict(row) if row else {
                "ip": ip, "score": 0, "probes": 0, "logins": 0,
                "maze_steps": 0, "actions": 0,
                "first_seen": None, "last_seen": None}

    # -- intelligence (everything typed into the maze) ------------------
    def log_intel(self, ip, field, value, context):
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO intel(time, ip, field, value, context) "
                "VALUES(?, ?, ?, ?, ?)",
                (now_iso(), ip, field, _clean(value)[:200], context))

    # -- maze sessions ---------------------------------------------------
    def new_session(self, ip):
        token = secrets.token_urlsafe(18)
        ts = now_iso()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO sessions(token, ip, step, created, updated) "
                "VALUES(?, ?, 0, ?, ?)", (token, ip, ts, ts))
        return token

    def get_session(self, token):
        if not token:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM sessions WHERE token=?", (token,)).fetchone()
            if not row:
                return None
            d = dict(row)
            # Sessions expire — the pages promise expiring codes and
            # sessions; an immortal session is both a tell and a way
            # for one visitor's maze state to be replayed forever.
            try:
                updated = datetime.fromisoformat(d["updated"])
                age = (datetime.now(timezone.utc) - updated
                       ).total_seconds()
                if age > SESSION_TTL_SECONDS:
                    return None
            except (TypeError, ValueError, KeyError):
                pass  # unparseable timestamp: don't expire on a guess
            d["data"] = json.loads(d["data"] or "{}")
            return d

    def save_session(self, sess):
        with self._lock, self._db:
            self._db.execute(
                "UPDATE sessions SET step=?, loops=?, "
                "max_step=MAX(max_step, ?), data=?, updated=? "
                "WHERE token=?",
                (sess["step"], sess["loops"], sess["step"],
                 json.dumps(sess["data"]), now_iso(), sess["token"]))

    # -- alerts: dedupe bookkeeping --------------------------------------
    def last_alert(self, kind, ip):
        """The most recent alert of (kind, ip) that can still absorb
        dedupe repeats. Rows already sent in a digest are skipped:
        counting a repeat onto a sent row would make the repeat
        invisible to every future digest."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM alerts WHERE kind=? AND ip=? "
                "AND delivered != 'digest-sent' "
                "ORDER BY id DESC LIMIT 1", (kind, ip)).fetchone()
            return dict(row) if row else None

    def record_alert(self, kind, severity, ip, path, detail, delivered):
        with self._lock, self._db:
            cur = self._db.execute(
                "INSERT INTO alerts(time, kind, severity, ip, path, detail, "
                "delivered) VALUES(?, ?, ?, ?, ?, ?, ?)",
                (now_iso(), kind, severity, ip, path, detail, delivered))
            return cur.lastrowid

    def note_repeat(self, alert_id):
        with self._lock, self._db:
            self._db.execute(
                "UPDATE alerts SET repeat_count = repeat_count + 1 "
                "WHERE id=?", (alert_id,))

    def digest_rows(self):
        """Alerts queued for the digest (delivered='digest'), oldest first."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM alerts WHERE delivered='digest' "
                "ORDER BY id").fetchall()
            return [dict(r) for r in rows]

    def clear_digest(self, ids=None):
        """Mark digest rows sent. Scoped to the IDs that were actually
        in the digest just built, so an alert that arrives mid-flush
        is not silently marked sent without ever being reported."""
        with self._lock, self._db:
            if ids is None:
                self._db.execute(
                    "UPDATE alerts SET delivered='digest-sent' "
                    "WHERE delivered='digest'")
            elif ids:
                self._db.executemany(
                    "UPDATE alerts SET delivered='digest-sent' "
                    "WHERE id=? AND delivered='digest'",
                    [(i,) for i in ids])

    # -- reporting -------------------------------------------------------
    def summary(self):
        with self._lock:
            q = lambda sql, a=(): self._db.execute(sql, a).fetchall()
            return {
                "ips": [dict(r) for r in q(
                    "SELECT * FROM ips ORDER BY score DESC LIMIT 10")],
                "ips_total": q(
                    "SELECT COUNT(*) AS n FROM ips")[0]["n"],
                "alert_counts": [dict(r) for r in q(
                    "SELECT severity, COUNT(*) AS n, "
                    "COALESCE(SUM(repeat_count), 0) AS reps FROM alerts "
                    "GROUP BY severity")],
                "alert_kinds": [dict(r) for r in q(
                    "SELECT kind, COUNT(*) AS n, SUM(repeat_count) AS reps "
                    "FROM alerts GROUP BY kind "
                    "ORDER BY (COUNT(*) + COALESCE(SUM(repeat_count), 0)) "
                    "DESC")],
                "recent_alerts": [dict(r) for r in q(
                    "SELECT * FROM alerts ORDER BY id DESC LIMIT 8")],
                "top_usernames": [dict(r) for r in q(
                    "SELECT value, COUNT(*) AS n FROM intel "
                    "WHERE field='username' AND value <> '' "
                    "GROUP BY value ORDER BY n DESC LIMIT 8")],
                "top_passwords": [dict(r) for r in q(
                    "SELECT value, COUNT(*) AS n FROM intel "
                    "WHERE field='password' AND value <> '' "
                    "GROUP BY value ORDER BY n DESC LIMIT 8")],
                "intel_total": q("SELECT COUNT(*) AS n FROM intel")[0]["n"],
                "sessions_total": q(
                    "SELECT COUNT(*) AS n FROM sessions")[0]["n"],
                "max_maze_step": q(
                    "SELECT COALESCE(MAX(max_step),0) AS n "
                    "FROM sessions")[0]["n"],
                "loops_total": q(
                    "SELECT COALESCE(SUM(loops),0) AS n "
                    "FROM sessions")[0]["n"],
            }

    def close(self):
        with self._lock:
            self._db.close()
