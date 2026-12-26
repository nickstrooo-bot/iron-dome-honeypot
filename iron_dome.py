#!/usr/bin/env python3
"""
IRON DOME v2 — a passive, defensive web honeypot with a scam-baiter maze
at its heart.

What this is:
    A fake small-business website (a landscaping firm that does not
    exist) with a staff portal that is all trap and no treasure. The
    portal login never completes: it walks an intruder through an
    endless, plausible verification maze — code entry, identity
    confirmation, manager approval, sign in again — logging everything
    they type at every step. Around the maze sit decoy files, planted
    canary credentials, secret canary URLs, a bounded tarpit, and a
    tiered alert system with a daily digest. State lives in SQLite and
    survives restarts.

    The design comes from scam-baiter maze craft (Kitboga's rule:
    almost-success holds people; a locked door doesn't) and from
    honeypot research. See ../RESEARCH.md for the evidence, MISSION.md
    for why it exists, and SAFETY.md for the rails.

What this is NOT:
    It sends no payloads. It never connects to, scans, accesses, or
    impairs any visitor's computer. It never fires back. The worst
    outcome for a probe is a slow page, a fiction file, and a line in
    our logs. Everything happens on the owner's own server, in answer
    to requests that arrive at it. That restraint is deliberate and is
    part of the point of the project.

Run it:
    python3 iron_dome.py                 # config.json, localhost:8080
    python3 iron_dome.py --report        # print the radar report
    python3 iron_dome.py --digest        # print (and send, if
                                         # configured) the daily digest
    IRON_DOME_CONFIG=/path/config.json python3 iron_dome.py

Only the Python standard library is used.
"""

import html
import json
import os
import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import content                      # the decoy set design
from alerts import AlertDispatcher  # tiered alerts + digest
from report import build_report     # plain-language radar report
from state import State             # SQLite memory

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def load_config():
    path = os.environ.get(
        "IRON_DOME_CONFIG",
        os.path.join(BASE_DIR, "config.json"))
    with open(path) as f:
        return json.load(f), path


CFG, CFG_PATH = load_config()
BIZ = CFG["business"]
DELAYS = CFG["delays"]
DATA_DIR = os.path.join(BASE_DIR, CFG["paths"]["data_dir"])
LOG_DIR = os.path.join(BASE_DIR, CFG["paths"]["log_dir"])
REQUEST_LOG = os.path.join(LOG_DIR, "requests.jsonl")
REPORT_FILE = os.path.join(BASE_DIR, "report.txt")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

state = State(DATA_DIR)
alerts = AlertDispatcher(CFG["alerts"], LOG_DIR, state)

# Canary URLs — minted once, persisted in the state DB, never linked in
# normal navigation. Each lives somewhere only a crawler, a reader of
# decoy documents, or a thief would ever find it:
#   sync      — hidden link on the homepage + robots.txt Disallow
#   migration — linked only from the decoy IT-notes page
#   export    — printed inside the decoy SQL "loot" file
CANARY_SYNC = state.token("canary_sync", "/internal/sync-")
CANARY_MIGRATION = state.token("canary_migration", "/staff/docs/migration-")
CANARY_EXPORT = state.token("canary_export", "/api/v0/export-")
CANARY_PATHS = {CANARY_SYNC, CANARY_MIGRATION, CANARY_EXPORT}

# Canary PASSWORDS — minted per deployment and persisted, exactly like
# the canary URLs. (They used to be constants in content.py: in an
# open-source project that makes them a static signature anyone can
# grep for, and a tripwire the whole internet can recognise is no
# tripwire at all.) Planted on the decoy settings / IT-notes pages;
# spending one at the login is a HIGH tripwire.
CANARY_DB_PW = state.token("canary_pw_db", "AgDb-")
CANARY_VPN_PW = state.token("canary_pw_vpn", "AgVpn-")
CANARY_PASSWORDS = {CANARY_DB_PW, CANARY_VPN_PW}

# Canary API KEY + MCP TOKEN — the same tripwire idea, planted where
# automated agents look (an API config response, a tool-server
# manifest) instead of where humans browse. Minted per deployment,
# persisted, and spending one ANYWHERE — as a login password, as an
# Authorization: Bearer header, as an X-Api-Key header — trips the
# top-tier canary. See content.py's agent-shaped surfaces.
CANARY_API_KEY = state.token("canary_api_key", "ag_live_")
CANARY_MCP_TOKEN = state.token("canary_mcp_token", "ag_mcp_")
CANARY_KEYS = {CANARY_API_KEY, CANARY_MCP_TOKEN}

# The scanner dictionary: paths real-world scanners and exploit bots
# request constantly, that no customer ever does. Hitting one is a
# LOW-severity probe (digest material), because the whole internet
# rattles these doors — but it still feeds the threat score.
SCANNER_PATHS = {
    "/.env", "/.env.bak", "/.env.old", "/.env.save", "/.env.production",
    "/.aws/credentials", "/.docker/config.json", "/.ds_store",
    "/config.php", "/wp-config.php", "/wp-config.php.bak",
    "/phpmyadmin", "/phpmyadmin/", "/pma", "/adminer.php",
    "/xmlrpc.php", "/server-status", "/server-info",
    "/actuator/env", "/actuator/health", "/actuator",
    "/manager/html", "/console", "/solr/admin", "/hnap1",
    "/boaform/admin/formlogin", "/cgi-bin/luci", "/web.config",
    "/.htpasswd", "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql",
    "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php",
    "/api/.env", "/.git", "/.svn",
}
SCANNER_PREFIXES = ("/.git/", "/.svn/", "/actuator/", "/cgi-bin/")

LOGIN_DOORS = ("/staff/login", "/staff/login/", "/admin", "/admin/",
               "/wp-admin", "/wp-admin/", "/wp-login.php")

# The report is the OPERATOR's tool: it names the project, lists every
# tripwire that fired, and prints the credentials attackers submitted.
# It is therefore served only to the server itself (loopback — the
# operator reads it locally or over an SSH tunnel). Anyone else who
# asks gets the same bland 404 as any other unknown path.
LOOPBACK_IPS = ("127.0.0.1", "::1")

# Public pages that only ever answer GET/HEAD. Other verbs on them
# get a real 405, the way the Apache the banner claims would answer.
PUBLIC_GET_PATHS = ("/", "/services", "/projects", "/contact",
                    "/staff", "/staff/", "/robots.txt", "/favicon.ico")

# Routes whose handlers read a submitted form body.
FORM_PATHS = ("/staff/verify", "/staff/verify-identity",
              "/staff/reset", "/staff/reset-code")
DECOY_FILES = ("/files/backups/db-export-2026-11-30.sql",
               "/files/backups/customer-list-2026.csv",
               "/files/backups/payroll-q4-2026.csv")

_log_lock = threading.Lock()
# Bounded tarpit (RESEARCH.md §3): only this many slow responses may be
# in flight at once. Past the cap, probes get a fast, honest 429 —
# never an unbounded queue. A tarpit that can exhaust its own server
# is a self-DoS, not a defence.
_delay_slots = threading.BoundedSemaphore(
    int(DELAYS["max_concurrent_delayed"]))

# Per-IP share of the tarpit pool (RESEARCH.md §3, rule 3: per-IP caps
# well below the global cap, so one source can't starve the pool and
# neutralise the tarpit for everyone else).
_PER_IP_DELAY_CAP = max(1, int(DELAYS["max_concurrent_delayed"]) // 4)
_ip_inflight = {}
_ip_inflight_lock = threading.Lock()


def _ip_delay_acquire(ip):
    with _ip_inflight_lock:
        if _ip_inflight.get(ip, 0) >= _PER_IP_DELAY_CAP:
            return False
        _ip_inflight[ip] = _ip_inflight.get(ip, 0) + 1
        return True


def _ip_delay_release(ip):
    with _ip_inflight_lock:
        n = _ip_inflight.get(ip, 0) - 1
        if n > 0:
            _ip_inflight[ip] = n
        else:
            _ip_inflight.pop(ip, None)


# Maze session read-modify-write is serialised: two parallel requests
# carrying the same session cookie must not lose each other's step /
# attempt updates. Maze traffic is deliberately slow, low-volume
# traffic, so a single lock costs nothing.
_maze_lock = threading.Lock()


def now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_request(ip, ua, method, path, note=""):
    entry = {"time": now_iso(), "ip": ip, "ua": ua, "method": method,
             "path": path, "note": note}
    with _log_lock:
        with open(REQUEST_LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")


def compute_delay(ip, kind, info=None):
    """Friction on OUR server only. Grows with the visitor's threat
    score and (for logins) their failure count. Hard-capped.

    `info` is the visitor's record as it stood BEFORE this request:
    the delay must never react to the very event it answers, or a
    tripwire announces itself through timing (touch a canary, and the
    reply itself suddenly arrives +2.5s late). A little jitter is
    added for the same reason — a real busy server's delays are not a
    metronome (RESEARCH.md §2)."""
    if info is None:
        info = state.ip_info(ip)
    if kind == "login":
        base = float(DELAYS["login_seconds"])
        base += max(0, info["logins"] - 1) * \
            float(DELAYS["per_failure_seconds"])
    else:
        base = float(DELAYS["page_seconds"])
    base += info["score"] * float(DELAYS["per_score_point_seconds"])
    base *= random.uniform(0.85, 1.25)
    return min(base, float(DELAYS["max_seconds"]))


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------
class DomeHandler(BaseHTTPRequestHandler):
    # Camouflage: claim to be a common, slightly-out-of-date Apache on
    # Debian (RESEARCH.md §2 — headers must tell the same story as the
    # pages). Harmless, and it keeps the Python fingerprint out of the
    # banner. The system version is blanked for the same reason.
    server_version = "Apache/2.4.58 (Debian)"
    sys_version = ""
    # Apache 2.4 answers HTTP/1.1. Claiming its banner while speaking
    # stdlib HTTP/1.0 is exactly the single-packet "class break"
    # RESEARCH.md §2 warns about — so speak 1.1, and take the body
    # discipline that comes with it (see route() and read_form():
    # a request body we do not consume closes the connection, so
    # leftover bytes can never poison the next keep-alive request).
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return self.server_version

    def send_response(self, code, message=None):
        # Apache emits Date: before Server:; the stdlib emits them
        # the other way round. Header order is part of the story.
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())
        self.send_header("Server", self.version_string())

    def _apache_error_body(self, code, message):
        sentences = {
            400: "Your browser sent a request that this server could "
                 "not understand.",
            404: "The requested URL was not found on this server.",
            405: "The requested method is not allowed for the URL.",
            414: "The requested URL's length exceeds the capacity "
                 "limit for this server.",
            500: "The server encountered an internal error and was "
                 "unable to complete your request.",
            501: "The server does not support the functionality "
                 "required to fulfill the request.",
        }
        sentence = sentences.get(
            code, "The server was unable to complete your request.")
        return ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
                "<html><head>\n"
                f"<title>{code} {html.escape(message)}</title>\n"
                "</head><body>\n"
                f"<h1>{html.escape(message)}</h1>\n"
                f"<p>{sentence}</p>\n"
                "<hr>\n"
                "<address>Apache/2.4.58 (Debian) Server</address>\n"
                "</body></html>\n").encode("iso-8859-1", "replace")

    def send_error(self, code, message=None, explain=None):
        # The stdlib's stock error page ("Error response", with its
        # Python-flavoured markup) would give the game away under an
        # Apache banner — a PATCH or TRACE is all it takes to see it.
        # Answer the way Apache would instead.
        if message is None:
            message = self.responses.get(code, ("Unknown Error",))[0]
        body = self._apache_error_body(code, message)
        self.send_response(code, message)
        self.send_header("Content-Type",
                         "text/html; charset=iso-8859-1")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def setup(self):
        super().setup()
        self._pre = None   # per-request snapshot, set by route()
        # A timeout on every phase, including the pre-request phase —
        # a connection that never finishes its request must not hold a
        # worker forever (the Slowloris lesson, RESEARCH.md §3).
        try:
            self.request.settimeout(
                float(CFG["server"]["socket_timeout_seconds"]))
        except OSError:
            pass

    def log_message(self, *args):   # stdout belongs to alerts
        pass

    # -- plumbing -------------------------------------------------------
    def client(self):
        return self.client_address[0], self.headers.get("User-Agent", "-")

    def send_body(self, code, body, ctype="text/html; charset=utf-8",
                  extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def method_not_allowed(self, ip, ua, method, path,
                           allow="GET, HEAD, OPTIONS"):
        """A 405 the way Apache would phrase it — the stdlib handler
        used to fall through to a 404 for wrong-verb requests on real
        pages, and to serve decoy pages to PUT/DELETE as if they were
        GETs. Both are tells."""
        log_request(ip, ua, method, path, "method-not-allowed")
        body = self._apache_error_body(405, "Method Not Allowed")
        self.send_body(405, body, "text/html; charset=iso-8859-1",
                       {"Allow": allow})

    def delayed(self, ip, kind, code, body, ctype="text/html; charset=utf-8",
                extra=None):
        """Send a response behind the tarpit. If too many slow
        responses are already in flight — globally, or from this one
        IP — fail fast with 429 instead of queueing: the dome slows
        attackers, never itself. (The request was already logged by
        the route; a 429 here is not a second request and is not
        logged as one.)"""
        delay = compute_delay(ip, kind, self._pre)
        if not _delay_slots.acquire(blocking=False):
            self.send_body(429, b"Too Many Requests",
                           "text/plain; charset=utf-8",
                           {"Retry-After": "30"})
            return
        if not _ip_delay_acquire(ip):
            _delay_slots.release()
            self.send_body(429, b"Too Many Requests",
                           "text/plain; charset=utf-8",
                           {"Retry-After": "30"})
            return
        try:
            if delay > 0:
                time.sleep(delay)
            self.send_body(code, body, ctype, extra)
        finally:
            _ip_delay_release(ip)
            _delay_slots.release()

    def read_form(self):
        """Read a urlencoded form body, defensively. A malformed,
        negative, or absurd Content-Length must never crash the
        handler (an unhandled ValueError used to kill the connection
        with no response at all) or read past the configured cap
        (a length of -1 used to mean "read to EOF"). Anything we do
        not fully consume closes the connection, so leftover bytes
        cannot poison the next keep-alive request."""
        cap = int(CFG["server"]["max_body_bytes"])
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except (TypeError, ValueError):
            length = 0
            self.close_connection = True
        if length < 0:
            length = 0
            self.close_connection = True
        if length > cap:
            length = cap
            self.close_connection = True
        raw = self.rfile.read(length).decode("utf-8", "replace") \
            if length else ""
        fields = parse_qs(raw)
        return {k: v[0] for k, v in fields.items()}

    def session(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("AGLSID="):
                return state.get_session(part[len("AGLSID="):])
        return None

    # -- verb entry points ----------------------------------------------
    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def do_OPTIONS(self):
        self.route()

    # -- routing ----------------------------------------------------------
    def route(self):
        ip, ua = self.client()
        path = urlparse(self.path).path
        method = self.command
        low = path.lower()
        # Snapshot of the visitor's record BEFORE this request: the
        # tarpit reads it (compute_delay), so a response's timing can
        # never betray the event that triggered it.
        self._pre = state.ip_info(ip)

        # HTTP/1.1 body discipline: if this request carries a body we
        # are not going to read (anything but a POST to a form route,
        # or a chunked body, which we never decode), close the
        # connection after responding — unread bytes would otherwise
        # be parsed as the next request on a keep-alive connection.
        _cl = self.headers.get("Content-Length")
        _te = (self.headers.get("Transfer-Encoding") or "").lower()
        _form_post = method == "POST" and (
            path in LOGIN_DOORS or path in FORM_PATHS)
        if "chunked" in _te:
            self.close_connection = True
        elif _cl is not None and not _form_post:
            try:
                if int(_cl) > 0:
                    self.close_connection = True
            except (TypeError, ValueError):
                self.close_connection = True

        # === OPTIONS — answered the way the banner's Apache would. ===
        if method == "OPTIONS":
            log_request(ip, ua, method, path, "options")
            self.send_body(200, b"", "text/plain; charset=utf-8",
                           {"Allow": "GET, HEAD, POST, OPTIONS"})
            return

        # === CANARY URLS — nobody legitimate ever requests these. =====
        if path in CANARY_PATHS:
            state.bump(ip, "canary_url")
            log_request(ip, ua, method, path, "CANARY-HIT")
            alerts.emit("CANARY-URL", "high", ip, path,
                        "A secret canary URL was requested. It is not "
                        "linked in normal navigation — something is "
                        "crawling hidden places, or a decoy document "
                        "was opened.")
            # Each canary answers in character for the place it was
            # planted — three different doors, three different rooms.
            # (They used to return one identical "Sync complete" body,
            # which is itself a fingerprint.)
            if path == CANARY_SYNC:
                self.delayed(ip, "probe", 200,
                             content.page(BIZ, "OK", "<h1>OK</h1>"
                                          "<p>Sync complete.</p>"))
            elif path == CANARY_MIGRATION:
                self.delayed(ip, "probe", 200,
                             content.page(
                                 BIZ, "Migration status",
                                 "<h1>Migration status</h1>"
                                 "<p>Migration complete — 0 errors, "
                                 "0 warnings. The old file store can "
                                 "be retired.</p>"))
            else:  # CANARY_EXPORT — an API-shaped door, an API answer
                self.delayed(ip, "probe", 200,
                             b'{"status": "ok", "rows_exported": 0, '
                             b'"note": "legacy endpoint"}',
                             "application/json")
            return

        # === The innocent shopfront — fast, no games, no alerts. ======
        if method in ("GET", "HEAD"):
            if path == "/":
                log_request(ip, ua, method, path, "homepage")
                self.send_body(200, content.home(BIZ, CANARY_SYNC))
                return
            if path == "/services":
                log_request(ip, ua, method, path, "public-page")
                self.send_body(200, content.services(BIZ))
                return
            if path == "/projects":
                log_request(ip, ua, method, path, "public-page")
                self.send_body(200, content.projects(BIZ))
                return
            if path == "/contact":
                log_request(ip, ua, method, path, "public-page")
                self.send_body(200, content.contact(BIZ))
                return
            if path in ("/staff", "/staff/"):
                log_request(ip, ua, method, path, "public-page")
                self.send_body(200, content.staff_landing(BIZ))
                return
            if path == "/robots.txt":
                log_request(ip, ua, method, path, "robots")
                self.send_body(200, content.robots_txt(CANARY_SYNC),
                               "text/plain; charset=utf-8")
                return
            if path == "/favicon.ico":
                log_request(ip, ua, method, path, "favicon")
                self.send_body(404, b"", "image/x-icon")
                return
            if path == "/report" and ip in LOOPBACK_IPS:
                log_request(ip, ua, method, path, "report-view")
                self.send_body(200, build_report(state, REQUEST_LOG)
                               .encode(), "text/plain; charset=utf-8")
                return
            # A non-loopback /report falls through on purpose: it is
            # answered below like any other unknown path.
            if path == "/staff/reset":
                log_request(ip, ua, method, path, "reset-form")
                self.send_body(200, content.reset_form(BIZ))
                return

        # === Wrong verb on a real public page: a real 405. ============
        if path in PUBLIC_GET_PATHS:
            self.method_not_allowed(ip, ua, method, path)
            return

        # === THE MAZE — entrance ======================================
        if path in LOGIN_DOORS:
            if method == "POST":
                self.maze_login(ip, ua, path)
            elif method in ("GET", "HEAD"):
                state.bump(ip, "probe")
                log_request(ip, ua, method, path, "login-page-view")
                alerts.emit("LOGIN-PAGE-VIEW", "low", ip, path,
                            "Decoy staff login page viewed.")
                self.delayed(ip, "page", 200, content.login_form(BIZ))
            else:
                self.method_not_allowed(ip, ua, method, path,
                                        "GET, HEAD, POST, OPTIONS")
            return

        # === THE MAZE — steps =========================================
        if path == "/staff/verify" and method == "POST":
            self.maze_verify(ip, ua, path)
            return
        if path == "/staff/verify-identity" and method == "POST":
            self.maze_verify_identity(ip, ua, path)
            return
        if path in ("/staff/verify", "/staff/verify-identity"):
            # Arriving here without walking the maze = an expired
            # session, as far as the story is concerned.
            log_request(ip, ua, method, path, "maze-step-direct")
            self.delayed(ip, "page", 200, content.login_form(
                BIZ, "Your session has expired. Please sign in again."))
            return

        # === Password reset — the side maze ============================
        if path == "/staff/reset" and method == "POST":
            form = self.read_form()
            identity = form.get("identity", "")
            state.bump(ip, "reset_attempt")
            log_request(ip, ua, method, path, "reset-attempt")
            state.log_intel(ip, "reset_identity", identity, "reset flow")
            alerts.emit("RESET-ATTEMPT", "medium", ip, path,
                        f"Password reset requested for '{identity}'.")
            self.delayed(ip, "login", 200, content.reset_code_form(BIZ))
            return
        if path == "/staff/reset-code" and method == "POST":
            form = self.read_form()
            code = form.get("reset_code", "")
            state.bump(ip, "reset_attempt")
            log_request(ip, ua, method, path, "reset-code")
            state.log_intel(ip, "reset_code", code, "reset flow")
            alerts.emit("RESET-CODE", "medium", ip, path,
                        "A reset code was submitted. (It is always "
                        "'expired' — the flow never completes.)")
            self.delayed(ip, "login", 200,
                         content.reset_code_form(BIZ, expired=True))
            return

        # === Decoy interior — planted credentials live here. ==========
        if path == "/staff/settings":
            if method not in ("GET", "HEAD"):
                self.method_not_allowed(ip, ua, method, path)
                return
            state.bump(ip, "config_view")
            log_request(ip, ua, method, path, "decoy-settings")
            alerts.emit("CONFIG-VIEW", "high", ip, path,
                        "The decoy settings page was opened. The "
                        "database password on it is a canary token — "
                        "watch for anyone trying to spend it.")
            self.delayed(ip, "probe", 200,
                         content.settings_page(BIZ, CANARY_DB_PW))
            return
        if path == "/staff/docs":
            if method not in ("GET", "HEAD"):
                self.method_not_allowed(ip, ua, method, path)
                return
            state.bump(ip, "config_view")
            log_request(ip, ua, method, path, "decoy-it-notes")
            # MEDIUM, not HIGH: the public staff page links here, so a
            # crawler or a curious customer CAN reach it by accident —
            # HIGH is reserved for acts with no innocent explanation.
            # The tripwires on this page are the planted VPN password
            # and the canary link, and spending/touching those is HIGH.
            alerts.emit("DOCS-VIEW", "medium", ip, path,
                        "The decoy IT-notes page was opened. It plants "
                        "a canary VPN password and a canary link.")
            self.delayed(ip, "probe", 200,
                         content.it_notes_page(BIZ, CANARY_MIGRATION,
                                               CANARY_VPN_PW))
            return

        # === Decoy backup listing + loot ===============================
        if path in ("/files/backups", "/files/backups/"):
            if method not in ("GET", "HEAD"):
                self.method_not_allowed(ip, ua, method, path)
                return
            state.bump(ip, "listing_view")
            log_request(ip, ua, method, path, "decoy-listing")
            alerts.emit("BACKUP-LISTING", "medium", ip, path,
                        "Decoy backup listing viewed.")
            self.delayed(ip, "probe", 200,
                         content.backup_listing(BIZ, CANARY_EXPORT))
            return
        if path in DECOY_FILES:
            if method not in ("GET", "HEAD"):
                self.method_not_allowed(ip, ua, method, path)
                return
            state.bump(ip, "decoy_download")
            log_request(ip, ua, method, path, "DECOY-DOWNLOAD")
            alerts.emit("DECOY-FILE", "high", ip, path,
                        "A decoy file was downloaded. It contains "
                        "only generated fiction — the thief stole a "
                        "story, and told us they were here.")
            if path.endswith(".sql"):
                body = content.decoy_sql_export(BIZ, CANARY_EXPORT)
                ctype = "application/sql"
            elif "payroll" in path:
                body = content.decoy_payroll_csv(BIZ)
                ctype = "text/csv"
            else:
                body = content.decoy_customer_csv()
                ctype = "text/csv"
            self.delayed(ip, "probe", 200, body, ctype)
            return

        # === Agent-shaped surfaces — the staff API + tool manifest ==
        if path == "/mcp" or path == "/api/v1" or \
                path.startswith("/api/v1/"):
            self.api_surface(ip, ua, method, path)
            return

        # === Scanner dictionary ========================================
        if low in SCANNER_PATHS or low.startswith(SCANNER_PREFIXES):
            state.bump(ip, "scanner")
            log_request(ip, ua, method, path, "scanner-probe")
            alerts.emit("SCANNER-PROBE", "low", ip, path,
                        "Known scanner/exploit path probed.")
            self.delayed(ip, "probe", 404,
                         content.page(BIZ, "Not Found",
                                      "<h1>404 Not Found</h1>"))
            return

        # === Anything else: a slow, bland 404. Probing still counts. ===
        state.bump(ip, "probe")
        log_request(ip, ua, method, path, "unknown-path")
        alerts.emit("UNKNOWN-PATH", "low", ip, path,
                    "Unrecognised path requested.")
        self.delayed(ip, "probe", 404,
                     content.page(BIZ, "Not Found",
                                  "<h1>404 Not Found</h1>"))

    # -- agent-shaped surfaces -------------------------------------------
    def _presented_key(self):
        """The credential this request presents as an API key, if
        any: an 'Authorization: Bearer …' header or an X-Api-Key
        header — the two ways API clients (and enumerating agents)
        carry one."""
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[len("bearer "):].strip()
        return self.headers.get("X-Api-Key", "").strip()

    def api_surface(self, ip, ua, method, path):
        """The staff API and the field-tools manifest: read-only
        decoys shaped for the visitors who enumerate APIs and tool
        servers instead of browsing pages. Every fact agrees with
        the HTML set. A planted canary key presented here — or spent
        at the HTML login — trips the top-tier wire; a key that
        'works' is served the same fiction as everyone else, because
        there is nothing real behind any of it."""
        presented = self._presented_key()
        if presented and (presented in CANARY_KEYS or
                          presented in CANARY_PASSWORDS):
            state.bump(ip, "canary_credential")
            log_request(ip, ua, method, path, "CANARY-KEY-SPEND")
            alerts.emit(
                "CANARY-CREDENTIAL", "high", ip, path,
                "TRIPWIRE: a credential planted in the decoy API / "
                "tool manifest was presented as an API key. It "
                "exists nowhere else — the agent-shaped decoys were "
                "read and the loot was spent.")
        if path == "/mcp":
            if method in ("GET", "HEAD"):
                state.bump(ip, "probe")
                log_request(ip, ua, method, path, "mcp-manifest")
                self.delayed(ip, "probe", 200,
                             content.mcp_manifest_json(
                                 BIZ, CANARY_MCP_TOKEN),
                             "application/json")
            elif method == "POST":
                # A tools/list call, answered in character. The body
                # is consumed (form reader) so keep-alive stays
                # clean; no tool ever executes — listing is all
                # this manifest ever does.
                self.read_form()
                state.bump(ip, "probe")
                log_request(ip, ua, method, path, "mcp-tools-list")
                self.delayed(ip, "probe", 200,
                             content.mcp_tools_json(BIZ),
                             "application/json")
            else:
                self.method_not_allowed(ip, ua, method, path,
                                        "GET, HEAD, POST, OPTIONS")
            return
        # /api/v1/* — GET/HEAD only, like the real rota app's API.
        if method not in ("GET", "HEAD"):
            self.method_not_allowed(ip, ua, method, path,
                                    "GET, HEAD, OPTIONS")
            return
        if path in ("/api/v1", "/api/v1/"):
            state.bump(ip, "probe")
            log_request(ip, ua, method, path, "api-index")
            self.delayed(ip, "probe", 200, content.api_index_json(BIZ),
                         "application/json")
        elif path == "/api/v1/staff":
            state.bump(ip, "probe")
            log_request(ip, ua, method, path, "api-staff")
            self.delayed(ip, "probe", 200, content.api_staff_json(BIZ),
                         "application/json")
        elif path == "/api/v1/backup-status":
            state.bump(ip, "probe")
            log_request(ip, ua, method, path, "api-status")
            self.delayed(ip, "probe", 200,
                         content.api_status_json(BIZ),
                         "application/json")
        elif path == "/api/v1/config":
            # The config-style plant: a legacy reporting key, in the
            # open, exactly where an enumerator looks for one.
            state.bump(ip, "config_view")
            log_request(ip, ua, method, path, "api-config")
            alerts.emit("CONFIG-VIEW", "high", ip, path,
                        "The decoy API config was opened. The "
                        "reporting key in it is a canary token — "
                        "watch for anyone trying to spend it.")
            self.delayed(ip, "probe", 200,
                         content.api_config_json(BIZ, CANARY_API_KEY),
                         "application/json")
        else:
            state.bump(ip, "probe")
            log_request(ip, ua, method, path, "api-unknown")
            self.delayed(ip, "probe", 404,
                         b'{"error": "not found"}\n',
                         "application/json")

    # -- maze steps -------------------------------------------------------
    def maze_login(self, ip, ua, path):
        form = self.read_form()
        user = form.get("username", "")
        pw = form.get("password", "")
        info = state.bump(ip, "login_attempt")
        log_request(ip, ua, "POST", path, "login-attempt")
        state.log_intel(ip, "username", user, "login")
        state.log_intel(ip, "password", pw, "login")

        if pw in CANARY_PASSWORDS or pw in CANARY_KEYS:
            # The loot was spent: score it at full tripwire weight
            # (the +25 existed in the weights table but was never
            # bumped — a canary spend used to score less than a
            # decoy download) and walk the thief into the maze.
            # The planted API key / MCP token count too: a key
            # harvested from the agent-shaped decoys and spent at
            # the human-shaped door is the same act.
            state.bump(ip, "canary_credential")
            alerts.emit("CANARY-CREDENTIAL", "high", ip, path,
                        f"TRIPWIRE: login as '{user}' used a password "
                        f"planted in the decoys. It exists nowhere "
                        f"else — the decoy pages were read and the "
                        f"loot was spent.")
        else:
            alerts.emit("LOGIN-ATTEMPT", "medium", ip, path,
                        f"Login attempted with username '{user}'.")
            # An ordinary failure, like a real system gives. The
            # single most common honeypot tell is a login that waves
            # every credential through (RESEARCH.md §2); a real portal
            # rejects a first, unknown attempt — and rejects empty
            # ones every time. So the maze door only "almost opens"
            # from the second attempt on. Credential-stuffing bots
            # retry with the next pair on their list anyway, and both
            # attempts are logged above: the intel is the same, the
            # tell is gone.
            if not user or not pw or info["logins"] <= 1:
                self.delayed(ip, "login", 200, content.login_form(
                    BIZ, "Invalid username or password. "
                         "Please try again."))
                return

        # Session: continue the loop if they already walked the maze,
        # otherwise start one. Reaching the login AFTER the approval
        # step closes one loop and starts the next — sunk cost does
        # the holding (RESEARCH.md §1). The read-modify-write runs
        # under the maze lock so parallel requests on one session
        # cannot lose each other's updates.
        with _maze_lock:
            sess = self.session()
            if sess is None or sess["ip"] != ip:
                token = state.new_session(ip)
                sess = state.get_session(token)
            if sess["step"] >= 3:
                sess["loops"] += 1
            sess["step"] = 1
            sess["data"]["verify_attempts"] = 0
            sess["data"]["username"] = user
            state.save_session(sess)

        self.delayed(ip, "login", 200,
                     content.maze_verify_code(BIZ, attempt=1),
                     extra={"Set-Cookie":
                            f"AGLSID={sess['token']}; Path=/; HttpOnly"})

    def _maze_expired(self, ip, ua, path, note):
        """The story's answer to a step arrived at out of order, from
        the wrong address, or with no live session: your session has
        expired. (Steps used to be walkable in any order, and a
        session cookie replayed from another IP was honoured —
        the maze now checks both, the way the login always did.)"""
        log_request(ip, ua, "POST", path, note)
        self.delayed(ip, "page", 200, content.login_form(
            BIZ, "Your session has expired. Please sign in again."))

    def maze_verify(self, ip, ua, path):
        sess = self.session()
        if sess is None or sess["ip"] != ip or sess["step"] < 1:
            self._maze_expired(ip, ua, path, "maze-step-nosession")
            return
        form = self.read_form()
        code = form.get("code", "")
        state.bump(ip, "maze_step")
        log_request(ip, ua, "POST", path, "maze-verify")
        state.log_intel(ip, "verify_code", code, "maze step 1")
        alerts.emit("MAZE-STEP", "medium", ip, path,
                    "Verification-code step of the maze submitted.")
        # Advancing takes a PLAUSIBLE code (4–8 digits) on at least
        # the second attempt — the first never matches, and an empty
        # or non-numeric code never matches either, the way a real
        # verification step behaves. Anything else is told the code
        # didn't match and invited to try again: the maze's favourite
        # sentence.
        plausible = code.strip().isdigit() and 4 <= len(code.strip()) <= 8
        with _maze_lock:
            sess = state.get_session(sess["token"]) or sess
            attempts = int(sess["data"].get("verify_attempts", 0)) + 1
            sess["data"]["verify_attempts"] = attempts
            advance = plausible and attempts >= 2
            if advance:
                sess["step"] = 2
            state.save_session(sess)
        if advance:
            self.delayed(ip, "login", 200,
                         content.maze_verify_identity(BIZ))
        else:
            self.delayed(ip, "login", 200,
                         content.maze_verify_code(BIZ,
                                                  attempt=attempts + 1))

    def maze_verify_identity(self, ip, ua, path):
        sess = self.session()
        if sess is None or sess["ip"] != ip or sess["step"] < 2:
            self._maze_expired(ip, ua, path, "maze-step-nosession")
            return
        form = self.read_form()
        state.bump(ip, "maze_step")
        log_request(ip, ua, "POST", path, "maze-identity")
        state.log_intel(ip, "employee_id", form.get("employee_id", ""),
                        "maze step 2")
        state.log_intel(ip, "email", form.get("email", ""), "maze step 2")
        alerts.emit("MAZE-STEP", "medium", ip, path,
                    "Identity-confirmation step of the maze submitted "
                    "(employee ID + email collected).")
        # Blank details, or an "email" with no @ in it, do not "check
        # out" — a real records check would bounce them, so this one
        # does too, and asks again.
        matched = bool(form.get("employee_id", "").strip()) \
            and "@" in form.get("email", "")
        if not matched:
            self.delayed(ip, "login", 200,
                         content.maze_verify_identity(
                             BIZ, "We couldn't match those details "
                                  "against your staff record — check "
                                  "them and try again."))
            return
        with _maze_lock:
            sess = state.get_session(sess["token"]) or sess
            sess["step"] = 3
            state.save_session(sess)
            loops = sess["loops"]
        self.delayed(ip, "login", 200,
                     content.maze_approval(BIZ, loops))


class BoundedHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a hard ceiling on worker threads.

    The stock server starts a new OS thread for every connection,
    without limit — so a flood of half-open, slow-trickling
    connections (the Slowloris shape, RESEARCH.md §3) can exhaust
    threads and file descriptors even though the tarpit itself is
    bounded. Here, once max_workers connections are being served,
    further connections are shed immediately: the dome degrades to
    refusing new work instead of dying, and the socket timeout
    (setup()) keeps every accepted connection on a leash."""
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address, handler_class, max_workers):
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address):
        if not self._worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


def main():
    if "--report" in sys.argv:
        text = build_report(state, REQUEST_LOG)
        try:
            with open(REPORT_FILE, "w") as f:
                f.write(text)
        except OSError as exc:
            # The report still prints below; a read-only install
            # directory (e.g. under the systemd sandbox) must not
            # turn the operator's report into a traceback.
            print(f"(could not write {REPORT_FILE}: {exc})")
        print(text)
        return
    if "--digest" in sys.argv:
        print(alerts.flush_digest())
        return

    server = BoundedHTTPServer(
        (CFG["server"]["host"], int(CFG["server"]["port"])), DomeHandler,
        int(CFG["server"].get("max_concurrent_requests", 128)))
    print(f"Iron Dome v2 up on http://{CFG['server']['host']}:"
          f"{CFG['server']['port']}  (config: {CFG_PATH})")
    print(f"Decoy business: {BIZ['name']} (fictional)")
    print("Canary URLs (keep secret):")
    for p in sorted(CANARY_PATHS):
        print(f"  {p}")
    print("Canary passwords (planted in the decoys; keep secret):")
    print(f"  database: {CANARY_DB_PW}")
    print(f"  vpn:      {CANARY_VPN_PW}")
    print("Canary API key / MCP token (planted in the agent-shaped "
          "decoys; keep secret):")
    print(f"  api key:  {CANARY_API_KEY}")
    print(f"  mcp token: {CANARY_MCP_TOKEN}")
    print(f"State: {state.db_path} · Requests: {REQUEST_LOG} · "
          f"Alerts: {alerts.alert_log}")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nIron Dome down.")


if __name__ == "__main__":
    main()
