"""
alerts.py — Iron Dome v2's alert dispatcher.

Design (from the alert-fatigue research, RESEARCH.md §4): a one-person
operator drowns if every probe pings them. So alerts are tiered:

    LOW     background probes — a scanner rattling the dictionary paths.
            Log + daily digest only. Never an instant alert.
    MEDIUM  a human-shaped act — a credential submitted, a maze step,
            a reset attempt. Digest by default (immediate if digest mode
            is off in config).
    HIGH    a tripwire was TOUCHED — canary URL, canary credential,
            decoy loot downloaded. Always immediate: no legitimate
            visitor can do these things by accident, so a HIGH alert
            has near-zero false positives. Treat it as real until
            proven otherwise.

Outputs are pluggable:
    file     logs/alerts.log (readable) + logs/alerts.jsonl (structured)
    email    SMTP — INERT until the owner fills in config (stub below)
    webhook  generic HTTP POST — INERT until a URL is set in config
             (works with ntfy, Slack/Discord webhooks, Pushover, ...)

Dedupe: repeats of the same (kind, IP) inside the dedupe window are
counted on the original alert, not re-sent. "The count is information;
the repetition is not." HIGH alerts use a much shorter window
(high_dedupe_window_seconds, default 300): the first touch always
fires immediately, but an attacker hammering a tripwire — or clicking
a publicly linked decoy page — must not be able to flood the
operator's inbox or burn a webhook quota. Every repeat is still
recorded in the database and counted; nothing is lost, it is just
not re-sent.
"""

import json
import os
import smtplib
import ssl
import threading
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage

SEVERITIES = ("low", "medium", "high")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse(ts):
    try:
        return datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None


def _clean(text):
    """Strip control characters from alert text before it is stored,
    logged, printed, or emailed: alert details interpolate
    attacker-supplied values (usernames, identities), and a newline
    or ANSI escape in one must not forge log lines or reach the
    operator's terminal raw."""
    return "".join(ch for ch in str(text)
                   if ch == "\t" or (ord(ch) >= 32 and ord(ch) != 127))


class AlertDispatcher:
    def __init__(self, cfg_alerts, log_dir, state):
        self.cfg = cfg_alerts
        self.state = state
        self._lock = threading.Lock()
        os.makedirs(log_dir, exist_ok=True)
        self.alert_log = os.path.join(log_dir, "alerts.log")
        self.alert_jsonl = os.path.join(log_dir, "alerts.jsonl")

    # ------------------------------------------------------------------
    def emit(self, kind, severity, ip, path, detail):
        """Fire (or dedupe/batch) one alert. Returns how it was handled:
        'immediate', 'digest', or 'suppressed' (a counted repeat)."""
        assert severity in SEVERITIES
        # Details interpolate attacker-supplied values: clean them and
        # cap the length, so one 64 KB username cannot flood the log
        # files, the database, and the operator's inbox at line rate.
        detail = _clean(detail)[:500]
        if severity == "high":
            window = int(self.cfg.get("high_dedupe_window_seconds", 300))
        else:
            window = int(self.cfg.get("dedupe_window_seconds", 3600))
        digest_mode = bool(self.cfg.get("digest_mode", True))

        with self._lock:
            # --- dedupe: same kind + same IP inside the window --------
            prev = self.state.last_alert(kind, ip)
            if prev:
                prev_time = _parse(prev["time"])
                now = _parse(now_iso())
                if prev_time and now and \
                        (now - prev_time).total_seconds() < window:
                    self.state.note_repeat(prev["id"])
                    return "suppressed"

            # --- decide delivery --------------------------------------
            if severity == "high" or not digest_mode:
                delivered = "immediate"
            else:
                delivered = "digest"
            self.state.record_alert(kind, severity, ip, path, detail,
                                    delivered)

        if delivered == "immediate":
            self._send_immediate(kind, severity, ip, path, detail)
        elif self.cfg.get("file", True):
            # The file log is the complete record ("file log always"):
            # digest-tier alerts are written to it at emit time, even
            # though they are only *sent* with the daily digest.
            self._write_file(kind, severity, ip, path, detail)
        return delivered

    # ------------------------------------------------------------------
    def _write_file(self, kind, severity, ip, path, detail):
        """Append one alert to the readable + structured file logs and
        return the formatted line."""
        ts = now_iso()
        line = (f"[{ts}] ALERT ({kind}/{severity.upper()}) from {ip} — "
                f"path: {path} — {detail}")
        with self._lock:
            with open(self.alert_log, "a") as f:
                f.write(line + "\n")
            with open(self.alert_jsonl, "a") as f:
                f.write(json.dumps({
                    "time": ts, "kind": kind, "severity": severity,
                    "ip": ip, "path": path, "detail": detail}) + "\n")
        return line

    def _send_immediate(self, kind, severity, ip, path, detail):
        line = None
        if self.cfg.get("file", True):
            line = self._write_file(kind, severity, ip, path, detail)
        if line is None:
            line = (f"[{now_iso()}] ALERT ({kind}/{severity.upper()}) "
                    f"from {ip} — path: {path} — {detail}")
        print(line, flush=True)
        self._send_email(kind, severity, ip, path, detail)
        self._send_webhook(kind, severity, ip, path, detail)

    # ------------------------------------------------------------------
    # STUB: email. Inert while smtp.host is blank in config.json.
    # To enable: fill in a SEND-ONLY mailbox credential (never your main
    # password — see DEPLOY.md). Failures are swallowed: alerting must
    # never crash the dome.
    def _send_email(self, kind, severity, ip, path, detail):
        smtp = self.cfg.get("smtp", {})
        if not smtp.get("host") or not smtp.get("to"):
            return  # not configured — stub stays silent
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[Iron Dome] {kind} ({severity}) from {ip}"
            msg["From"] = smtp.get("from") or smtp.get("username", "")
            msg["To"] = smtp["to"]
            msg.set_content(
                f"{kind} ({severity}) from {ip}\nPath: {path}\n{detail}\n"
                f"Time: {now_iso()}\n")
            ctx = ssl.create_default_context() if smtp.get("use_tls") else None
            with smtplib.SMTP(smtp["host"], int(smtp.get("port", 587)),
                              timeout=10) as s:
                if smtp.get("use_tls"):
                    s.starttls(context=ctx)
                if smtp.get("username"):
                    s.login(smtp["username"], smtp.get("password", ""))
                s.send_message(msg)
        except Exception as exc:  # never let alerting break the server
            print(f"[alerts] email send failed: {exc}", flush=True)

    # STUB: generic webhook. Inert while webhook_url is blank.
    # POSTs a small JSON body; compatible with ntfy (add headers via
    # your proxy of choice), Slack/Discord incoming webhooks, etc.
    def _send_webhook(self, kind, severity, ip, path, detail):
        url = self.cfg.get("webhook_url", "")
        if not url:
            return  # not configured — stub stays silent
        try:
            body = json.dumps({
                "title": f"Iron Dome: {kind} ({severity})",
                "message": f"from {ip} — {path} — {detail}",
                "kind": kind, "severity": severity, "ip": ip,
                "path": path, "detail": detail, "time": now_iso(),
            }).encode()
            req = urllib.request.Request(
                url, data=body, headers={"Content-Type": "application/json"})
            # Bounded read: we only need the send to complete; never
            # let a webhook endpoint stream an unbounded body back.
            urllib.request.urlopen(req, timeout=5).read(65536)
        except Exception as exc:
            print(f"[alerts] webhook send failed: {exc}", flush=True)

    # ------------------------------------------------------------------
    def build_digest(self, rows=None):
        """The daily digest: everything LOW/MEDIUM that was batched,
        plus repeat counts on suppressed duplicates, in plain language."""
        if rows is None:
            rows = self.state.digest_rows()
        out = [f"IRON DOME — DAILY DIGEST ({now_iso()})", ""]
        if not rows:
            out.append("No batched alerts. The dome was quiet today "
                       "(or everything was serious enough to alert "
                       "immediately).")
            return "\n".join(out) + "\n"
        out.append(f"{len(rows)} batched alert(s) — the background noise "
                   f"that did not need to wake anyone:")
        out.append("")
        for r in rows:
            reps = (f" (repeated {r['repeat_count']} more time(s), "
                    f"counted not re-sent)"
                    if r["repeat_count"] else "")
            out.append(f"- [{r['time']}] {r['kind']} ({r['severity']}) "
                       f"from {r['ip']} on {r['path']} — {r['detail']}"
                       f"{reps}")
        out.append("")
        out.append("Plain-language read: this is the normal weather of "
                   "the public internet — scanners and bots rattling "
                   "doors. Nothing here touched a tripwire; anything "
                   "that had would have alerted immediately, not waited "
                   "for this digest.")
        return "\n".join(out) + "\n"

    def flush_digest(self):
        """Return the digest text and mark the queue sent. If email or a
        webhook is configured, the digest itself — the full text, not
        just a pointer to it — is also pushed there."""
        rows = self.state.digest_rows()
        text = self.build_digest(rows)
        if rows:
            self._send_email("DAILY-DIGEST", "low", "-", "-", text)
            self._send_webhook("DAILY-DIGEST", "low", "-", "-", text)
            self.state.clear_digest([r["id"] for r in rows])
        return text
