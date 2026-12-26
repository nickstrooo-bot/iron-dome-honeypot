"""
report.py — "what the radar saw", in plain language.

Reads the SQLite state (state.py) plus the request log and writes a
report a non-engineer can read in a minute: how much probing happened,
who did it, which doors they tried, how deep the maze they walked, and
— the intelligence gold — which usernames and passwords they tried.
"""

import json
import os
from collections import Counter
from datetime import datetime, timezone


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_report(state, request_log_path):
    s = state.summary()

    total_requests = 0
    paths = Counter()
    if request_log_path and os.path.exists(request_log_path):
        with open(request_log_path) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                total_requests += 1
                paths[e.get("path", "?")] += 1

    sev = {r["severity"]: r["n"] for r in s["alert_counts"]}
    total_alerts = sum(sev.values())
    total_repeats = sum((r["reps"] or 0) for r in s["alert_counts"])

    out = []
    out.append("IRON DOME v2 — RADAR REPORT")
    out.append(f"Generated: {now_iso()}")
    out.append("")
    out.append(f"Total requests seen: {total_requests}")
    out.append(f"Distinct source IPs tracked: {s['ips_total']} "
               f"(top 10 shown below)")
    reps_note = (f" — plus {total_repeats} repeat(s) counted on "
                 f"existing alerts" if total_repeats else "")
    out.append(f"Alerts recorded: {total_alerts} "
               f"(high: {sev.get('high', 0)}, medium: "
               f"{sev.get('medium', 0)}, low: {sev.get('low', 0)})"
               f"{reps_note}")
    out.append(f"Maze sessions started: {s['sessions_total']} — "
               f"deepest step reached: {s['max_maze_step']} — "
               f"full loops completed: {s['loops_total']}")
    out.append(f"Things typed into the maze (intel entries): "
               f"{s['intel_total']}")
    out.append("")

    if s["ips"]:
        out.append("Top source IPs by threat score:")
        for ip in s["ips"]:
            out.append(f"  - {ip['ip']}: score {ip['score']} "
                       f"({ip['actions']} scored action(s): "
                       f"{ip['probes']} probe(s), {ip['logins']} "
                       f"login attempt(s), {ip['maze_steps']} maze "
                       f"step(s), last seen {ip['last_seen']})")
        out.append("")

    if paths:
        out.append("Most-requested paths:")
        for p, n in paths.most_common(10):
            out.append(f"  - {p}: {n}")
        out.append("")

    if s["alert_kinds"]:
        out.append("Tripwires and triggers:")
        for a in s["alert_kinds"]:
            reps = (f" (+{a['reps']} counted repeat(s))"
                    if a["reps"] else "")
            out.append(f"  - {a['kind']}: {a['n']}{reps}")
        out.append("")

    if s["top_usernames"]:
        out.append("Usernames attackers tried (their lists, not ours):")
        for r in s["top_usernames"]:
            out.append(f"  - {r['value']}: {r['n']} time(s)")
        out.append("")
    if s["top_passwords"]:
        out.append("Passwords attackers tried most:")
        for r in s["top_passwords"]:
            out.append(f"  - {r['value']}: {r['n']} time(s)")
        out.append("")

    if s["recent_alerts"]:
        out.append("Most recent alerts:")
        for a in s["recent_alerts"]:
            out.append(f"  - [{a['time']}] {a['kind']} "
                       f"({a['severity']}) from {a['ip']} on "
                       f"{a['path']} — {a['detail']}")
        out.append("")

    if total_requests == 0 and total_alerts == 0 \
            and s["intel_total"] == 0:
        out.append("Nothing on the radar yet. The dome is quiet.")
    else:
        if total_requests == 0:
            out.append("(The request log is empty — it may have been "
                       "rotated. The counts above come from the dome's "
                       "database, which keeps its own memory.)")
            out.append("")
        out.append("Plain-language read: the tripwires, maze entries "
                   "and harvested credentials above are things no "
                   "normal customer ever does. The decoys held nothing "
                   "real, nobody got in — there is nothing to get in "
                   "TO — and the dome wrote it all down.")
    return "\n".join(out) + "\n"
