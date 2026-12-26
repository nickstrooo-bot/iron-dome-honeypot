#!/usr/bin/env python3
"""
ledger_selftest.py — the Ledger remembers, stitches, bars, and warns.

Builds a simulated TWO-DOME world on fixture data (documentation IP
ranges only — 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 — which
can never belong to a real person):

    * Dome A is a REAL dome directory (logs/alerts.jsonl +
      logs/requests.jsonl in the dome's own formats, plus a state.db
      built with state.py itself), so the real import path is tested.
    * Dome B and Dome C arrive as canonical sighting JSONL (the
      format a dome exports, and a protected site's logs convert to).
    * THE ACTOR: one credential list, two addresses — 203.0.113.10 at
      Dome A, 198.51.100.23 at Dome B, where he also spends a canary
      password and touches a canary URL.
    * THE TOURIST: one probe, once, at Dome A. Must be remembered but
      must NOT reach the Shield Feed.
    * THE TWIN: same user-agent and probe order as the actor, a
      different (trivial) credential — must NOT be merged with the
      actor (tool signature is suggestive only), only linked.
    * THE GHOST: a canary-toucher from 100 days ago. Qualifies for
      the feed on merit — and must fall off it by decay.
    * Then the actor appears at the PROTECTED site, and the
      at-the-door alert must fire.
    * HARDENING scenarios: a crafted list fed to ONE dome stitches
      two addresses into a threshold-clearing actor — the poisoning
      gate must keep both off the feed and the packet must carry
      the single-source warning; the actor's list arriving via a
      web archive's egress must tag the intermediary (no actor, no
      feed) while still linking the list; two actors with identical
      manners must earn a behavioural POSSIBLE LINK without merging.

Enrichment comes only from enrichment_fixture.json (labelled fixture
data). No network is touched. Run:  python3 ledger_selftest.py
"""

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

import ledger as ledger_mod          # noqa: E402
from state import State              # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}"
          f"{' — ' + detail if detail else ''}")


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


NOW = datetime.now(timezone.utc)
ACTOR_A = "203.0.113.10"     # actor, at dome A
ACTOR_B = "198.51.100.23"    # the same actor, at dome B
TOURIST = "192.0.2.55"       # one probe, once
TWIN = "203.0.113.99"        # same tools, different hands
GHOST = "198.51.100.99"      # qualified — 100 days ago
INTERMEDIARY = "192.0.2.200"  # a web archive's egress (fixture)
POISON_A = "203.0.113.201"   # two addresses a crafted list stitches
POISON_B = "203.0.113.202"   # together at ONE dome (poisoning drill)
BEH_A = "192.0.2.101"        # behavioural twins: same manners,
BEH_B = "192.0.2.102"        # different lists, different addresses
CREDS = [("admin", "letmein"), ("j.smith", "sunshine"),
         ("root", "toor99")]
CRAFTED = [(f"ops{i}", f"craftpw{i}") for i in range(1, 11)]


def write_jsonl(path, rows):
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def build_dome_a(tmp):
    """A real dome directory: the dome's own log formats + a state.db
    built by state.py itself."""
    dome = os.path.join(tmp, "dome-a")
    os.makedirs(os.path.join(dome, "logs"))
    t = NOW
    alerts = []
    for mins in (50, 49, 48, 47):
        alerts.append({
            "time": iso(t - timedelta(minutes=mins)),
            "kind": "SCANNER-PROBE", "severity": "low", "ip": ACTOR_A,
            "path": "/.env", "detail": "known scanner path"})
    alerts.append({
        "time": iso(t - timedelta(minutes=46)),
        "kind": "SCANNER-PROBE", "severity": "low", "ip": ACTOR_A,
        "path": "/.git/config", "detail": "known scanner path"})
    alerts.append({
        "time": iso(t - timedelta(minutes=40)),
        "kind": "LOGIN-ATTEMPT", "severity": "medium", "ip": ACTOR_A,
        "path": "/staff/login", "detail": "credential submitted"})
    alerts.append({
        "time": iso(t - timedelta(minutes=30)),
        "kind": "SCANNER-PROBE", "severity": "low", "ip": TOURIST,
        "path": "/.env", "detail": "known scanner path"})
    write_jsonl(os.path.join(dome, "logs", "alerts.jsonl"), alerts)
    write_jsonl(os.path.join(dome, "logs", "requests.jsonl"), [
        {"time": iso(t - timedelta(minutes=50)), "ip": ACTOR_A,
         "ua": "FixtureBot/1.0", "method": "GET", "path": "/.env",
         "note": ""},
        {"time": iso(t - timedelta(minutes=46)), "ip": ACTOR_A,
         "ua": "FixtureBot/1.0", "method": "GET",
         "path": "/.git/config", "note": ""},
        {"time": iso(t - timedelta(minutes=30)), "ip": TOURIST,
         "ua": "FixtureBot/1.0", "method": "GET", "path": "/.env",
         "note": ""},
    ])
    # the dome's memory: credentials the maze harvested + maze depth
    st = State(os.path.join(dome, "data"))
    for user, pw in CREDS:
        st.log_intel(ACTOR_A, "username", user, "login")
        st.log_intel(ACTOR_A, "password", pw, "login")
    token = st.new_session(ACTOR_A)
    sess = st.get_session(token)
    sess["step"] = 3
    st.save_session(sess)
    st.close()
    return dome


def dome_b_rows():
    t = NOW
    rows = []
    for mins in (35, 33, 31):
        rows.append({"time": iso(t - timedelta(minutes=mins)),
                     "ip": ACTOR_B, "kind": "scanner",
                     "severity": "low", "path": "/.env",
                     "ua": "FixtureBot/1.0",
                     "detail": "known scanner path"})
    for i, (user, pw) in enumerate(CREDS):
        rows.append({"time": iso(t - timedelta(minutes=30 - i)),
                     "ip": ACTOR_B, "kind": "login_attempt",
                     "severity": "medium", "path": "/staff/login",
                     "ua": "FixtureBot/1.0",
                     "detail": "credential submitted",
                     "username": user, "password": pw})
    rows.append({"time": iso(t - timedelta(minutes=25)),
                 "ip": ACTOR_B, "kind": "canary_credential",
                 "severity": "high", "path": "/staff/login",
                 "ua": "FixtureBot/1.0",
                 "detail": "a planted canary password was spent"})
    rows.append({"time": iso(t - timedelta(minutes=24)),
                 "ip": ACTOR_B, "kind": "canary_url",
                 "severity": "high", "path": "/internal/sync-fixture",
                 "ua": "FixtureBot/1.0",
                 "detail": "secret canary URL requested"})
    rows.append({"time": iso(t - timedelta(minutes=20)),
                 "ip": ACTOR_B, "kind": "maze_step",
                 "severity": "medium", "path": "/staff/verify",
                 "ua": "FixtureBot/1.0", "maze_step": 4,
                 "detail": "walked deeper into the maze"})
    return rows


def dome_c_rows():
    """The twin: same tools, trivial credential, different hands."""
    t = NOW
    return [
        {"time": iso(t - timedelta(minutes=45)), "ip": TWIN,
         "kind": "scanner", "severity": "low", "path": "/.env",
         "ua": "FixtureBot/1.0", "detail": "known scanner path"},
        {"time": iso(t - timedelta(minutes=44)), "ip": TWIN,
         "kind": "scanner", "severity": "low", "path": "/.git/config",
         "ua": "FixtureBot/1.0", "detail": "known scanner path"},
        {"time": iso(t - timedelta(minutes=43)), "ip": TWIN,
         "kind": "login_attempt", "severity": "medium",
         "path": "/staff/login", "ua": "FixtureBot/1.0",
         "detail": "credential submitted",
         "username": "admin", "password": "admin"},
    ]


def ghost_rows():
    t = NOW - timedelta(days=100)
    return [
        {"time": iso(t), "ip": GHOST, "kind": "canary_url",
         "severity": "high", "path": "/internal/sync-ghost",
         "ua": "OldBot/0.1", "detail": "secret canary URL requested"},
        {"time": iso(t + timedelta(minutes=5)), "ip": GHOST,
         "kind": "login_attempt", "severity": "medium",
         "path": "/staff/login", "ua": "OldBot/0.1",
         "detail": "credential submitted",
         "username": "admin", "password": "letmein"},
    ]


def intermediary_rows():
    """The actor's own credential list, arriving via a web archive's
    egress address — plus a canary spend. The behaviour is real; the
    address belongs to the archive, not the borrower."""
    t = NOW
    rows = []
    for i, (user, pw) in enumerate(CREDS):
        rows.append({"time": iso(t - timedelta(minutes=12 - i)),
                     "ip": INTERMEDIARY, "kind": "login_attempt",
                     "severity": "medium", "path": "/staff/login",
                     "ua": "ArchiveBrowser/3.0",
                     "detail": "credential submitted (via a web "
                               "archive's capture browser)",
                     "username": user, "password": pw})
    rows.append({"time": iso(t - timedelta(minutes=9)),
                 "ip": INTERMEDIARY, "kind": "canary_credential",
                 "severity": "high", "path": "/staff/login",
                 "ua": "ArchiveBrowser/3.0",
                 "detail": "a planted canary password was spent "
                           "(via the intermediary)"})
    return rows


def poisoning_rows():
    """One dome, two addresses, one crafted 10-pair list — built to
    stitch the two addresses into a single actor whose score clears
    the feed threshold. Under the old rules both addresses list.
    Under the poisoning gate, neither may."""
    base = NOW - timedelta(minutes=30)
    rows = []
    for ip, offset in ((POISON_A, 0), (POISON_B, 60)):
        for i, (user, pw) in enumerate(CRAFTED):
            rows.append({
                "time": iso(base + timedelta(seconds=offset + i * 120)),
                "ip": ip, "kind": "login_attempt", "severity": "medium",
                "path": "/staff/login", "ua": "CraftedBot/9.9",
                "detail": "credential submitted",
                "username": user, "password": pw})
    return rows


def behaviour_rows():
    """Two actors with the same manners — 10-second cadence, the
    same four scanner paths (walked in opposite orders, under
    different user-agents, so no tool signature matches), the same
    maze rhythm — but different credential lists and different
    addresses in the same /24, both trying the username 'ops'."""
    rows = []
    paths = ["/.env", "/.git/config", "/phpmyadmin", "/wp-config.php"]
    for ip, ua, pw, base, order in (
            (BEH_A, "BehBot/2.0", "alpha-pw",
             NOW - timedelta(minutes=20), paths),
            (BEH_B, "BehBot/2.1", "beta-pw",
             NOW - timedelta(minutes=18), list(reversed(paths)))):
        for i, p in enumerate(order):
            rows.append({"time": iso(base + timedelta(seconds=i * 10)),
                         "ip": ip, "kind": "scanner",
                         "severity": "low", "path": p, "ua": ua,
                         "detail": "known scanner path"})
        rows.append({"time": iso(base + timedelta(seconds=40)),
                     "ip": ip, "kind": "login_attempt",
                     "severity": "medium", "path": "/staff/login",
                     "ua": ua, "detail": "credential submitted",
                     "username": "ops", "password": pw})
        for i, step in enumerate((2, 3)):
            rows.append({"time": iso(base + timedelta(
                seconds=50 + i * 10)), "ip": ip, "kind": "maze_step",
                "severity": "medium", "path": "/staff/verify",
                "ua": ua, "maze_step": step,
                "detail": "walked deeper into the maze"})
    return rows


def alert_kinds(db_path):
    db = sqlite3.connect(db_path)
    try:
        return [r[0] for r in db.execute(
            "SELECT kind FROM alerts ORDER BY id")]
    finally:
        db.close()


def main():
    tmp = tempfile.mkdtemp(prefix="iron-dome-ledger-test-")
    base_cfg = json.load(open(os.path.join(BASE, "config.json")))
    cfg = {
        "server": base_cfg["server"],
        "business": base_cfg["business"],
        "delays": base_cfg["delays"],
        "alerts": {"file": True, "digest_mode": True,
                   "dedupe_window_seconds": 3600,
                   "high_dedupe_window_seconds": 300,
                   "smtp": {"host": "", "port": 587, "username": "",
                            "password": "", "from": "", "to": "",
                            "use_tls": True},
                   "webhook_url": ""},
        "paths": {"data_dir": os.path.join(tmp, "data"),
                  "log_dir": os.path.join(tmp, "logs")},
        "ledger": {
            "feed_score_threshold": 50, "feed_decay_days": 90,
            "door_min_score": 25, "campaign_window_seconds": 3600,
            "campaign_min_domes": 2, "campaign_min_hits": 6,
            "watchlist_patterns": ["smith"],
            "campaign_min_actors": 2,
            "intermediary_org_patterns": ["archive"],
            "intermediary_ip_classes": ["archive"],
            "enrichment_db": os.path.join(
                BASE, "enrichment_fixture.json"),
            "output_dir": os.path.join(tmp, "out"),
        },
    }
    led = ledger_mod.Ledger(cfg)
    alert_db = os.path.join(
        tmp, "data", "ledger", "alert-state", "state.db")
    try:
        # --- imports -------------------------------------------------
        dome_a = build_dome_a(tmp)
        sightings = ledger_mod.import_dome_dir(led, dome_a, "dome-a")
        added, skipped = ledger_mod.run_import(
            led, sightings, "dome directory (test fixture)", "dome-a")
        check("dome A imports through the real dome formats",
              added >= 10, f"added={added}")

        b_path = os.path.join(tmp, "dome-b.jsonl")
        write_jsonl(b_path, dome_b_rows())
        sightings = ledger_mod.import_jsonl(led, b_path, "dome-b",
                                            "dome")
        ledger_mod.run_import(led, sightings, "jsonl (test)", "dome-b")

        c_path = os.path.join(tmp, "dome-c.jsonl")
        write_jsonl(c_path, dome_c_rows())
        sightings = ledger_mod.import_jsonl(led, c_path, "dome-c",
                                            "dome")
        ledger_mod.run_import(led, sightings, "jsonl (test)", "dome-c")

        g_path = os.path.join(tmp, "ghost.jsonl")
        write_jsonl(g_path, ghost_rows())
        sightings = ledger_mod.import_jsonl(led, g_path, "dome-b",
                                            "dome")
        ledger_mod.run_import(led, sightings, "jsonl (test)", "dome-b")

        # --- dedupe ----------------------------------------------------
        sightings = ledger_mod.import_dome_dir(led, dome_a, "dome-a")
        added2, _skipped2 = ledger_mod.run_import(
            led, sightings, "dome directory (test fixture)", "dome-a")
        check("re-importing the same dome adds nothing (dedupe)",
              added2 == 0, f"added={added2}")

        # --- stitching -------------------------------------------------
        a1 = led.actor_for_ip(ACTOR_A)
        a2 = led.actor_for_ip(ACTOR_B)
        check("the actor's two addresses stitch into ONE actor "
              "(credential fingerprint, across IPs and domes)",
              a1 is not None and a2 is not None
              and a1["id"] == a2["id"])
        actor = a1
        check("the stitching basis names the credential list",
              "credential list" in actor["basis"],
              actor["basis"][:80])
        detail = ledger_mod.actor_detail(led, actor)
        check("the actor file holds the full credential list",
              set(detail["credentials"]) == set(CREDS),
              f"{len(detail['credentials'])} pairs")
        check("maze depth survived the stitch (deepest step 4)",
              detail["maze_depth"] == 4,
              f"depth={detail['maze_depth']}")
        check("canary events are on the actor's file",
              len(detail["canary_events"]) == 2,
              f"{len(detail['canary_events'])} events")

        twin = led.actor_for_ip(TWIN)
        check("the tool-signature twin was NOT merged (suggestive "
              "is not certain)", twin is not None
              and twin["id"] != actor["id"])
        check("the twin is recorded as a POSSIBLE LINK instead",
              len(detail["links"]) >= 1
              and "suggestive" in detail["links"][0]["reason"])

        tourist = led.actor_for_ip(TOURIST)
        check("the tourist is remembered as his own small actor",
              tourist is not None and tourist["score"] <= 2,
              f"score={tourist['score'] if tourist else None}")

        # --- enrichment ------------------------------------------------
        rec = led.enrichment(ACTOR_A)
        check("enrichment resolves from the LOCAL fixture file",
              rec is not None
              and rec["org"] == "Fixture Hosting Ltd")
        check("every enriched value carries its source — and the "
              "fixture's source says FIXTURE",
              rec is not None and "FIXTURE" in rec["source"],
              rec["source"] if rec else "")

        # --- the Shield Feed -------------------------------------------
        entries = ledger_mod.feed_entries(led)
        feed_ips = {e["ip"] for e in entries}
        check("the canary actor's addresses ARE on the Shield Feed",
              ACTOR_A in feed_ips and ACTOR_B in feed_ips)
        check("the feed entry says WHY (canary + multi-dome)",
              any("canary" in r for e in entries
                  if e["ip"] == ACTOR_B for r in e["reasons"]))
        check("the one-probe tourist is NOT on the Shield Feed",
              TOURIST not in feed_ips)
        check("the twin is NOT on the Shield Feed either",
              TWIN not in feed_ips)
        check("the ghost qualifies on merit but DECAYED off the feed "
              "(100 quiet days > 90)", GHOST not in feed_ips)
        ghost = led.actor_for_ip(GHOST)
        check("the ghost is still in the Ledger's memory (decay is "
              "a feed rule, not amnesia)", ghost is not None)

        txt, js, _ = ledger_mod.write_feed(led)
        with open(txt) as f:
            feed_txt = f.read()
        check("the feed writes one-IP-per-line text + JSON",
              ACTOR_B in feed_txt and os.path.exists(js))

        # --- aimed alerts ------------------------------------------------
        kinds = alert_kinds(alert_db)
        check("the watched name in the attacker's list fired "
              "WATCHLIST-NAME", "WATCHLIST-NAME" in kinds)
        check("the cross-dome spike fired CAMPAIGN",
              "CAMPAIGN" in kinds)

        # --- the actor reaches the real door ---------------------------
        p_path = os.path.join(tmp, "protected.jsonl")
        write_jsonl(p_path, [{
            "time": iso(NOW), "ip": ACTOR_B, "kind": "probe",
            "severity": "", "path": "/wp-login.php",
            "ua": "FixtureBot/1.0",
            "detail": "seen in the protected site's access log"}])
        sightings = ledger_mod.import_jsonl(led, p_path, "shop-main",
                                            "protected")
        ledger_mod.run_import(led, sightings, "jsonl (test)",
                              "shop-main")
        kinds = alert_kinds(alert_db)
        check("the known actor at the real door fired "
              "KNOWN-ACTOR-AT-DOOR (high)",
              "KNOWN-ACTOR-AT-DOOR" in kinds)
        detail = ledger_mod.actor_detail(led, actor)
        check("the protected-site appearance is on the actor's file",
              len(detail["protected_sightings"]) == 1)

        # --- the authority packet ---------------------------------------
        packet_dir = ledger_mod.build_packet(led, actor["label"])
        packet_txt = open(os.path.join(
            packet_dir, "packet.txt")).read()
        check("the authority packet tells the story (both addresses, "
              "the provider, the fingerprint)",
              ACTOR_A in packet_txt and ACTOR_B in packet_txt
              and "Fixture Hosting Ltd" in packet_txt
              and actor["fingerprint"] in packet_txt)
        check("the packet labels geolocation an ESTIMATE and names "
              "the fixture source honestly",
              "ESTIMATE" in packet_txt and "FIXTURE" in packet_txt)
        manifest = json.load(open(os.path.join(
            packet_dir, "manifest.json")))
        digest = hashlib.sha256(packet_txt.encode()).hexdigest()
        check("the packet's SHA-256 manifest verifies "
              "(chain of custody)",
              manifest["files"]["packet.txt"] == digest)
        appendix = open(os.path.join(
            packet_dir, "appendix-sightings.jsonl")).read()
        check("the appendix carries the raw sightings, credentials "
              "marked attacker-supplied in the packet",
              ACTOR_B in appendix
              and "ATTACKER-SUPPLIED" in packet_txt)

        # --- the whole-ledger report -------------------------------------
        report = ledger_mod.build_ledger_report(led)
        check("the Ledger report reads in plain language (actors, "
              "feed size, basis)", "THE LEDGER" in report
              and actor["label"] in report
              and "Addresses on the Shield Feed" in report)

        # === HARDENING PASS — poisoning, intermediaries, behaviour ===

        # --- the intermediary: borrowed infrastructure ---------------
        i_path = os.path.join(tmp, "intermediary.jsonl")
        write_jsonl(i_path, intermediary_rows())
        sightings = ledger_mod.import_jsonl(led, i_path, "dome-b",
                                            "dome")
        ledger_mod.run_import(led, sightings, "jsonl (test)",
                              "dome-b")
        tagged = led._db.execute(
            "SELECT COUNT(*) AS n FROM sightings WHERE ip=? AND "
            "intermediary=1", (INTERMEDIARY,)).fetchone()["n"]
        check("sightings via a web archive's egress are TAGGED as "
              "borrowed infrastructure", tagged == 4,
              f"tagged={tagged}")
        check("an intermediary address never becomes an actor — "
              "even when a canary is spent through it",
              led.actor_for_ip(INTERMEDIARY) is None)
        main_detail = ledger_mod.actor_detail(
            led, led.actor_for_ip(ACTOR_A))
        check("the credential list seen via the intermediary still "
              "LINKS to the actor who used it from his own address",
              any(m["ip"] == INTERMEDIARY
                  for m in main_detail["intermediary_matches"]))
        check("the main actor's file states its corroboration "
              "(2 domes)", "corroborated" in
              main_detail["corroboration"],
              main_detail["corroboration"])
        feed_ips = {e["ip"] for e in ledger_mod.feed_entries(led)}
        check("the intermediary address is NOT on the Shield Feed",
              INTERMEDIARY not in feed_ips)

        # --- the poisoning drill --------------------------------------
        p_path2 = os.path.join(tmp, "poisoning.jsonl")
        write_jsonl(p_path2, poisoning_rows())
        sightings = ledger_mod.import_jsonl(led, p_path2, "dome-b",
                                            "dome")
        ledger_mod.run_import(led, sightings, "jsonl (test)",
                              "dome-b")
        pa = led.actor_for_ip(POISON_A)
        pb = led.actor_for_ip(POISON_B)
        check("the crafted list DID stitch the two fed addresses "
              "into one actor (the bookkeeping stays honest — it is "
              "the consequences that are gated)",
              pa is not None and pb is not None
              and pa["id"] == pb["id"])
        check("…and the stitched score WOULD have cleared the feed "
              "threshold under the old rules", pa["score"] >= 50,
              f"score={pa['score']}")
        feed_ips = {e["ip"] for e in ledger_mod.feed_entries(led)}
        check("the poisoning gate kept BOTH addresses OFF the "
              "Shield Feed", POISON_A not in feed_ips
              and POISON_B not in feed_ips)
        p_detail = ledger_mod.actor_detail(led, pa)
        check("the actor file labels the stitch single-source / "
              "unverified", "single-source" in
              p_detail["corroboration"]
              and "UNVERIFIED" in p_detail["corroboration"],
              p_detail["corroboration"])
        withheld = ledger_mod.feed_withheld(led)
        check("the withholding is REPORTED, not silent",
              any(w["actor"] == pa["label"] for w in withheld))
        poison_packet = open(os.path.join(
            ledger_mod.build_packet(led, pa["label"]),
            "packet.txt")).read()
        check("the poisoned actor's packet carries the warning in "
              "its cover summary",
              "SINGLE-SOURCE — TREAT AS UNVERIFIED" in poison_packet
              and "Corroboration:" in poison_packet)

        # --- behavioural stitching -------------------------------------
        beh_path = os.path.join(tmp, "behaviour.jsonl")
        write_jsonl(beh_path, behaviour_rows())
        sightings = ledger_mod.import_jsonl(led, beh_path, "dome-c",
                                            "dome")
        ledger_mod.run_import(led, sightings, "jsonl (test)",
                              "dome-c")
        b1 = led.actor_for_ip(BEH_A)
        b2 = led.actor_for_ip(BEH_B)
        check("the behavioural twins were NOT merged (manners are "
              "not identity)", b1 is not None and b2 is not None
              and b1["id"] != b2["id"])
        b1_detail = ledger_mod.actor_detail(led, b1)
        check("identical cadence + coverage + a weak signal earned "
              "a BEHAVIOURAL possible link",
              any("behavioural" in link["reason"]
                  for link in b1_detail["links"]),
              b1_detail["links"][0]["reason"][:70]
              if b1_detail["links"] else "no links")
        t_detail = ledger_mod.actor_detail(
            led, led.actor_for_ip(TOURIST))
        check("the dissimilar one-probe tourist earned NO "
              "behavioural link",
              not any("behavioural" in link["reason"]
                      for link in t_detail["links"]))
    finally:
        led.close()

    failed = [n for n, ok in results if not ok]
    print()
    print(f"{len(results) - len(failed)}/{len(results)} checks passed.")
    if failed:
        print("FAILED:", "; ".join(failed))
        return 1
    print("The Ledger remembered everyone it should — and only "
          "barred the ones who earned it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
