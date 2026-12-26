# RELEASE-CHECKLIST.md — from this folder to public

Everything below the line marked **OWNER'S TAP** is prepared. Everything
above it is a decision only the owner can make. Nothing in this file
has been published, pushed, or deployed.

## Done — release-ready in this folder

- [x] Code: stdlib-only Python, commented for a stranger to read,
      no personal data anywhere (fictional decoy identity only —
      grepped clean, see below).
- [x] Public README.md (concept, architecture, rails, honest limits).
- [x] MISSION.md (why this exists).
- [x] MIT LICENSE.
- [x] SAFETY.md + DEPLOY.md (rails + step-by-step, incl. isolation).
- [x] RESEARCH.md (in the parent folder) — the sourced evidence base.
- [x] Self-test passes 64/64 (55 after the two-reviewer tightening
      pass, 25 Dec 2026; +9 for the agent-shaped canaries and the
      projects page in the hardening pass), including restart
      persistence; server left stopped.
- [x] The Ledger (ledger.py): cross-dome stitching, local-file
      enrichment, Shield Feed with decay, the three aimed alerts,
      and hash-manifested authority packets. Its scenario test
      (ledger_selftest.py) passes 42/42 — a two-dome world on
      fixture data (documentation IP ranges only): the same actor
      stitched across two addresses by credential fingerprint, the
      one-probe tourist remembered but kept off the feed, a
      canary-qualified actor decayed off the feed after 100 quiet
      days, all three aimed alerts fired, and a packet whose
      SHA-256 manifest verifies. No network is touched by either
      test suite.
- [x] Hardening pass (HARDENING.md, 26 Dec 2026): Ledger poisoning
      defences (corroboration labels, the single-source feed gate,
      ≥2-actor CAMPAIGN rule, packet warnings), intermediary
      tagging, the behavioural possible-link key, agent-shaped
      canaries (staff API + tool manifest) — covered by 14 new
      Ledger checks and 9 new dome checks above.
- [x] **Self-audit gate**: `python3 selfaudit.py` passes 16/16 —
      the decoy examined the way a deception-aware agent would
      (graph, cross-surface consistency, protocol-vs-banner, canary
      placement, maze enumeration, world census). Run it against
      the final deployment config before go-live; a flag blocks
      the release until it is fixed or explicitly accepted in
      HARDENING.md's residuals.
- [x] Load test (loadtest.py, LOADTEST.md): 9/9 — 6,000 requests
      at 48 concurrent plus 2,000 at 200 concurrent, zero accepted
      requests lost, SQLite counters exact, homepage p95 5 ms
      during the burst.
- [x] Anonymisation pass: no owner names, no real business names, no
      real people, addresses, or credentials in the v2 tree. Decoy
      data is generated fiction (phone numbers from the range
      reserved for fiction, example.invalid addresses, invented
      staff).

## Owner decisions — needed before anything goes public or live

- [ ] **GitHub account + repository name** (e.g. `iron-dome-honeypot`).
      New repo, or under an existing account?
- [ ] **Public from day one, or private first** for a final read?
- [ ] **VPS provider + region** for the live deployment
      (DigitalOcean $6 / Vultr $5 / Linode $5 / Lightsail $5–$7;
      region should fit the decoy's story).
- [ ] **Domain**: none needed (a raw IP is fine and arguably more
      realistic); a cheap domain is optional if he wants the decoy to
      have a name. Buying one is a spending decision.
- [ ] **Alert destination**: ntfy topic (free), Pushover ($4.99
      one-time), a chat webhook, or a send-only email — and whose
      phone it should wake.
- [ ] **Contact/abuse posture**: whether to pre-notify the VPS
      provider's abuse desk in writing (recommended in DEPLOY.md §7).
- [ ] **Ledger inputs** (only when the Ledger goes live): a real
      local GeoIP/ASN database file for enrichment (the bundled
      fixture is test data), the protected business's staff-login
      watchlist patterns, and whether the Shield Feed gets wired
      into the real site's firewall — each packet share remains a
      separate, per-packet decision.

---

## OWNER'S TAP — the line

The following steps happen only when the owner says go, in person.
They are listed so he can see exactly what his "go" would set in
motion — nothing here has been started.

1. `git init` in this folder, first commit, push to the chosen repo.
2. Provision the VPS; work DEPLOY.md top to bottom.
3. Point alerts at the chosen destination; run the fingerprint
   pre-flight (DEPLOY.md §6).
4. Announce (or don't) — a quiet sensor is a valid choice.
