# SAFETY.md — the pre-flight checklist

Iron Dome is built to be safe to run and safe to release. Before any
deployment, walk this list. If any box can't be ticked, stop and fix
that first.

## The legal rails (the design's hard limits)

- [ ] **Passive only.** The system serves decoy pages, delays its own
      responses, and writes logs. It contains no exploit, no payload,
      no zip bomb, no booby trap of any kind — check the code; that is
      the point of releasing it openly.
- [ ] **Own systems only.** It runs on a server the operator owns or
      rents, and only ever answers requests that arrive at it.
- [ ] **No firing back.** It never connects to, scans, probes,
      accesses, or impairs any visitor's computer. A probe's worst
      outcome is a slow page, a file full of fiction, and a line in a
      log. There is no code path that does anything else.
- [ ] **No reverse access.** Scam-baiters who remote into a scammer's
      machine or delete files are doing something this project
      deliberately does **not** do — that is the line between the maze
      (lawful deception on your own turf) and hack-back (not lawful,
      not here).
- [ ] **Deception stays home.** Every fake thing — the business, the
      files, the credentials — lives on the operator's own server.
      Nothing fake is planted on anyone else's system, and nothing here
      impersonates a real company, bank, or authority. The business is
      invented; check that your edits keep it invented.

## Data hygiene

- [ ] **No real data anywhere in the tree.** No real names, no real
      business, no real credentials, no real customer data — in code,
      config, decoy content, logs you might publish, or docs. Grep
      before you share: names, phone numbers, addresses, tokens.
- [ ] **Canary tokens are tripwires, not secrets that matter.** The
      planted passwords protect nothing and open nothing. If one leaks,
      nothing real is exposed — but rotate them anyway (delete the
      `tokens` table rows / state DB and restart to re-mint the URLs
      and passwords).
- [ ] **Logs contain other people's data** (visitor IPs, and whatever
      attackers typed). Treat logs as sensitive: keep them on the box
      or in your own storage, rotate them (deploy/logrotate), and
      think before publishing raw logs — redact IPs. In some
      jurisdictions IPs are personal data; if this ever goes beyond a
      personal learning sensor, get local legal advice *before*
      deployment, not after an incident.

## Operational safety

- [ ] **Isolation verified** (DEPLOY.md §0): own VPS, no bridge to
      anything real, no shared credentials, egress default-deny with
      dropped-outbound logging on.
- [ ] **Management door is separate and hard**: key-only SSH, no root
      login, not the port the world scans.
- [ ] **The service runs unprivileged** under the sandboxed systemd
      unit (or an equivalent): own user, no new privileges, read-only
      system, write access only to `data/` and `logs/`.
- [ ] **Tarpit bounds intact**: `max_seconds` and
      `max_concurrent_delayed` in config are at sane values. Unbounded
      delay is unbounded resource-holding — a tarpit that can exhaust
      its own server is a self-DoS (RESEARCH.md §3).
- [ ] **Clean snapshot taken** after the build, before exposure.
      Rebuild from it; never "clean" a suspect honeypot.
- [ ] **Provider terms skimmed** for your VPS host: no major provider
      bans passive honeypots by name (Dec 2026, RESEARCH.md §5), but
      all of them ban *outbound abuse* and hold you responsible for
      your instance — which is exactly why the egress rules exist.
- [ ] **Abuse-contact plan**: you know where provider abuse mail lands
      and you'll answer it the same day.

## The Ledger's rails (in addition to all of the above)

- [ ] **Passive data only.** The Ledger contains nothing but records
      of traffic that arrived at the operator's own decoys (plus the
      protected site's own logs, which the operator also owns). It
      makes **no network calls** — no lookups, no scans, no contact
      with any recorded address. Enrichment reads local files only.
- [ ] **Geolocation is an infrastructure estimate, never a person.**
      Every geo figure the Ledger prints carries its source and the
      word "estimate". An IP may be a rented server, a VPN exit, or a
      hijacked machine in a stranger's office. Never present a
      Ledger location as where a person is.
- [ ] **Stitching confidence is stated, not hidden.** Actors merge
      on a shared address (certain) or an identical credential list
      (strong) — never on a shared tool signature alone (suggestive;
      recorded as a possible link). If you can't say which rule
      linked two sightings, the link doesn't ship.
- [ ] **Corroboration is labelled, and single-source stitches are
      gated.** Every actor file states how many independent domes
      support it. A credential-fingerprint stitch resting on one
      dome — no canary, no protected-site appearance — does not
      list on the Shield Feed and carries a SINGLE-SOURCE warning
      in its packet: a deception-aware visitor can manufacture
      exactly that pattern by feeding one dome a crafted list
      (Ledger poisoning). Behavioural similarity (cadence +
      coverage) is a possible-link hint only; it never merges
      anyone, alone or otherwise.
- [ ] **Intermediaries are tagged, never blamed.** Sightings from
      an address your enrichment data identifies as borrowed
      infrastructure (web-archive egress, URL scanners — the
      `intermediary_*` config lists) are recorded and tagged; the
      address forms no actor and never lists. The actor behind
      borrowed infrastructure is not identified by the service's
      address — say so in any packet that touches the pattern.
- [ ] **The Shield Feed is a blocklist — handle it like one.** It
      lists addresses, with reasons and expiry, drawn only from your
      own domes' records. Feeding it into a real site's firewall is
      the operator's deliberate act; the decay window (default 90
      days) stays on, because addresses get reassigned and cleaned
      machines come back.
- [ ] **Sharing a packet is the owner's decision, every time.** The
      Ledger prepares authority packets (with hash manifests) but
      sends nothing, to anyone, ever. A packet contains attacker-
      supplied credentials and third-party IP addresses — treat it
      as sensitive evidence, not a press release.

## The one-sentence test

If you can't honestly say **"everything this system does happens on my
own server, to visitors who came to it, and the worst of it is wasting
their time while I take notes"** — don't deploy it.
