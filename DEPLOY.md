# Deploying Iron Dome v2 — step by step

Read SAFETY.md first. Then work this checklist top to bottom. The whole
deployment is one small Python program on one cheap VPS — the
checklist is long because the *containment* is the product, not the
code. Budget: **$4–$12/month** all-in at December 2026 prices
(RESEARCH.md §5).

---

## 0. The isolation rules (non-negotiable)

These come straight from the Honeynet Project's founding doctrine —
**data control first, then capture, then analysis** — translated to one
VPS:

- [ ] The honeypot gets its **own VPS**. Nothing else lives on it: no
      real website, no mail, no personal files, no other projects.
- [ ] It is **never bridged to a real network**: not on a home server
      behind the household NAT, no VPN/tunnel/private-network path
      into anything real.
- [ ] **No shared credentials, ever.** No password, SSH key, API token,
      or backup destination on this box may work anywhere else. A
      credential found on the honeypot must be worthless everywhere.
- [ ] **No real data** on the box. Fake business, fake people, fake
      files — the defaults already are. Keep them that way.
- [ ] **Egress default-deny.** Outbound is the liability (see step 3).

## 1. Get the VPS

- [ ] Smallest 1 GB-class tier is plenty (DigitalOcean $6, Vultr $5,
      Linode $5, Lightsail $5–$7 — Dec 2026, RESEARCH.md §5).
- [ ] Pick a region that fits the decoy's story (a Millbrook
      landscaping firm should not be hosted on another continent if a
      human checks latency — RESEARCH.md §2).
- [ ] Choose a current Ubuntu/Debian LTS image. Note the root password
      somewhere safe; you'll disable password login in a moment.

## 2. Harden the host (harden the host, leave the decoy looking soft)

- [ ] Create the service user: `sudo useradd -r -s /usr/sbin/nologin irondome`
- [ ] Create your own admin user; add your SSH **key**; confirm key
      login works.
- [ ] In `/etc/ssh/sshd_config`: `PasswordAuthentication no`,
      `PermitRootLogin no`. Move SSH to a non-standard port if you
      like; the decoy is the web honeypot — your management door should
      be boring and, where possible, restricted to your IP.
- [ ] Enable automatic security updates
      (`sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades`).
- [ ] Turn on NTP (usually on by default) — logs in UTC are only useful
      if the clock is true.

## 3. Firewall — both layers, default-deny

Provider cloud firewall **and** host firewall (ufw/nftables). Both.

**Inbound — allow only:**
- [ ] The decoy web port (step 4 sets it; 80, or 8080 behind nothing —
      simplest: set the config port to 80 and let the systemd unit's
      sandboxing handle the rest; the process is unprivileged by
      design but port 80 needs `AmbientCapabilities` or a redirect —
      the low-effort route is config port 8080 + an iptables REDIRECT
      80→8080).
- [ ] Your management SSH, from your IP if it is stable.

**Outbound — deny by default, then allow only:**
- [ ] DNS (port 53) and NTP (port 123) — the box needs to resolve and
      keep time.
- [ ] HTTP/HTTPS to your OS package mirrors (updates).
- [ ] Your alert destination (the webhook host or SMTP server), if
      configured.
- [ ] **Log dropped outbound connections.** That log is a compromise
      signal: the decoy has no legitimate reason to reach out to
      strangers. A contained honeypot that starts trying to scan the
      internet is a honeypot that has been taken — rebuild it (step 7).

## 4. Install Iron Dome

- [ ] Copy the `v2/` folder to `/opt/iron-dome/v2` on the VPS.
- [ ] `sudo chown -R irondome:irondome /opt/iron-dome/v2/data /opt/iron-dome/v2/logs`
      (the code itself can stay root-owned and read-only to the service).
- [ ] Edit `config.json`:
  - [ ] `server.host` → `0.0.0.0`, `server.port` → `8080`.
  - [ ] Business identity — keep it fictional, keep it *consistent*
        (name, town, staff, dates all from one story, RESEARCH.md §2).
  - [ ] Delays — the defaults are sane. Do not raise `max_seconds`
        casually; read RESEARCH.md §3 first.
- [ ] Alerts (pick at least one real destination, or accept file-only):
  - [ ] **Webhook (recommended)**: set `alerts.webhook_url` to an ntfy
        topic URL (`https://ntfy.sh/<unguessable-topic>` — free tier
        is 250 msgs/day; a public topic is public, so make the topic
        name a secret), a Pushover endpoint ($4.99 one-time), or a
        Slack/Discord incoming webhook. HIGH alerts go out immediately;
        the digest goes when you run `--digest`.
  - [ ] **Email**: fill `alerts.smtp` with a **send-only** credential
        (an app password on a throwaway mailbox — never your main
        mailbox password).
- [ ] Run the self-test against the deployment config before going
      live: `python3 selftest.py` uses its own throwaway config, so
      also do a manual smoke test: start the server, browse the
      shopfront, walk the maze once, run `--report`, read the story.

## 5. Run it as a service

- [ ] `sudo cp deploy/iron-dome.service /etc/systemd/system/`
- [ ] `sudo systemctl daemon-reload && sudo systemctl enable --now iron-dome`
- [ ] `systemctl status iron-dome` — confirm it's up.
- [ ] `sudo cp deploy/logrotate.iron-dome /etc/logrotate.d/iron-dome`
      (fix the path inside if you installed elsewhere).
- [ ] Set a daily digest habit: run
      `python3 iron_dome.py --digest` yourself each morning, or add a
      cron line for the irondome user. The digest is the noise; HIGH
      alerts already went out live.

## 6. Pre-flight: fingerprint yourself (RESEARCH.md §2)

Attack your own decoy from a *different* network before you trust it:

- [ ] `curl -sI http://<vps>/` — header order and the `Server:` banner
      tell the same story as the pages.
- [ ] `nmap -sV -O <vps>` — only the ports you intended, versions that
      fit the story.
- [ ] Try a deliberately wrong password at the staff login — it must
      *not* be accepted, and the failure must feel like a real system.
- [ ] Walk the whole maze once yourself; trip each canary; confirm each
      alert arrives and names the placement that fired.
- [ ] A week after launch, look the IP up on Shodan Honeyscore
      (https://honeyscore.shodan.io/). If it scores as an obvious
      honeypot, fix the tells it found.
- [ ] Put a **rebuild-and-rotate date** in your calendar (quarterly is
      fine). Every sensor is eventually detected; rotation is planned,
      not a failure.

## 7. If something goes wrong

- [ ] **Abuse email from the provider?** Answer the same day: this is a
      contained, passive honeypot; egress is default-deny; here is
      what you have done. A paper trail turns a suspension into a
      conversation. Consider telling the provider's abuse desk *in
      advance*, in writing, that the instance is a passive research
      honeypot with outbound controls.
- [ ] **Signs the host itself (not the decoy) is compromised** —
      dropped-outbound logs lighting up, processes you don't
      recognise: **destroy and rebuild from your clean snapshot. Do
      not try to clean a honeypot.**
- [ ] **A HIGH alert fires?** That's the system working. Read the
      report, note which tripwire, keep the logs. Nothing on the box
      is real, so nothing was stolen — the alert *is* the product.

## 8. Ongoing rhythm

- Daily: glance at the digest (2 minutes).
- Weekly: skim the report — top IPs, credentials tried, maze depth.
  Retire or re-tier any alert kind that only ever cries wolf
  (RESEARCH.md §4).
- Quarterly: rebuild-and-rotate (step 6), refresh the decoy's story
  details (dates, "recent" content) so the set doesn't age in place.

## 9. The Ledger — the memory across domes (operator-side)

The Ledger (`ledger.py`) is the cross-deployment layer: it stitches
every dome's sightings into actor files, exports the Shield Feed for
the real site's defences, fires the three aimed alerts, and prepares
authority packets. It is **not** part of the decoy.

- [ ] **Run it on the operator's machine, never on the decoy box.**
      The decoy stays dumb and disposable; the memory lives with the
      operator. The Ledger makes no network calls of its own — it
      reads files you hand it.
- [ ] **Import rhythm**: after each dome's daily digest (or weekly —
      the Ledger dedupes, so re-importing the same logs is harmless),
      copy each dome's folder (or just its `logs/` + `data/state.db`)
      to the operator machine and run:
      `python3 ledger.py --import-dome /path/to/dome --site dome-a`
      Give every dome a stable `--site` name and never change it —
      stitching leans on it.
- [ ] **Enrichment (optional)**: obtain a GeoIP/ASN database that
      ships as a local file (a MaxMind-style CSV with columns
      `network,country,region,city,asn,org,abuse_contact,ip_class`,
      or a JSON in `enrichment_fixture.json`'s shape) and set
      `ledger.enrichment_db` in config.json to its path. The Ledger
      reads it locally; nothing is queried online. **Never** point a
      real deployment at `enrichment_fixture.json` — it is labelled
      test data on documentation IP ranges, and its values will say
      FIXTURE in every output, on purpose.
- [ ] **Watchlist**: set `ledger.watchlist_patterns` to regexes for
      the protected business's staff-login pattern (e.g. the
      `firstinitial.surname` shape, or specific names). A harvested
      username that matches fires the WATCHLIST-NAME alert.
- [ ] **The protected site's sightings**: convert the real site's
      access-log lines of interest into the canonical JSONL format
      (see `ledger.py --import-jsonl` — fields: time, ip, kind,
      path) and import with `--site-kind protected`. When an address
      with real Ledger history shows up there, the
      KNOWN-ACTOR-AT-DOOR alert fires immediately.
- [ ] **Wire the Shield Feed into the real defences** (this is the
      feed's whole purpose — and it is a deliberate act each time):
      run `python3 ledger.py --feed` on the operator machine, review
      `shield-feed.json` (every entry carries its score and its
      reasons), then feed `shield-feed.txt` to the tooling that
      guards the REAL site — e.g. a Cloudflare firewall rule /
      IP access rule built from the list, a CrowdSec decisions
      import, or a plain server-level blocklist. Re-export and
      re-apply on the same rhythm as your imports; entries decay
      off after `ledger.feed_decay_days` (default 90) quiet days,
      so a stale list un-applies itself only if you re-apply it —
      put the re-apply in the same cron habit as the digest.
- [ ] **Authority packets**: `python3 ledger.py --packet ACTOR-0001`
      writes a self-contained packet (summary + raw appendix +
      SHA-256 manifest) under the output dir. Preparing one sends
      nothing. Whether it goes to a provider abuse desk or an
      agency, and when, is the owner's call, made fresh each time
      (SAFETY.md, "The Ledger's rails").
- Ledger rhythm: import after each dome digest; skim
  `python3 ledger.py --report` weekly alongside the dome report;
  re-export the feed whenever the report's actor list changes
  materially.

## 10. Footprint ageing — why the domain decision shouldn't wait forever (PREP ONLY)

*Nothing in this section has been done. No domain has been bought,
no VPS provisioned, nothing registered or deployed. It is written
down now because one part of the decoy's realism cannot be
hurried later.*

The threat assessment's largest fingerprint gap
(AI-THREAT-ASSESSMENT.md §2.6) is not in the code: it is the decoy's
**lack of a past**. A deception-aware examiner checks the surfaces
around the site — domain age, archive history, search presence,
directory listings. A domain registered last Tuesday has none of
these, and no configuration can fake them: the only cure is *time*.
A domain that has existed for a year — crawled, archived, boring —
is a materially different object from a fresh one, and the year
only starts when the domain does.

So the sequencing recommendation, when the owner is ready to make
the calls listed in RELEASE-CHECKLIST.md (GitHub repo, VPS
provider/region, domain, alert destination):

1. Decide the **domain** question early, even if deployment waits.
   Registering the domain starts the ageing clock; the dome itself
   can go live weeks later without losing the accrued history.
2. Put the shopfront up on it as soon as the VPS exists, even
   before the full pre-flight is finished — a live, crawlable,
   unremarkable small-business site is what accrues archive and
   search history. The tripwires work from day one; the *history*
   is what takes the year.
3. Seed the boring surfaces a checker cross-references (a maps /
   directory listing in the business's name) once the site is live,
   so the footprint agrees with itself when someone looks.

What this waits on is unchanged: the owner's tap on the release
decisions. This section exists so that when that tap comes, nobody
discovers the ageing problem a year late.
