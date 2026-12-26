# Iron Dome

**A passive defensive honeypot for small businesses, built like a
scam-baiter's maze.**

Iron Dome is a fake small-business website — a landscaping firm that
does not exist — with a staff portal that is all trap and no treasure.
Attackers who come probing get a believable shopfront, a login that
almost works, decoy files full of fiction, and planted credentials that
phone home the moment anyone tries to spend them. Everything they do is
logged. Nothing they find is real. And nothing — *nothing* — is ever
sent back at them.

> The name is the idea: like the missile shield, this is a dome over a
> small place that can't defend itself any other way. Radar (logging),
> interceptors (friction and fiction on your side of the fence), and
> intelligence (a plain-language report of who came, what they tried,
> and what they touched).

**Why it exists:** see [MISSION.md](MISSION.md). The short version:
the same open tools and AI assistance that get blamed for empowering
attackers also built this — a defensive tool for the kind of business
that can't afford a security team. It is released openly so anyone can
run it, audit it, and improve it.

---

## The baiter principle

Iron Dome is designed the way scam-baiters like Kitboga build their
mazes (his fake Bitcoin-ATM redemption maze held ~500 scammers for a
combined ~3,953 hours — see [RESEARCH.md](RESEARCH.md)):

- **Almost-success beats a locked door.** A flat "access denied" ends
  the visit in seconds — but so does a login that accepts *everything*,
  once a human tests it with a nonsense password and watches it wave
  them through (the single most common honeypot tell). So Iron Dome's
  login rejects a first attempt the ordinary way, then accepts a
  plausible attempt and asks for *one more step* — a verification
  code, an identity check, a manager's approval — forever. It never
  completes, because there is nothing behind it.
- **Every step is an intelligence ask.** The *process* interrogates:
  the credential they tried, the code they entered, the employee ID
  and email they supplied. Credential lists attackers use are the
  intelligence gold, and the maze collects them as a by-product.
- **Failure is never the trap's fault.** "That code doesn't match."
  "Your session expired." Mundane errors keep an intruder debugging
  their own input instead of questioning the site.
- **Cost is imposed in time, never in damage.** A tarpit makes the
  dome's own pages slower for persistent probers — friction on our
  turf, capped and bounded so it can never exhaust our own server.

## The legal rails — stated proudly, because they're the point

- **Passive only.** Serves decoy pages, delays its own responses,
  writes logs. No payloads, no exploits, no zip bombs, no booby traps.
- **Own systems only.** Runs on your server; only answers requests
  that arrive at it.
- **No hack-back, ever.** It never connects to, scans, accesses, or
  impairs a visitor's machine. Scam-baiter techniques that cross that
  line (reverse access, deleting files) are deliberately excluded —
  the maze is the model, the revenge is not.
- **No real data.** The business, people, files, and credentials are
  100% fictional. The planted passwords are canary tokens: they open
  nothing and exist only to announce themselves when used.

Full pre-flight list: [SAFETY.md](SAFETY.md).

## What it does

| Layer | What happens |
|---|---|
| **Shopfront** | A believable multi-page site (home, services, projects, contact, staff) for the fictional firm. Fast, quiet, no alerts — real visitors see a normal business. |
| **The Maze** | Staff login — a first attempt gets an ordinary "invalid username or password", exactly like a real portal (a login that waves every credential through is the classic honeypot tell); a repeat attempt walks into verification: code step (the first code never matches, and advancing takes a plausible one) → identity confirmation → "manager approval" → sign in again. Loops forever, logging everything typed. A password-reset side maze where codes are always "expired". |
| **Tripwires** | Three secret canary URLs (hidden link, IT-notes link, a URL inside the decoy database export), two canary passwords minted fresh for each deployment (never written in the source — in an open-source project, a hardcoded canary is a public signature), decoy loot files whose listing sizes are computed from the real generated files (a ~41 KB "customer list" of generated fiction, a database export, a payroll file). |
| **Agent-shaped canaries** | Humans browse pages; agents enumerate APIs and tool servers — so the decoy keeps a read-only staff API (`/api/v1/…`) and a field-tools manifest (`/mcp`) in the same fictional character, with a canary **API key** planted in a config-style response and a canary **token** in the manifest's auth block. Spending either anywhere — login password, Bearer header, X-Api-Key header — trips the same top-tier wire. |
| **Scanner dictionary** | ~40 paths bots always probe (`/.env`, `/.git/config`, `/phpmyadmin`, `/actuator/env`, …) get a bland 404, a log line, and a slower reply next time. |
| **Tarpit** | Per-IP threat scoring in SQLite; delays grow with score and failed logins, hard-capped, jittered (a metronome is a tell), and computed from the score as it stood *before* the current request — so a tripwire never announces itself through its own response time. Global **and** per-IP caps on concurrent slow responses, plus a hard ceiling on worker threads (fail-fast 429 / shed connections past them — the tarpit can never become a self-DoS). |
| **Alerts** | Three severities: **LOW** probes → daily digest; **MEDIUM** credential/maze activity → digest (or immediate, configurable); **HIGH** canary touch or loot download → immediate. (Kind, IP) dedupe counts repeats instead of re-sending them; HIGH repeats inside a short window (default 5 minutes) are counted, not re-sent, so a hammered tripwire can't flood the operator's inbox — the first touch always fires. Outputs: file log always; email (SMTP) and generic webhook (ntfy/Pushover/Slack/…) as fill-in-the-config options. |
| **Report** | `python3 iron_dome.py --report` — plain language: totals, top IPs by threat score, most-probed paths, usernames and passwords attackers tried, maze depth, recent alerts. The web version (`/report`) answers **only to the server itself** (loopback); to everyone else it is a bland 404 — a public report would hand attackers the tripwire map and other visitors' addresses. |
| **The Ledger** | `ledger.py` — the cross-deployment memory, run operator-side (never on the decoy box). It imports sightings from many domes, **stitches** them into actor files (same address anywhere = certain; the identical credential list at two domes = strong; a shared tool signature is recorded as a *possible link* and never merges anyone), and **enriches** each address from a LOCAL GeoIP/ASN file — geolocation printed as an estimate of the infrastructure, with its source named, never as a person's location. Every actor file carries a **corroboration label** (how many independent domes support it; a one-dome stitch is labelled UNVERIFIED — the Ledger-poisoning defence, see HARDENING.md). Sightings from **intermediary** addresses (borrowed infrastructure — a web archive's egress, a URL scanner) are tagged and never become actors: the behaviour is recorded, the borrowing service is not blamed. A third possible-link signal, **behavioural similarity** (cadence + path coverage, plus a weak identity signal), is recorded with the same suggestive-only discipline. |
| **Shield Feed** | The Ledger's blocklist export (one-IP-per-line text + JSON with scores and reasons). An address is listed only if its actor touched a canary, appeared at 2+ domes, or scored over the threshold — one-probe tourists are the weather, and a feed that lists the weather gets uninstalled. A **poisoning gate** adds one more rule: a credential-fingerprint stitch resting on a single dome, with no canary touch and no protected-site appearance, is *withheld* (and the withholding is reported, not silent) — that pattern is exactly what a deception-aware visitor manufactures by feeding one dome a crafted list. Addresses **decay** off the feed after a configurable quiet window (default 90 days): addresses get reassigned and hijacked machines get cleaned. |
| **Aimed alerts** | The Ledger fires exactly three, through the same tiered dispatcher: **KNOWN-ACTOR-AT-DOOR** (an address with real Ledger history appears at the protected real site — HIGH), **CAMPAIGN** (the same path spiking across domes inside an hour, from at least two *distinct* actor clusters — one actor hammering is a nuisance, not a wave), **WATCHLIST-NAME** (a harvested username matches the protected business's staff-login pattern). Everything else stays in the digest. |
| **Authority packet** | `python3 ledger.py --packet ACTOR-0001` — a self-contained evidence file per actor: plain-language cover summary with confidence labels, the stitched timeline, the infrastructure table (providers, abuse contacts, labelled geo estimates), the credential fingerprint with the attacker-supplied lists in an appendix, and a SHA-256 manifest for chain of custody. The Ledger only *prepares* packets; whether one is ever sent, and to whom, is the owner's decision. |

State (threat scores, sessions, tokens, alert history) lives in one
SQLite file and **survives restarts** — a dome that forgets its
attackers every reboot is not a dome.

## Run it

Python 3, standard library only. Nothing to install.

```bash
python3 iron_dome.py            # serves config.json's host:port
                                # (default http://127.0.0.1:8080)
python3 selftest.py             # the dome attacks itself: 64 checks
python3 selfaudit.py            # the decoy, examined the way a
                                # deception-aware agent would: 16 checks
python3 loadtest.py             # agent-cadence flood + log integrity:
                                # 9 checks (results: LOADTEST.md)
python3 iron_dome.py --report   # what the radar saw
python3 iron_dome.py --digest   # today's batched low/medium alerts

# The Ledger (operator-side — see DEPLOY.md §9):
python3 ledger.py --import-dome /path/to/a/dome --site dome-a
python3 ledger.py --import-jsonl sightings.jsonl --site shop-main \
    --site-kind protected       # the real site's converted logs
python3 ledger.py --report      # every dome, one memory
python3 ledger.py --feed        # the Shield Feed (blocklist export)
python3 ledger.py --packet ACTOR-0001   # an authority evidence packet
python3 ledger_selftest.py      # two-dome stitching scenario: 42 checks
```

Configuration is one file, [`config.json`](config.json): ports, the
fictional business identity, tarpit tuning, and alert settings (SMTP
and webhook are blank — inert — until you fill them in).

## Deploy it

A $5–$6/month VPS, its own host, egress locked down, logs rotating:
the full step-by-step is [DEPLOY.md](DEPLOY.md), including the
isolation rules (own VPS, no shared credentials, never bridged to a
real network), the sandboxed systemd unit in
[`deploy/`](deploy/), and how to fingerprint your own decoy before the
attackers do. Total realistic cost: **under $12/month**.

## What this is not

- **Not a fortress.** Iron Dome does not protect a real website. Real
  protection is the boring, proven stack: a real firewall/WAF in front
  of the real site (Cloudflare's free tier covers most small
  businesses), updates, backups, unique passwords with MFA. Iron Dome
  is the *tripwire layer next to* real defences — the thing that
  notices, loudly, when someone touches what no customer ever touches.
- **Not a high-interaction honeypot.** There is no real OS, shell, or
  database behind the decoys, by design: low/medium interaction is the
  level a small operator can contain and maintain (see RESEARCH.md
  §2). What it captures — who probed, which credentials, which paths,
  who touched the tripwires — is the intelligence a small operator can
  actually act on.
- **Not a weapon.** See the rails above. If you fork this to add
  payloads or retaliation, you've built a different project — and
  taken the legal risk with you.
- **Not an identification service.** The Ledger stitches *patterns
  of behaviour*, not people. An IP address is a network connection —
  often a rented server or a stranger's hijacked machine — and the
  geolocation it prints is an estimate of where that infrastructure
  sits, labelled with its source. Actor files say "this list, this
  toolkit, these doors, these dates" — never "this person".

## Files

```
iron_dome.py   the server (routing, the maze, the tarpit)
content.py     the set design: every decoy page + generated fake loot
state.py       SQLite memory: threat scores, intel, alerts, sessions
alerts.py      tiered alert dispatcher (file / SMTP / webhook / digest)
report.py      the plain-language radar report
ledger.py      the Ledger: cross-dome stitching, enrichment, Shield
               Feed, aimed alerts, authority packets
enrichment_fixture.json
               labelled TEST data for the Ledger's enrichment loader
               (documentation IP ranges only — not real-world data)
config.json    all configuration, incl. the fictional business identity
selftest.py    simulated-attacker test suite (64 checks)
ledger_selftest.py
               two-dome Ledger scenario (42 checks)
selfaudit.py   deception-aware self-examination (16 checks) — a
               pre-deployment gate
loadtest.py    agent-cadence load + log-integrity test (9 checks)
LOADTEST.md    the load test's measured results
HARDENING.md   the December 2026 hardening pass: what changed, what
               each defence assumes, and the honest residuals
DEPLOY.md      step-by-step deployment checklist
SAFETY.md      pre-flight safety checklist — the legal rails
MISSION.md     why this exists
deploy/        systemd unit (sandboxed) + logrotate config
```

## The other dome

Iron Dome's sibling is
[Home Dome](https://github.com/nickstrooo-bot/home-dome): the same
doctrine — passive, plain-language, nothing leaves unchosen — moved
indoors, as a free DNS guardian for the home that explains itself in
words a person can read aloud. One doctrine, two domes.

## License

MIT — see [LICENSE](LICENSE). Run it, audit it, improve it, share it.
