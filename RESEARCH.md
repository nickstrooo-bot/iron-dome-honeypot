# Iron Dome v2 — Research

**Compiled:** 25 December 2026
**Purpose:** The evidence base behind the v2 design. Everything here is about
*passive* defence: decoys, friction, and tripwires on the defender's own
systems. No payloads, no hack-back, no touching an attacker's machine —
those techniques exist in the scam-baiter world and are explicitly out of
scope for this project.

**How to read the flags:** **[Documented]** = stated in a named, checkable
source. **[Principle]** = a design lesson drawn from documented facts; the
transfer to a web honeypot is our analysis. **[Lore]** = repeated in
secondary coverage, not confirmed in a primary source — never a basis for
a build decision.

---

## 1. The baiter maze — why almost-success beats a locked door

The model is Kitboga, a pseudonymous Twitch/YouTube scam-baiter whose team
of 12 poses as victims to waste scammers' time and collect intelligence.
Primary source: *Decrypt*, "This Fake Bitcoin ATM Scheme Has Wasted 4,000
Hours of Scammers' Time", 27 July 2025. **[Documented]**

### The Bitcoin ATM maze, as documented

- Scammers demanded payment via Bitcoin ATM. Kitboga's team took a real
  ATM receipt and Photoshopped it: the QR code links to *their* fake
  exchange; the 1-800 number is *their* number. In Kitboga's words, the
  receipt is "sort of the entrance to this maze."
- Scale over more than a year: **~500 scammers, 3,953 hours total**
  (164 days), average just under 3 hours each. **Longest single scammer:
  156 hours (6.5 days)** trying to redeem Bitcoin that did not exist.
- Inside the maze, in order:
  1. **Tedious, subjective CAPTCHAs** — estimate how many nuts are in a
     bucket, judge how tall a wave is. No objectively checkable answer,
     so there is no clean "wrong, leave" exit.
  2. **A wallet-address step that fails.** The address "doesn't process
     correctly"; the scammer is told to call the hotline.
  3. **A confusing phone menu that always mishears** the last four digits
     of the caller's wallet, then promises a transfer to a human.
  4. **A hold that never ends** — up to two hours, fax-machine recordings,
     a "call centre" nobody can hear.
  5. **Active presence checks** — every couple of minutes the caller must
     repeat a ridiculous phrase ("super smelly ghost", "purple
     porcupine", "resourceful rattlesnake") to prove they are still there.
- **Attention occupation is the point.** The team only counts time spent
  *attentively* on hold or working the site, so 3,953 hours is
  conservative: a scammer chanting phrases into a dead line cannot be
  scamming anyone else at the same time.
- **It is modular**: "an infinite maze with doors that his team can
  toggle on or off, depending on what they want to do with an attacker."
- **It is his best intelligence tool** (second-best for time-wasting,
  behind his AI call bots). Scammers who believe they are close to
  ~$30,000 hand over the wallet they funnel all their crypto through,
  sign-up details, in one documented case camera access. That material
  goes to law enforcement and to Kraken (a partner), and has helped
  freeze attackers' funds on reputable exchanges.

Source: https://decrypt.co/331845/fake-bitcoin-atm-scheme-wasted-4000-hours-scammers-time

### The earlier versions of the same idea

- **Fake bank site** for refund scams: a full fake online-banking site,
  built because the scam requires the "victim" to log into banking while
  the scammer watches. Stocked with time-wasting features. **[Documented
  — Wikipedia summary of Kitboga's own material]**
- **The decoy desktop**: baiters run a separate VM, aged and "spoofed" to
  look like a well-used average computer, stocked with dummy files
  disguised as confidential data (card details, passwords) for the
  scammer to find and "steal". **[Documented]**
  Source: https://en.wikipedia.org/wiki/Kitboga_(streamer) ;
  https://en.wikipedia.org/wiki/Tech_support_scam
- **The Kraken spoof account (May 2023)**: Kraken built Kitboga a fake
  account environment apparently holding ~$450,000. A scammer tried to
  withdraw it to his own wallet — and supplied a Kraken-hosted wallet
  address, which let the exchange identify and flag him. The trap's
  purpose was exactly this: harvest the attacker's own identifiers.
  Source: https://cointelegraph.com/news/to-catch-a-scammer-kraken-builds-fake-crypto-account-to-bait-fraudsters
- **[Lore]** A republication of the Decrypt story adds a claim that the
  team donated ~$120,000 in minimum-wage-equivalent wasted hours to
  anti-fraud NGOs. That claim is **not in the Decrypt original**. Do not
  cite it as fact.

### Design principles that transfer to a defensive web honeypot

1. **Almost-success beats a locked door. [Principle]** A flat "invalid
   password" ends the visit in seconds and teaches the intruder only that
   a door exists. A flow that accepts a plausible credential, shows a
   plausible next step, then asks for one more verification keeps a human
   intruder working — and talking. *This is why v2's login is a maze, not
   a wall.*
2. **Escalating investment (sunk cost). [Documented psychology;
   Principle transfer]** People keep investing because of what they have
   already put in (Arkes & Blumer 1985; Staw 1976). Sequence the maze so
   cost rises gradually: quick login first, then a form, then a
   "verification", then a wait. Quitting at minute 40 means admitting the
   first 40 were wasted.
3. **Every step is an intelligence ask disguised as a process step.
   [Principle]** The maze never interrogates; the *process* interrogates.
   Each step naturally requires the next identifier: the credential tried,
   the email on file, the employee ID, the code "we sent". If a step asks
   for nothing, it only wastes time; a step that asks for something
   plausible wastes time *and* collects. Credential lists attackers try
   are intelligence gold.
4. **Failure belongs to the intruder or "the system", never to the trap.
   [Principle]** "Doesn't process correctly." "Session expired." "That
   code doesn't match." Mundane errors keep the intruder debugging their
   own input. A trap-flavoured error ends the session and burns the decoy.
5. **Occupy attention, not just elapsed time. [Principle]** Prefer steps
   that need the human present — sessions that expire if idle, a
   "processing" screen that needs a click — over a slow page a bot can
   ignore. Limit: this holds *humans*. Automated scanners don't get
   bored; for them the maze's value is the request log.
6. **Toggleable doors. [Principle]** Build the decoy as switchable
   stages, so the path can be lengthened for a careful human or shortened
   for a bot you only want the payload from.
7. **Channel-switching resets hope. [Principle]** Web form → "check your
   email" → upload portal → "support will call": each handoff is a fresh
   reason to continue, and each channel yields a new identifier.
8. **The entrance must be an artefact the intruder already trusts.
   [Principle]** The maze starts with a photoshopped *real* receipt found
   inside the scammer's own scam. A honeypot's lure should likewise ride
   on plausible artefacts: a credential in a leaked-looking file, a link
   in a decoy document, a login page matching the business's branding.

---

## 2. Honeypot realism — believable to scanners *and* humans

Foundational definition (Lance Spitzner, Honeynet Project, 2002–2003): a
honeypot is "a security resource whose value lies in being probed,
attacked, or compromised." Because no legitimate user has any reason to
touch it, anything that touches it is an anomaly — which is why honeypot
alerts have very few false positives. **[Documented]**
Sources: https://www.usenix.org/system/files/login/articles/1252-spitzner.pdf ;
https://glossary.cloud/terms/honeypot/

### Two audiences

- **Automated scanners/bots** mostly do not check whether they are in a
  honeypot; they fire their script. For them, the log is the product.
- **Human intruders** cross-check. The core rule from practitioner
  guidance: **a honeypot is detected when two facts about it disagree** —
  a Windows banner on a Linux TCP stack, a 2014 software version with a
  2026 kernel, a file that lists as 4 GB but downloads as 12 bytes.
  Sources: https://droidpc.com/blog/hidden-in-plain-sight.html ;
  https://www.dylanshroll.com/writing/designing-deceptive-footprints/

### What makes a decoy believable

1. **Write the story first, then make every layer agree.** One paragraph:
   the business, its size, its people, its tools. Derive everything —
   names, file names, dates, software versions — from that paragraph.
   Pick a **boring, slightly neglected** business. A shiny server called
   `secret-bank-vault` is a cartoon.
2. **A consistent fake identity.** Domain, site, staff names, and content
   must agree across every surface. Roughly 90% of adversary checking
   stops at the first five surfaces (domain, website, social footprint,
   search footprint, archive history).
3. **Realistic files, with realistic sizes.** Believable bait:
   `backup-2026-09.sql.gz`, a `wp-config.php.bak`, an invoices export with
   hundreds of plausible rows. Not `TOP_SECRET_PASSWORDS.txt`. If a
   listing says 42 KB, the download must be ~42 KB. Either generate real
   fake content or don't fake the size.
4. **Plausible timestamps and aging.** Spread modification times (install
   day, an upgrade, last week). Nothing shares one identical timestamp.
   Logs rotate and contain *other people's* failed login noise — every
   real internet server has it. Version numbers a little out of date
   (3–6 months) read as lazy patching; versions from 2014 read as a
   honeypot.
5. **Believable errors and headers.** Copy real banners and error wording
   byte-for-byte where you imitate real software. The `Server:` header
   must name software consistent with the pages, the story, and itself —
   a header is often what gives away a fake server.
6. **State persists.** A file the intruder "creates" or a step they
   complete must still be there next visit. Vanishing state is a classic
   tell.
7. **Getting in is neither impossible nor free** — see the
   accept-any-password tell below.

### Common tells that expose honeypots

- **Defaults.** Cowrie's stock hostname is `svr04`, its fake filesystem
  resembles Debian 5.0, and every unmodified install is identical —
  attackers grep the same open-source repos for the defaults. Identical
  deployments at scale are themselves a fingerprint (researchers found
  ~236,000 "Confluence honeypots" sharing identical session IDs).
- **Protocol fingerprints (the "class break").** Vetterl & Clayton
  (Cambridge, USENIX WOOT 2018, *Bitter Harvest*) fingerprinted
  low/medium honeypots **with a single packet** — emulators build on
  libraries (e.g. Cowrie on Twisted Conch, not OpenSSH) that implement
  protocols subtly differently. They found 7,605 honeypot instances
  across 9 implementations. Lesson: an emulator's banner can lie; its
  handshake is much harder to fake. Choose the lowest interaction level
  that answers your question, and don't claim to be what you can't
  imitate at the protocol level.
  Source: https://en.wikipedia.org/wiki/Cowrie_(honeypot)
- **Shodan Honeyscore** (0.0 = real, 1.0 = honeypot). Criteria as
  summarised second-hand from Shodan's creator (the algorithm itself is
  undisclosed — treat as approximate): too many open ports; a service
  that doesn't match its environment; known honeypot defaults; an IP
  previously classified; the same configuration across many honeypots.
- **Too fast, too uniform.** Emulated answers in ~0.2 ms with no jitter,
  or identical every time. Real systems are slow in specific, variable
  ways. (Note the tension with tarpitting, §3: delay must look like a
  busy real server, not like a metronome.)
- **Impossible facts.** CPU count ≠ `nproc`; claimed RAM ≠ `free`;
  services implied by open ports missing from the process list.
- **Accept-any-password — "the single most common honeypot tell": real
  attackers try a deliberately wrong password first.** A login that
  accepts a nonsense password proves there is no real auth behind it.
  *Design consequence for v2:* the maze must *reject* most credentials
  plausibly and only "almost accept" in ways a real system would — see
  the v2 design notes. (Our maze never grants access to anything; the
  "almost" is a verification loop, and outright-wrong attempts still get
  ordinary failures. The bait is the *process*, not a fake success.)
- **The "Christmas tree"**: one host offering every vulnerable service at
  once. One or two plausible weaknesses look like neglect; everything
  open looks like a trap.
- **No history, no life.** Fresh everything, empty logs, no prior
  brute-force noise, a lone host in an empty block.

**Pre-launch self-test (practitioner checklist, condensed):** fingerprint
your own decoy from a different network (`nmap -sV -O`, `curl -sI` header
order, certificate inspection), try a deliberately wrong password (is it
rejected? delayed?), run the attacker's first-five sanity commands
yourself, check your IP on Shodan Honeyscore after launch, and set a
rebuild-and-rotate date — every sensor is eventually detected.

### Interaction levels — and why low/medium is the deployable choice

| Level | What the intruder meets | Learns | Risk/effort |
|---|---|---|---|
| **Low** | Emulated surface only; no real system to take over (Honeyd, OpenCanary, Dionaea) | Probes, paths, credential guesses, source IPs | Low risk, easy; captures least; easiest to fingerprint |
| **Medium** | A deeper imitation you can log into — fake shell/filesystem, nothing really executed (Cowrie shell mode) | All of low, **plus** every command, credentials tried, download URLs and payloads | Medium; the emulator's gaps are the fingerprint surface; defaults must be customised and aged |
| **High** | A real OS and real applications (honeynets behind a Honeywall) | Everything, including unanticipated techniques | High: a compromised high-interaction honeypot is a *real compromised machine* — isolation, external monitoring, containment, rebuilds |

Spitzner originally defined two levels (low/high); "medium" is the later
convention. **Why low/medium for a small operator [Principle]:**
(1) containment is the whole cost of high interaction and doesn't scale
down — skip any of it and you own a machine an intruder can use against
*others*, from *your* address; (2) the intelligence a small operator can
act on — who probed, which credentials, which paths, which payload URLs —
is exactly what low/medium logs; (3) maintenance asymmetry: stale =
fingerprinted = useless, and most internet honeypots found in the Bitter
Harvest scans were months-to-years out of date; (4) standard guidance:
**choose the lowest interaction level that answers your question.**
Sources: https://glossary.cloud/terms/honeypot/ ;
https://docs.cowrie.org/en/latest/README.html ;
https://academy.vision.security/height/22/section-01

*v2 is a low/medium-interaction web honeypot: real HTTP behaviour, a deep
fake workflow, no real OS or shell behind it at all.*

---

## 3. Tarpits — friction on your own server, without hurting yourself

### endlessh — the model design

Endlessh (Chris Wellons, 2019) is an SSH tarpit that very slowly sends an
endless random SSH banner and never the real version string, exploiting
RFC 4253's allowance for extra lines before the version. A stock SSH
client "will hang there… for at least several days." Design numbers that
matter:

- Delay between lines: **10 s** default. Max clients: **4,096** (beyond
  that, connections wait in the listen queue).
- **~78 bytes of state per trapped client.** Wellons rejected
  fork-per-connection and thread-per-connection, and built a
  single-threaded `poll()` server: "Even when many clients have been
  trapped, Endlessh spends more than 99.999% of its time waiting."
- Author's field report (Mar 2019): 27 clients trapped at time of
  writing, some for weeks; one spike held **1,378 clients for ~20
  hours**.
- Practitioner follow-up (Ben Tasker, 2026 vs 2022): bots entering rose
  ~47%, but *mean* stick time fell ~97% (539 s → 16.5 s) — modern
  scanners increasingly set banner timeouts. The tarpit still catches the
  lazy majority; it has not stopped working.
- Honest limit: endlessh "protects nothing that key-only authentication
  does not already protect." Its value is time-wasting, telemetry, and
  keeping noise off the real service.

Sources: https://github.com/skeeto/endlessh ;
https://nullprogram.com/blog/2019/03/22/ ;
https://www.bentasker.co.uk/posts/blog/the-internet/the-efficacy-of-tarpits-in-2026.html

### LaBrea — the ancestor

LaBrea (Tom Liston, 2001, a response to Code Red) claimed *unused* IP
addresses via crafted ARP replies and answered only the SYN — with a tiny
MSS, or a zero TCP window forcing the remote stack into persist state —
so the attacker handshook with a machine that did not exist and waited
out long TCP timeouts, while LaBrea held no real connection state.
Stoenescu teergrubed Code Red for an entire C-block from one host.
**Status: historic.** Last release 2.5-stable-1, **2003**; removed from
NetBSD pkgsrc in 2022. Cite as prior art (darknet tarpitting, zero-window
persist); do not deploy 2003 packet-crafting code in 2026.
Sources: http://labrea.sourceforge.net/Intro-History.html ;
https://sourceforge.net/p/labrea/news/

### Progressive delay for web logins — the OWASP shape

- Count failures **per account, not only per IP** (IP-only counting is
  defeated by distributed guessing), plus per-IP and global counters.
- **Exponential/progressive delay instead of fixed lockout**: start at
  ~1 s, double per failure — and **cap it**. Past the cap, switch to a
  challenge/step-up, not ever-growing delay.
- Beware self-DoS: hard lockouts let an attacker lock out the legitimate
  user. (In a honeypot there is no legitimate user — but the *shape*
  still matters for believability: a real system wouldn't lock forever.)
- Answer honestly at the protocol level: `429` + `Retry-After` where a
  real system would; keep responses uniform so the defence doesn't leak
  which accounts exist.
- Fail2ban is the same principle at the network layer: `bantime.increment`
  doubles bans per repeat offence, capped by `bantime.maxtime`, with a
  `[recidive]` jail that watches the ban log itself.
Sources: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

### The self-harm risk — Slowloris turned inward

Slowloris (2009) exhausts a server with many idle-but-not-idle
connections. **A tarpit built naively is a Slowloris against yourself:**
thread-per-connection + unbounded holds = your own file descriptors,
memory, and workers gone first. Measured example: an async server with a
1,024 file-descriptor limit (a common container default) served **0 of
20** normal requests once 1,100 slow clients held every descriptor —
because its timeout only applied *between* complete requests, not during
the pre-request phase where tarpits live.

Design rules that follow (synthesised from endlessh, Slowloris defence
literature, and bounded-tarpit hardening specs):

1. **Event-driven/async I/O, or a strictly bounded worker pool.** Cost
   per held connection must be a socket + a small struct + a timer.
2. **Global cap on concurrent held/delayed connections**; excess fails
   fast (429), never queues unboundedly. Design the cap and the
   file-descriptor limit together.
3. **Per-IP caps well below the global cap**, so one source can't starve
   the pool.
4. **Cap the delay itself, and cap total connection lifetime.** Unbounded
   delay = unbounded resource holding.
5. **Timeouts on every phase** — header read, body read, idle, lifetime —
   including the pre-request phase.
6. **Cheap checks before expensive work** (check the backoff counter
   before any expensive operation).
7. **Separate the tarpit from any real service** — different process,
   different limits. (For this project: the honeypot is the *only*
   service on its host; see §5.)

Supporting data point: an 11-month study of a custom async HTTP tarpit
(2025–26, Zenodo preprint — indicative, not peer-reviewed) logged
251,140 bot interactions and ~10,686 aggregate hours of bot wait time
without reported defender degradation.

*v1 used a thread-per-connection server with in-memory state — acceptable
for a localhost demo. v2 keeps stdlib Python but bounds the tarpit:
capped delays, a global semaphore on delayed responses (fail-fast 429
past the cap), per-IP escalation persisted in SQLite, socket timeouts on
every connection, and request-size limits. The full endlessh lesson —
async, near-zero per-client state — is documented here as the known
ceiling of the stdlib design.*

---

## 4. Canary tokens, deception patterns, and alert fatigue

### Thinkst Canarytokens

"A typical token is a unique URL and/or hostname" (Thinkst). You generate
a token, note a *memo* saying where you planted it, plant the artefact,
and get alerted when it's touched. Free at canarytokens.org, no account
needed; open-source and self-hostable if you don't want token metadata on
a third party. How they phone home, by type:

- **URL / web-bug**: the token *is* a URL; any GET alerts with source IP,
  user-agent, headers.
- **DNS**: the token is a hostname; any resolution alerts — fires even
  when only DNS egress exists.
- **Document** (Word/Excel/PDF): an embedded remote reference fetched
  when the file is opened.
- **Cloud credentials** (AWS keys etc.): a real-looking credential tied
  to a monitored backend; any *use* against the real API is logged
  (AWS alerts can lag 2–30 minutes via CloudTrail).
- Also: QR codes, cloned-website snippets, fake DB rows, WireGuard
  configs, and more — dozens of types.

Thinkst Canary (the paid decoy *device*) is a different product:
**$7,500/year for a starter pack of 5 Canaries** including console and
support, per multiple reviews citing Thinkst's pricing page (Oct–Dec
2026 — verify on canary.tools before quoting). Its positioning is the
lesson: deliberately simple, high-signal, "one alert you can trust."
Sources: https://help.canary.tools/hc/en-gb/articles/4701687447325-What-are-Canarytokens ;
https://zeltser.com/plant-honeytokens

**Placement principle** (stated almost identically by every source):
**tokens belong where attackers look but operators don't** — where an
intruder goes during recon and data staging, and legitimate users,
backups, and health checks never go.

| Placement | Token |
|---|---|
| Fake profile in `~/.aws/credentials`, `.env` files, old repos | Cloud credential |
| Decoy password-manager entry; a never-used service account | Credential / AD account ("one of the highest-signal tripwires available") |
| Shares: `Payroll_2026_Q4_FINAL.xlsx`, `passwords_backup.docx` | Document / folder |
| Fake DB host in a config file (lookup *or* connect trips it) | DNS |
| A fake high-value customer row in a database | DB row |
| "VPN portal" / "emergency credentials" link in an internal wiki or decoy page | URL |
| Hidden link / hidden form field in web pages; `robots.txt` Disallow path never linked anywhere | URL / route canary |
| Decoy MCP/agent config entries (newer pattern) | URL |

Two operational rules: **test every token after planting it** (trip it
yourself; confirm the alert arrives and the memo names the placement),
and know that **hosted canarytokens have known fingerprints** — for a
self-contained deployment like this one, self-generated tokens on your
own domain avoid the tell entirely (v2 generates its own).

### Alert fatigue — designing for a one-person operator

Most alert fatigue comes from low-fidelity rules. A well-placed
honeytoken inverts it: **near-zero false positives**, because no
legitimate person should ever touch it. "Treat a trip as high-signal
until proven otherwise." But a public deception surface also generates
per-probe noise, and that noise must never page a human. The SOC
literature, scaled down:

1. **Severity tiers by required response, not scariness.** *Critical =
   page now* (a canary credential *used*, a token opened from inside).
   *High = same day* (repeated targeting, DNS token resolved). *Low =
   log + digest only* (single scanner hits). "A severity scale only
   works if most alerts sit at the bottom of it."
2. **Deduplicate/aggregate** by (rule, entity, time-bucket): a 400-guess
   password spray is **one** alert naming the source and the count. "The
   count is information; the repetition is not."
3. **Suppressions carry an expiry date and an owner** — a suppression
   without expiry becomes a permanent blind spot.
4. **Batch the low tier into a digest** (daily). Route by measured
   true-positive rate. A human can deeply investigate ~15–25 alerts per
   shift; a rule with a true-positive rate under ~10% is training the
   operator to dismiss it — re-tier or retire it.
5. **Enrich at ingest, not at triage**: attach context automatically
   (have we seen this IP before? which token/placement fired?) so the
   human decision takes 30 seconds, not 15 minutes.
6. Scale context: SOC teams average ~4,484 alerts/day, 83% judged false
   positives (Vectra 2023, via secondary coverage). A one-person
   operation has no slack — the pipeline must be designed so the default
   volume reaching the human is already tiny.

*v2 implements exactly this shape: three severity tiers, (kind, IP)
dedupe with a one-hour window and repeat counters, immediate file alerts
for high severity, and a daily-digest queue for the rest.*

Sources: https://mlab.sh/blog/alert-fatigue-design-problem ;
https://sudosecurity.org/learn/siem-engineering/alert-fatigue ;
https://security.hitthosting.com/articles/canary-tokens-and-honeytokens-for-lean-teams

---

## 5. Deployment — a small operator, in the real world (Dec 2026)

### The compute floor is tiny; the risk is containment

| Provider | Smallest usable tier | Price/mo | Spec |
|---|---|---|---|
| DigitalOcean | Basic Droplet 512 MiB / **1 GiB** | **$4 / $6** | 1 vCPU, 10–25 GiB SSD |
| Vultr | Cloud Compute 1 GB | **$5** | 1 vCPU, 1 GB, 25 GB SSD |
| Linode/Akamai | Nanode 1 GB | **$5** | 1 vCPU, 1 GB, 25 GB (+$2 backups) |
| AWS Lightsail | Nano (IPv4) | **$5** | 2 vCPU, 0.5 GB, 20 GB SSD |
| Hetzner | CX23 (EU only) | **€5.99 ex-VAT** | 2 vCPU, 4 GB, 40 GB — best spec/$, but repeatedly listed unavailable in Dec 2026 checks; US regions cost several× more |

A low/medium honeypot needs ~1 vCPU / 1 GB. **Budget the $5–$6, 1 GB
tier.** Total realistic running cost, itemised below: **$4–$12/month.**
Sources: provider pricing pages and Dec 2026 plan checks (DigitalOcean,
Vultr plans API, Akamai plan list, AWS Lightsail pricing page read
25 Dec 2026; Hetzner via Better Stack review, Oct 2026).

### Isolation doctrine — Data Control first

The Honeynet Project's founding architecture, in priority order:
**data control, then data capture, then data analysis.** Assume
compromise from day one; the goal is that whatever happens inside the
honeypot *stays* inside it.

- The classic mechanism was the **Honeywall**: a transparent bridge in
  front of the honeypots limiting outbound connections (documented
  example limits: ~15–25 outbound TCP per 24 h, small UDP/ICMP
  allowances) — enough to let an attacker fetch a tool so you can watch,
  too little to scan, spread, or DDoS. The Project was explicit that *no
  method guarantees* containment — hence layers, not one rule.
  Source: https://honeynet.onofri.org/papers/phishing/details/index.html
- Translated to one VPS in 2026:
  1. **Own host, own boundary.** Honeypot-only VPS. No production site,
     no mail, no personal files, nothing else co-hosted.
  2. **Never bridged to a real LAN.** Not on a home server behind the
     family NAT; no VPN/private-network path into anything real. If
     on-prem at all: dedicated DMZ/VLAN, deny-all both ways to
     production.
  3. **No shared credentials, ever.** Nothing found on the honeypot may
     work anywhere real. No real data — fake users, fake files, fake
     history only.
  4. **Egress is the control that fails people.** Default-deny outbound;
     allow only DNS, NTP, OS updates, and your log/alert destination.
     The launchpad failure — an attacker using *your* IP on *your*
     account to attack a third party — is the one that ends projects.
  5. **Low interaction first.** An emulated decoy can't be owned the way
     a real OS can.

### Hardening the host (harden the host, leave the decoy looking soft)

- **Two doors, kept separate.** The decoy listens on the ports attackers
  scan. Real management SSH: non-standard port or provider console /
  VPN only, **key-only, no password auth, no root login**, IP-allowlisted
  where possible.
- **Run the decoy unprivileged** — dedicated low-privilege user, or a
  sandboxed systemd unit (`NoNewPrivileges`, `ProtectSystem`,
  `PrivateTmp`, read-only filesystem where the app allows).
- **Firewalls default-deny, both layers** (provider cloud firewall *and*
  host firewall). Log dropped outbound connections — that log *is* a
  compromise signal.
- **Automatic OS updates**; decoy software pinned and updated
  deliberately.
- **Log rotation on-box** (a brute-force flood must not fill the disk and
  blind you) **and one-way off-box log copies** — logs that live only on
  the decoy can be edited by whoever owns the decoy.
- **No secrets on the box.** Send-only alert credentials at most.
- **Snapshot, don't repair.** Clean snapshot after build; on suspected
  host compromise, destroy and rebuild. Never "clean" a honeypot.
- **NTP on, logs in UTC.**

### Alert plumbing for one person

| Option | Cost (Dec 2026) | Fit |
|---|---|---|
| Local logs + rotation | $0 | Baseline — always |
| Email via SMTP (send-only credential) | $0 with existing mailbox | Fine for digests; poor for waking you; spam-folder risk |
| **ntfy** (ntfy.sh) | Free tier 250 msgs/day; self-host free | Best $0 push default. Unguessable topic or token — a public topic is public |
| **Pushover** | **$4.99 one-time** per platform; 10k msgs/mo included | Best "must wake me" option; cheapest paid |
| Slack/Discord webhook | $0 | Good if you live there; webhook URL is a secret |
| Telegram bot | $0 | Same pattern; bot token is send-only-to-you |

Practical pattern: log everything locally → alert immediately only on
the short list (canary touch, decoy download, blocked outbound, process
died) → daily digest for the noise. Thousands of probes a day is normal
on the open internet; alerting on each one trains you to ignore alerts
within a week.

### Provider terms — what they actually say (checked Dec 2026)

- **No provider searched (DigitalOcean, Vultr, Hetzner, Akamai/Linode,
  AWS) names "honeypot" as a banned use.** There is no "you may not
  attract attacks" clause in the documents reviewed.
- What they ban is **outbound conduct**: scanning/probing others without
  permission, intercepting others' traffic, running open relays,
  connecting to hosts you have no permission to reach. A passive
  listener does none of that; a *compromised, uncontained* honeypot
  would — Hetzner explicitly monitors outbound metadata for scans/DDoS.
- DigitalOcean's AUP also prohibits behaviour that results in a DO
  server being targeted by DoS ("retaliation" clause), and every
  provider enforces at sole discretion and holds the account holder
  responsible for *anyone* using the account — including an attacker
  abusing your decoy. Practice: expect abuse tickets; answer the same
  day with "contained passive honeypot, egress blocked, here's what we
  did"; a paper trail turns a suspension into a conversation.
- AWS itself runs a honeypot network (MadPot, feeding Amazon Threat
  Intelligence) — the concept is not alien to the platforms, though that
  is not a customer permission slip.
- General exposure to flag, not resolve: logs contain third-party IPs
  and attacker-submitted data (personal data in some jurisdictions);
  monitoring rules vary. Beyond a personal learning sensor, get local
  legal advice *before* deployment.

Sources: https://www.digitalocean.com/legal/acceptable-use-policy ;
https://www.vultr.com/legal/use-policy/ ;
https://aws.amazon.com/blogs/security/ (MadPot write-ups, 2026)

### Itemised monthly cost — one honeypot, Dec 2026

| Line | Lean | Comfortable |
|---|---|---|
| VPS (1 GB class) | $4–$5 | $6–$7 |
| Backups/snapshots | $0 (manual) | $1–$2 |
| Alerting (ntfy free / webhooks) | $0 | $0 |
| Pushover (one-time $4.99, amortised) | — | ~$0.42 |
| Domain (optional — a raw IP is fine) | $0 | $0–$1 |
| Off-box log storage (existing/free tier) | $0 | $0 |
| **Total** | **$4–$5/mo** | **$7–$10/mo** |

**Under $12/month all-in** for a properly isolated single honeypot with
phone alerts, at Dec 2026 list prices.

---

## 6. What the research changed in the v2 design

1. **The login is a maze, not a wall** (§1, principles 1–4): plausible
   steps, escalating investment, every step an intelligence ask, errors
   that blame the user's input. v1's instant "invalid password" was the
   locked door the research warns against.
2. **Consistency over cleverness** (§2): one fictional business, one
   story, every name/date/version derived from it; decoy files with real
   plausible sizes and spread timestamps; no cartoon bait names.
3. **Bounded tarpit** (§3): endlessh's economics (near-zero cost per held
   connection, hard caps) translated into a stdlib design — capped
   delays, a global semaphore on delayed responses with fail-fast,
   per-phase socket timeouts. v1's unbounded thread-per-delay pattern is
   the Slowloris self-harm shape and was not carried forward.
4. **Severity tiers + dedupe + digest** (§4): the alert-fatigue pipeline,
   implemented as designed: high severity pages the file log immediately;
   low/medium dedupe by (kind, IP) and batch into a daily digest.
5. **Self-generated canary tokens** (§4): hosted canarytokens have known
   fingerprints; v2 mints its own tokens on its own paths.
6. **Deployment doctrine is Honeynet doctrine** (§5): own VPS, egress
   default-deny, no shared credentials, snapshot-don't-repair — written
   into DEPLOY.md as a checklist, not a suggestion.
7. **Interaction level chosen deliberately** (§2): low/medium — deep fake
   workflow, no real OS behind it. The lowest level that answers the
   question a small operator actually has: *who is probing us, with what,
   and did they touch the tripwires?*

---

## Sources (consolidated)

**Baiter maze:** Decrypt (27 Jul 2025) https://decrypt.co/331845/fake-bitcoin-atm-scheme-wasted-4000-hours-scammers-time ·
Cointelegraph (11 May 2023) https://cointelegraph.com/news/to-catch-a-scammer-kraken-builds-fake-crypto-account-to-bait-fraudsters ·
Wikipedia, Kitboga https://en.wikipedia.org/wiki/Kitboga_(streamer) ·
Wikipedia, Tech support scam https://en.wikipedia.org/wiki/Tech_support_scam ·
Simply Psychology, Sunk Cost https://www.simplypsychology.com/articles/sunk-cost-fallacy-psychology

**Realism & interaction levels:** Spitzner, USENIX ;login: (2002)
https://www.usenix.org/system/files/login/articles/1252-spitzner.pdf ·
Glossary.cloud https://glossary.cloud/terms/honeypot/ ·
Cowrie docs https://docs.cowrie.org/en/latest/README.html ·
Wikipedia, Cowrie https://en.wikipedia.org/wiki/Cowrie_(honeypot) ·
droidpc (Nov 2026) https://droidpc.com/blog/hidden-in-plain-sight.html ·
Shroll https://www.dylanshroll.com/writing/designing-deceptive-footprints/ ·
Vision Academy https://academy.vision.security/height/22/section-01 ·
HoneyPLC chapter (Shodan Honeyscore summary, second-hand)
https://efrenlopez.org/assets/pdf/honeyplc-book-chapter.pdf

**Tarpits:** endlessh README https://github.com/skeeto/endlessh ·
Wellons (22 Mar 2019) https://nullprogram.com/blog/2019/03/22/ ·
Tasker (2026) https://www.bentasker.co.uk/posts/blog/the-internet/the-efficacy-of-tarpits-in-2026.html ·
LaBrea http://labrea.sourceforge.net/Intro-History.html ·
OWASP Authentication Cheat Sheet
https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html ·
Async Slowloris measurements https://www.async-concurrency.com/resilience-cancellation-error-handling/securing-async-services/defending-async-servers-against-slow-clients/

**Canary & alerting:** Thinkst help
https://help.canary.tools/hc/en-gb/articles/4701687447325-What-are-Canarytokens ·
Zeltser https://zeltser.com/plant-honeytokens ·
Alert fatigue as design https://mlab.sh/blog/alert-fatigue-design-problem ·
Alert fatigue arithmetic https://sudosecurity.org/learn/siem-engineering/alert-fatigue ·
Lean-team canary guide https://security.hitthosting.com/articles/canary-tokens-and-honeytokens-for-lean-teams

**Deployment:** Honeynet Project, KYE Phishing (data control)
https://honeynet.onofri.org/papers/phishing/details/index.html ·
DigitalOcean AUP https://www.digitalocean.com/legal/acceptable-use-policy ·
Vultr AUP https://www.vultr.com/legal/use-policy/ ·
DigitalOcean Droplets https://www.digitalocean.com/products/droplets ·
AWS Lightsail pricing https://aws.amazon.com/lightsail/pricing/ ·
ntfy/Pushover comparison (Dec 2026) https://www.alertmcp.com/blog/ntfy-vs-pushover

*Caveats: Thinkst Canary device pricing is triangulated from reviews
citing canary.tools (Oct–Dec 2026), not fetched from the vendor directly.
Hetzner CX23 showed as unavailable in repeated Dec 2026 checks — treat
as list price, not guaranteed stock. Shodan Honeyscore criteria are
second-hand summaries; the algorithm is undisclosed. The 11-month HTTP
tarpit study is a preprint. Provider AUPs do not explicitly permit
honeypots either — the finding is "not named as banned; outbound-abuse
rules are the operative constraint," which is the weaker claim and is
worded that way deliberately.*
