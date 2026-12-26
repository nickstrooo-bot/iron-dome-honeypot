# HARDENING.md — the "matters now" pass, December 2026

What changed after the AI threat assessment
([../AI-THREAT-ASSESSMENT.md](../AI-THREAT-ASSESSMENT.md)) graded the
system, item by item, in the assessment's own priority order. Each
entry states what was built, what it *assumes*, and what it does not
do. Two items from the assessment's speculative list were
deliberately **not** built, and the reasons are part of the design:

- **No model inside the dome.** LLM-generated dynamic content was
  rejected: it would surrender the structural immunity the
  assessment itself names (§2.9 — prompt injection and worm-class
  attacks find no purchase because there is no model to inject).
  The decoy stays dumb on purpose.
- **No prompt-injection traps for visiting agents.** Palisade-style
  active content designed to steer a visitor's agent sits at the
  edge of this project's rails (SAFETY.md: passive only). Not built,
  not planned, without a deliberate amendment to those rails.

## 1. Ledger poisoning defences (assessment §2.6.4, §3 item 3)

**Built.** Every actor file now carries a **corroboration label**:
how many independent domes support the file, and — for a stitch that
rests on one dome — the words *single-source stitch — UNVERIFIED*.
The Shield Feed gained a gate: an actor whose only claim is a
credential-fingerprint stitch on **one** dome, with no canary touch
and no protected-site appearance, no longer lists. Withheld actors
are reported (`feed_withheld`, a `withheld_single_source` section in
`shield-feed.json`, a section in the Ledger report) — never silently
dropped. CAMPAIGN alerts now require the spike to come from **≥2
distinct actor clusters** (`campaign_min_actors`), so one actor
hammering cannot manufacture a wave. Authority packets print the
corroboration basis in the cover summary, and single-source stitches
carry an explicit *SINGLE-SOURCE — TREAT AS UNVERIFIED* warning.

**Assumes:** a real repeat offender corroborates himself cheaply —
he visits a second dome, or touches a canary, or shows up at the
protected site. A one-dome, one-list actor is precisely the pattern
that is cheapest to fabricate, which is why it is the one gated.

**Does not do:** detect poisoning *semantically*. A crafted list
still stitches (the bookkeeping stays honest — sightings are
evidence, and evidence isn't deleted for being suspicious). What
changed is the *consequences* a single source can cause: no feed
listing, no campaign, and a warning on the packet.

## 2. Intermediary tagging (assessment §2.2, §3 item 4)

**Built.** Sightings whose address the operator's **local**
enrichment data identifies as borrowed infrastructure — org-name
patterns and `ip_class` values from config (`intermediary_*`, a
labelled starter list) — are tagged `intermediary`. A tagged address
never becomes an actor, never lists on the Shield Feed, and is
described in reports as what it is: a shared service's egress, behind
which the actor is *not identified by this address*. The credential
fingerprint of a list seen via an intermediary is kept separately,
so the same list arriving later from an address of its own still
links into that actor's file (and packets say so).

**Assumes:** the operator's enrichment data knows the intermediary
when it sees one. The starter list is small and org/class-based;
archive and scanner services the data doesn't name will not be
tagged until the operator extends the list. Untagged ≠ trusted —
it just means "not recognised as borrowed".

## 3. Behavioural stitching key (assessment §2.8, §3 item 5)

**Built.** Each actor with ≥4 timed sightings gets a behaviour
signature: median request cadence, scanner-path coverage set, and
maze-step rhythm. Two actors with near-identical manners (cadence
within ~30%, path-coverage Jaccard ≥0.6, rhythm compatible when both
have one) **and** at least one weak identity signal (a shared
credential username, or addresses ever in the same /24) earn a
*possible link* labelled behavioural — suggestive only.

**Assumes / does not do:** behaviour **never merges anyone**, by the
same discipline as the tool signature — mannerisms are shared by
every user of a toolkit, and an agent can change its cadence more
cheaply than its credential list. This key exists to give an
operator a glance-worthy hint against a polymorphic, list-rotating
visitor, not to identify one.

## 4. Agent-shaped canaries (assessment §3 item 6)

**Built.** A read-only staff API (`/api/v1/` index, `/staff`,
`/backup-status`, `/config`) and a field-tools manifest (`/mcp`,
answering GET with the manifest and POST with a tools list) — every
fact in agreement with the HTML set. A canary **API key** is planted
in the config-style response; a canary **token** in the manifest's
auth block; both are minted per deployment like the canary
passwords. Spending either *anywhere* — as a login password, a
Bearer header, an X-Api-Key header — trips the top-tier canary.
Wrong verbs get real 405s; the surfaces tarpit like the rest of the
interior.

**Assumes:** agents enumerate APIs and tool servers (documented —
Cygient's targets, Shibboleth's traps). The surfaces are decoys in
the attack path, which is where the December 2026 deception study
says decoys work.

## 5. Agent-cadence load test (assessment §2.7, §3 item 7)

**Built and run.** `loadtest.py` + [LOADTEST.md](LOADTEST.md):
6,000 requests at 48 concurrent, then 2,000 at 200 concurrent (past
the worker ceiling). **Zero accepted requests lost**; the request
log and SQLite counters stayed exact (5,260/5,260 scored actions);
homepage p95 was 5 ms during the burst; past the ceiling the dome
sheds connections instead of dying. The one honest cost: shed
connections are unlogged by design — a telemetry gap during an
over-ceiling flood, not a safety gap.

## 6. Deception-aware self-audit (assessment §3 items 1 and 8)

**Built.** `selfaudit.py` examines the decoy the way the Rouxii
paper's prompted agent would: full graph walk, cross-surface
consistency (identity, staff, dates, file sizes), protocol-vs-banner
agreement, stock-error and self-labelling tells, canary-placement
audit (every plant on its intended surface only), maze state-machine
enumeration (walks, loops, never completes, never skips), and a
world census. First run: **16/16, no flags** — the cheap deepening
landed alongside it anyway (a `/projects` page giving the world a
past, services↔projects cross-references, IT-notes links to the new
API/MCP surfaces): census now 19 surfaces, 1,415 words. The audit is
a **pre-deployment gate** in RELEASE-CHECKLIST.md.

**Does not do:** the audit is a checklist, not an adversary. It
checks the tells we *know*; a frontier examiner with the published
literature and time will probe interactions and history this script
cannot simulate. See "Residuals".

## 7. Footprint ageing (assessment §2.6 gap 3, §3 item 2)

**Prep only.** DEPLOY.md §10 records why a real domain accrues the
archive/search history that is the only cure for the no-history
tell, and the exact owner decisions it waits on. Nothing was
bought, registered, or deployed.

## Test evidence after the pass

| Suite | Before | After |
|---|---|---|
| `selftest.py` (dome) | 55/55 | **64/64** (+9: API/MCP canaries, projects page) |
| `ledger_selftest.py` | 28/28 | **42/42** (+14: poisoning drill, intermediary, behavioural links) |
| `selfaudit.py` (new) | — | **16/16**, no flags |
| `loadtest.py` (new) | — | **9/9**, zero accepted-request loss |

No prior check was weakened or removed; the new rules changed no
prior check's premise (the existing campaign scenario involves three
distinct actors, so the ≥2-actor rule passes it as written).

## Residuals — what a deception-aware frontier agent STILL catches

Stated plainly, because this file is the project's memory:

1. **The world still ends.** 19 surfaces and ~1,400 words is a
   bigger stage set, not a business. An examiner with time reads
   all of it, cross-checks all of it, and finds the back wall. Depth
   (assessment item 8) is an ongoing content discipline, not a fix
   that ships once.
2. **No external footprint.** Until a domain is deployed and aged
   (item 7, owner's decision), the decoy has no archive history, no
   reviews, no search presence. This remains the single largest
   tell, and it is a deployment property, not a code property.
3. **Interaction depth is enumerable.** The maze is a fixed state
   machine; an agent can walk every branch and prove nothing ever
   resolves. The API is read-only and shallow in the same way.
4. **Poisoning is gated, not detected.** A patient adversary can
   still feed one dome crafted data; the Ledger will remember it
   (labelled single-source) and an operator skimming carelessly
   could still over-read it. The defences bound the blast radius —
   no feed, no campaign, a warning on the packet — they do not make
   the attempt visible as an attempt.
5. **Intermediary coverage is list-bound.** Borrowed infrastructure
   the enrichment data doesn't name isn't tagged. The Cygient class
   is covered only as far as the operator's list reaches.
6. **Behavioural links are hints.** Against a fully polymorphic,
   list-rotating, cadence-randomising operator, the Ledger still
   sees weather where one actor is working. That adversary is in
   the literature; it is not yet the common case in the telemetry.
