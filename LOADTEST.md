# LOADTEST.md — the dome at agent cadence, measured

The threat assessment graded the dome's flood behaviour "survives"
but its telemetry under load "unknown" — no volumetric test existed.
`loadtest.py` now closes that unknown. Numbers below are from the
run of 26 December 2026, against a throwaway instance with
production-shaped bounds (128 worker threads, 24 concurrent delayed
responses, per-IP delay cap 6, delays shortened so the test measures
throughput and integrity rather than the tarpit's patience).

## Phase 1 — 6,000 requests, 48 concurrent connections

A realistic agent-cadence mix: 3,600 unique probe paths, 1,200
homepage reads, 600 login-page views, 600 API enumerations.

| Measure | Result |
|---|---|
| Wall time / rate | 4.1 s — ~1,470 requests/second |
| Responded | 6,000 of 6,000 (nothing shed at this concurrency) |
| Status mix | 200 ×1,235 · 429 ×4,657 · 404 ×108 |
| Homepage latency during the burst | median 2 ms, p95 5 ms, max 7 ms (40 samples) |
| Requests lost from the log | **0** — every accepted request's unique path is in `requests.jsonl` |
| Scored actions in SQLite | 4,800 recorded, 4,800 expected — **exact** |

The 429 count deserves its own sentence: all test traffic came from
one address, so the per-IP delay cap (6 concurrent slow responses)
refused most delayed routes instantly with 429 rather than holding
them. That is the cap working as designed — the tarpit sheds its own
load instead of queueing — and it means a *distributed* dragnet
(many addresses, each under its per-IP cap) would see more of the
slow 404s and fewer 429s. A single-source flood mostly gets refused;
that refusal is logged and scored like everything else.

## Phase 2 — 2,000 probes, 200 concurrent (past the 128-worker ceiling)

| Measure | Result |
|---|---|
| Wall time | 0.8 s |
| Responded | 460 |
| Shed at the door | 1,540 — connection refused/closed before acceptance, never logged, **by design** |
| Requests lost from the log | **0** of the 460 accepted |
| Scored actions in SQLite | 5,260 total, 5,260 expected — **exact** |
| SQLite integrity | `ok` |
| After the flood | homepage answers 200 immediately |

## What this settles, and what it doesn't

- **Settled:** under agent-cadence load the dome loses *nothing it
  accepted*. The request log and the SQLite counters stay exact —
  WAL mode, a 30-second busy timeout, and the serialised write lock
  hold up at ~1,500 requests/second on this hardware. No fix was
  needed; no drop counter exists because there were no drops to
  count.
- **Settled:** the bounded design degrades the way RESEARCH.md §3
  intends — past the worker ceiling the dome refuses new work
  instead of exhausting itself, and an ordinary visitor's homepage
  never noticed phase 1 at all (p95 5 ms).
- **The honest cost:** connections shed at the door are a telemetry
  gap. During an over-ceiling flood the dome is partially blind —
  it cannot log what it never accepted. The loss is sightings, not
  safety: there is nothing behind the decoy to protect, and the
  Ledger's other domes keep watching. An operator who needs the
  flood itself measured belongs upstream (host firewall counters),
  which DEPLOY.md's firewall step already logs.
- **Not measured:** sustained load over hours (this was a burst
  test), and load from many distinct source addresses (the per-IP
  caps make the single-source case the harshest for 429s but the
  kindest for connection count). Both are worth a staging run
  before any deployment that expects real weather.

Reproduce: `python3 loadtest.py` (9 checks; exits non-zero if any
accepted request is lost or the DB count drifts).
