<div align="center">

# beaconhunt

**C2 beaconing detection from connection timing statistics — find the metronome hiding in your logs.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-66%2F66%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

Malware that has established command-and-control rarely holds a
connection open. It sleeps, wakes, checks in with a small fixed-size
request, and sleeps again — a *beacon*. The payload is usually
encrypted and the destination may look unremarkable, but the timing
is a fingerprint the operator cannot fully hide: a sleep timer,
even with jitter added, produces inter-arrival statistics that are
fundamentally different from human-driven traffic.

beaconhunt measures that difference. It ingests connection logs
(CSV, JSON lines, or Zeek `conn.log`), groups flows by
`(src, dst, port)`, and scores each flow 0–100 for beaconing
likelihood from five independent evidence components:
inter-arrival regularity against the Poisson null model, Rayleigh
phase coherence, a robust MAD-based regularity cross-check,
payload-size regularity, and persistence. Every score ships with
the per-flow evidence that produced it, so an analyst can see
*why* a flow ranked where it did. A built-in generator produces
labelled synthetic datasets — clean browsing, fixed and jittered
beacons, and the benign periodic services that are the classic
false positives — so the detector can be calibrated before it ever
touches a real capture.

Pure Python standard library. Analyse only logs from networks you
own or administer.

## Overview

- `beaconhunt analyze FILE` — score every flow in a connection log
  (CSV / JSONL / Zeek `conn.log`, auto-detected; `-` for stdin),
  ranked by beaconing score with per-flow evidence.
- `beaconhunt gen` — deterministic labelled synthetic datasets
  (`mixed`, `clean`, `fixed`, `jittered`) in CSV, JSONL or Zeek
  format, with optional ground-truth labels JSON.
- Flexible column names (`ts`/`timestamp`, `id.orig_h`/`src_ip`,
  `orig_bytes`+`resp_bytes` or a single `bytes`, epoch or ISO-8601
  timestamps) so exports from common tooling work unmodified.
- `--json` output, `--min-score` / `--top` filtering, and
  `--fail-on SCORE` exit-code gating for scripts and CI.

## Methodology

### The null model: human traffic is a Poisson process

The detector is built around an explicit null hypothesis. Human-
initiated connections to a given destination are well modelled as a
Poisson process: independent events at some average rate, giving
exponentially distributed inter-arrival times whose standard
deviation equals their mean. The **coefficient of variation**
(CV = σ/μ) of the inter-arrival distribution is therefore ≈ 1.0
for human traffic, regardless of the rate.

A beacon is the opposite regime. A sleep timer of period *T* with
symmetric uniform jitter ±*j* produces intervals
*T·(1 + U(−j, j))*, whose CV is *j*/√3: ≈ 0.006 for an unjittered
timer with network noise, ≈ 0.12 at ±20% jitter, ≈ 0.29 even at
±50% jitter — still nowhere near the Poisson null. That gap is the
primary signal, and it is why jitter, the standard evasion, only
moves a beacon from "obvious" to "measurable" rather than to
"invisible". The regularity component (30 points) ramps linearly
from full marks at CV = 0 to zero at CV = 0.6, beyond any plausible
configured jitter yet comfortably below the null.

### Robustness: median and MAD cross-check

Classical CV is fragile: one missed log line doubles an interval,
one operator-driven connection halves another, and a handful of
such outliers can drag σ upward enough to mask a real beacon. The
robustness component (15 points) therefore recomputes regularity
from the **median absolute deviation**: 1.4826·MAD is a consistent
estimator of σ for normal data, so `1.4826·MAD / median` is a
drop-in robust CV that ignores a minority of contaminated
intervals. A flow must look regular under *both* estimators to
score well, which also defeats the cheap evasion of injecting a
few random extra connections into an otherwise fixed beacon.

### Phase coherence: the Rayleigh test, segmented

Regular intervals are necessary but not sufficient — a process
could sleep irregularly yet still align to a cycle. Phase coherence
tests alignment directly: each event time *t* maps to a phase angle
2π·(*t* mod *T*)/*T* for candidate period *T* (the median
inter-arrival time), and the **Rayleigh mean resultant length** *R*
is the magnitude of the mean unit vector over all events. *R* → 1
means events land at a consistent phase of the cycle; *R* → 0 means
uniformly scattered phases. Under the uniform-phase null,
E[*R*] ≈ 1/√*n*, and that noise floor is subtracted before scoring
so small samples earn no points for chance alignment.

One subtlety matters: a jittered sleep timer performs a **random
walk in phase**, because each interval's jitter accumulates into
the absolute phase. Whole-window coherence therefore decays over a
long capture even though the process is perfectly periodic locally.
beaconhunt scores coherence over consecutive 12-event segments
(each with its own median period) and averages — measuring the
local regularity the operator actually configured, immune to
cumulative drift. This component carries 25 points.

### Jitter estimation

If intervals are *T·(1 + U(−j, j))*, the interquartile range of the
interval distribution is exactly *T·j* (the IQR of a uniform
distribution spans half its width), so `IQR / median` is a direct,
robust estimator of the configured jitter fraction *j*. It is
reported per flow ("consistent with a sleep timer plus ~22%
jitter") because the jitter setting itself is operationally
interesting: it is a configuration choice that can fingerprint a
malware family or operator across hosts.

### Interval autocorrelation

Successive intervals of a Poisson process are independent; those of
a beacon often are not. Alternating long/short sleeps — a known
jitter-avoidance pattern — produce strong negative lag-1
autocorrelation, and multi-stage sleep schedules produce structure
at higher lags. beaconhunt computes Pearson autocorrelation of the
interval series at lags 1–10 (preferring the smallest lag on
near-ties, since a period-2 pattern also correlates at lags 4, 6,
8…) and reports the strongest value as evidence. It is reported
rather than scored: it corroborates, it does not convict.

### Payload regularity and persistence

Check-ins are small and stereotyped; content transfer is neither.
The payload component (15 points) combines the CV of per-connection
byte counts with the **modal fraction** — the share of connections
carrying the single most common size. A fixed 96-byte NTP packet
scores 1.0 on the latter; log-normal browsing payloads score near
zero. Persistence (15 points) rewards connection count
(log-scaled, saturating at 200) and survival across many median
intervals (saturating at 50 cycles): a beacon that ran all night
is a different triage priority from a two-minute burst.

### Scoring, verdicts and false positives

| Component | Weight | Evidence |
| --- | ---: | --- |
| Regularity | 30 | Inter-arrival CV vs the Poisson null |
| Coherence | 25 | Segmented Rayleigh phase coherence, noise-floor corrected |
| Robustness | 15 | MAD-based robust CV |
| Payload | 15 | Byte-count CV + modal size fraction |
| Persistence | 15 | Connection count + cycles survived |

Verdict bands: **≥75 likely beacon**, **55–74 suspicious
periodicity**, **35–54 weak periodicity**, **<35 unlikely**. No
single component can reach the top band alone; a flow must be
regular in timing *and* payload *and* persistent.

The dominant false positives are legitimate periodic services, and
they score high *by design* — the statistics cannot distinguish an
NTP client from a beacon, because mechanically there is no
difference. Known periodic ports (NTP 123, DNS 53, Kerberos 88,
SNMP 161, LDAP 389/636, RADIUS 1812) are annotated in the evidence
rather than suppressed, since a beacon on port 123 to an unknown
host is exactly what an analyst should look at. Software-update
checks, telemetry, OCSP/CRL refresh, and monitoring pollers behave
similarly on 443: expect them near the top of the list, verify the
destination and owning process, and move on. Conversely, the
detector will miss beacons whose period exceeds the capture window
(too few events to score — see `--min-events`), beacons that sleep
with heavy-tailed or human-mimicking distributions rather than
bounded jitter, and traffic aggregated behind NAT where many hosts'
connections merge into one flow. Scores are triage evidence, not
proof of compromise.

## Quick start

```bash
git clone https://github.com/EityQ/beaconhunt
cd beaconhunt

# Generate a labelled synthetic dataset and analyse it
python3 -m beaconhunt gen --out dataset.csv --labels labels.json
python3 -m beaconhunt analyze dataset.csv

# Real logs: Zeek conn.log, CSV or JSONL, file or stdin
python3 -m beaconhunt analyze conn.log --min-score 55
cat connections.jsonl | python3 -m beaconhunt analyze - --json

# Gate a script/CI job on anything scoring 75+
python3 -m beaconhunt analyze conn.log --fail-on 75
```

## Example output

Real captured run. The dataset is the deterministic synthetic
`mixed` set (seed 42, 6 hours): five browsing destinations, a
fixed 60s beacon, a 300s ±30% jittered beacon, NTP polling, and an
hourly update check. Shown filtered to `--min-score 55`; the five
browsing flows scored 14.8–19.3 ("unlikely") and the update check
fell below the 8-connection minimum.

```text
$ python3 -m beaconhunt gen --out dataset.csv --labels labels.json
beaconhunt: generated 1010 records (mixed, seed 42, 6.0 hours)
$ python3 -m beaconhunt analyze dataset.csv --min-score 55
beaconhunt report
=================

records analysed : 1010 (0 malformed lines skipped, format: csv)
flows scored     : 8 (1 below the 8-connection minimum), 3 shown

score  src             dst               port   conns  median     CV      verdict
---------------------------------------------------------------------------------
100.0  10.0.0.15       129.6.15.28       123    338    64.0s      0.000   likely beacon
93.2   10.0.0.15       185.220.101.4     443    360    60.0s      0.006   likely beacon
69.2   10.0.0.15       45.155.204.17     8443   71     5.0m       0.151   suspicious periodicity

10.0.0.15 -> 129.6.15.28:123  score 100.0/100  (likely beacon)
  first 2026-01-01 00:00:17 UTC   last 2026-01-01 05:59:45 UTC   span 6.0h
  components: regularity 30.0/30, coherence 25.0/25, robustness 15.0/15, payload 15.0/15, persistence 15.0/15
  - 338 connections over 6.0h, median interval 64.0s
  - inter-arrival CV 0.000: near-metronome timing (Poisson/human traffic sits near 1.0)
  - phase coherence R=1.00: events align to a consistent phase of the cycle
  - payload sizes regular (CV 0.00, most common size 100% of connections): fixed-size check-ins
  - note: port 123 is NTP (time synchronisation polls on a fixed interval) - periodicity here is expected; verify the destination is your real server

10.0.0.15 -> 185.220.101.4:443  score 93.2/100  (likely beacon)
  first 2026-01-01 00:00:35 UTC   last 2026-01-01 05:59:36 UTC   span 6.0h
  components: regularity 29.7/30, coherence 25.0/25, robustness 14.8/15, payload 8.7/15, persistence 15.0/15
  - 360 connections over 6.0h, median interval 60.0s
  - inter-arrival CV 0.006: near-metronome timing (Poisson/human traffic sits near 1.0)
  - phase coherence R=1.00: events align to a consistent phase of the cycle
  - payload sizes regular (CV 0.05, most common size 3% of connections): fixed-size check-ins

10.0.0.15 -> 45.155.204.17:8443  score 69.2/100  (suspicious periodicity)
  first 2026-01-01 00:03:12 UTC   last 2026-01-01 05:55:56 UTC   span 5.9h
  components: regularity 22.5/30, coherence 13.9/25, robustness 10.9/15, payload 8.7/15, persistence 13.2/15
  - 71 connections over 5.9h, median interval 5.0m
  - inter-arrival CV 0.151: consistent with a sleep timer plus ~22% jitter
  - phase coherence R=0.61: partial phase alignment
  - payload sizes regular (CV 0.05, most common size 4% of connections): fixed-size check-ins

Scores are triage evidence, not proof of compromise. Known periodic
services (NTP, DNS, update checks, telemetry) score high by design;
verify the destination and process before acting.
```

Note the NTP flow outscoring the actual beacon: that is the honest
behaviour of a timing detector, and exactly why the annotation
exists.

## Commands and flags

| Command / flag | What it does |
| --- | --- |
| `beaconhunt analyze [FILE]` | Score flows in a connection log (`-`/omitted = stdin) |
| `--format auto\|csv\|jsonl\|zeek` | Input format (default: auto-detect) |
| `--min-events N` | Minimum connections per flow to score (default: 8) |
| `--min-score S` | Only report flows scoring at least S |
| `--top N` | Only report the N highest-scoring flows |
| `--fail-on S` | Exit 1 if any flow scores at least S |
| `--json` | Print the report as JSON |
| `beaconhunt gen` | Generate a labelled synthetic dataset |
| `--kind mixed\|clean\|fixed\|jittered` | Dataset kind (default: mixed) |
| `--seed N` / `--hours H` | Deterministic seed (42) / capture length (6h) |
| `--format csv\|jsonl\|zeek` | Dataset format (`--json` = jsonl shortcut) |
| `--out FILE` / `--labels FILE` | Write dataset / ground-truth labels to files |
| `--version` | Print version |

Exit codes: `0` success, `1` runtime error or `--fail-on`
triggered, `2` usage error.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python3 -m unittest discover -s tests -t .
```

66/66 tests passing. Tests run fully offline: statistics are
verified against known distributions (Poisson CV ≈ 1, jitter
estimator recovers the configured jitter, phase coherence under
drift), parsers against generated CSV/JSONL/Zeek round-trips, and
scoring against labelled synthetic ground truth.

## Project layout

```text
beaconhunt/
  parsers.py    CSV / JSONL / Zeek conn.log ingestion, flexible columns
  stats.py      CV, MAD, autocorrelation, Rayleigh phase coherence, jitter
  analyze.py    flow grouping, five-component scoring, evidence
  generate.py   deterministic labelled synthetic datasets
  report.py     text and JSON report rendering
  cli.py        analyze / gen commands
examples/
  mixed.csv     generated mixed dataset (seed 42)
  labels.json   ground-truth labels for the example dataset
tests/
  test_parsers.py
  test_stats.py
  test_analyze.py
  test_cli.py
```

## Roadmap

- pcap ingestion (parse TCP SYN / flow records directly, no Zeek
  required)
- Destination-rarity weighting: a periodic flow to a destination
  only one host talks to is more suspicious than one the whole
  fleet polls
- Multi-host correlation: same period + jitter signature across
  hosts as a campaign indicator

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: `80qo`
