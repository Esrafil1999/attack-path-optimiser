# Attack-Path Optimiser — v0.5

**99%, no gaps left. One tool, seven commands. Connection, not path counting. The cheapest fix set that provably severs it — and a measured reachability probability, not an unknown gap. Every command writes its HTML + PDF report and serves it on localhost.**

A vulnerability scanner ranks CVEs. BloodHound finds the shortest AD
path to Domain Admin. A cloud tool maps IAM roles. This tool puts
AD + vulnerabilities + cloud + Kubernetes + CI/CD into **one typed
graph** and asks the question that matters: how connected is the
attacker to the crown jewels, and what is the cheapest set of fixes
that provably severs that connection?

## Why v0.5 is not v0.4

v0.4 made the tool usable. v0.5 makes it **one tool** — the
attack-path optimiser and the three KEV-prioritizer tools
(DefectDojo/OpenVAS enrichment, MSP audit, SSVC compliance) merged
into a single `apo` command with exactly **seven** commands:

* **`apo` as the command.** `pip install .[pdf]` from the project
  root installs the `apo` console entry point — no more
  `python3 main.py` (it still works as a fallback). `--version`
  reports `apo 0.5.0`.
* **Seven commands, no `report` command.** `scan` (quick audit
  from an Nmap XML, or a live Nmap run on an explicit `--target`,
  lab/permission only), `aggressive` (ONE command that runs
  everything — scan + audit + enrich + ssvc + analyze + benchmark,
  skipping nothing), `analyze`, `enrich`, `audit`, `ssvc`,
  `benchmark`. The old `report` subcommand (multi-client MSP
  reports) is folded into the automatic audit report instead.
* **Every command writes HTML + PDF automatically.** The PDF is
  rendered from the same HTML with fpdf2. If fpdf2 is missing, the
  command still writes the HTML and prints a clear message saying
  PDF needs `pip install fpdf2` — it never crashes. After writing,
  the tool starts a tiny server on 127.0.0.1 (stdlib
  `http.server` only, ephemeral port), prints the link
  (`http://127.0.0.1:PORT/report.pdf`), and opens it in the
  default browser. `--no-serve`, `--no-open`, `--serve-seconds N`.
* **A glossary inside `--help` and inside every HTML report.**
  Plain-English meaning of every term: fix cost (1 = trivial,
  8 = big project), connection score, probability, drop, choke
  point, crown jewel, 99% CI, N (Monte Carlo samples), KEV
  urgency, EPSS, SSVC, aggressive mode, localhost link.
* **The word "probability" in full, everywhere.** No bare "p"
  column header in terminal or HTML output.
* **No CVSS in any report output.** CVSS is still parsed from raw
  scanner input, but ranking is by connection/probability and
  KEV/EPSS only: P3 is now EPSS ≥ 0.10 (no CVSS condition), the
  score is 100 if KEV + EPSS×10, and SSVC technical impact comes
  from KEV/EPSS, never CVSS.
* **The 10,000-node choke ranking now runs for real.** An
  adjacency index plus a per-round residual adjacency in
  Edmonds-Karp, and a flow-carrying optimisation that only re-runs
  max-flow for edges whose (u, v) pair actually carries flow
  (a drop of exactly 0.0 otherwise — proven, not assumed). The
  full ranking of 15,537 edges now takes **17.8s** at 10,000 nodes
  (v0.4 projected ~10.4 days); the connection score takes
  **0.134s** (was 58.1s). See "Performance at scale" below.

## Why v0.4 is not v0.3

v0.3 closed the reachability gap with a measurement. v0.4 closes the
last remaining gaps and makes the tool genuinely usable:

* **99% confidence interval (was 95%).** The Monte Carlo
  reachability estimator now reports a 99% Hoeffding CI,
  Bonferroni-corrected for adaptive stopping. Adaptive sampling
  stops when the full interval width is at most 0.02 — at 99% that
  needs **64,000 samples** (was 32,000 at 95%). Measured coverage on
  the diamond graph: **200/200 runs** contained the exact value
  (the Hoeffding bound is conservative and over-covers). Lab-03:
  estimate 0.9068, 99% CI [0.8992, 0.9143], exact 0.9070, error
  0.0002.
* **The ILP greedy-fallback gap is now a measured number.** v0.3
  disclosed it as "unknown". v0.4 computes a proven lower bound —
  a packing bound: a set of witness paths no single action can
  cover twice, which is a feasible solution of the dual of the LP
  relaxation, computed with BFS only (no solver needed — exactly
  what the fallback path needs). Every run now reports
  `optimality_gap_pct` as a number. On the labs the exact ILP proves
  gap 0.0%; the greedy fallback is measured at 33.3% on lab-01
  (bound 3 vs cost 4 — the bound is loose there, so 33.3% is an
  upper bound on the true gap) and 0.0% on lab-02 and lab-03
  (proving the greedy set optimal there).
* **A complete `--help` tree.** Top-level help lists every
  subcommand; every subcommand documents every flag with defaults
  and an example command with expected output. `--version` reports
  `apo 0.4.0`. Every feature is discoverable from `--help` alone.
* **A styled HTML report** (`--html`) for `analyze`: graph,
  connection, most-likely paths, choke points, fix set, reachability
  with the 99% CI, shared-cost with the measured gap, the
  BloodHound-only baseline, and the limits. Self-contained, no
  external assets.
* **Performance measured at 10,000 nodes** (see below): connection
  score 58.1s, Monte Carlo 99% 8.3s, ILP 6.7s — and the choke
  ranking honestly reported as impractical at that scale without an
  adjacency index (v0.5).

100% is not claimed anywhere: exact s-t reachability is #P-complete
in general, so the estimate + CI + bounds replace the unknown gap —
they do not claim exactness where the math forbids it. The exact
value can sit outside any single 99% CI about 1% of the time by
construction.

## Why v0.3 is not v0.2

v0.2 ended with one disclosed unknown: the connection score is a
max-flow proxy, and the gap between it and the true s-t
reachability probability was "unknown". v0.3 replaces the unknown
with a measurement (`apo/reachability.py`):

* **Monte Carlo estimate with a 99% confidence interval** (since
  v0.4; 95% in v0.3) (Hoeffding bounds, Bonferroni-corrected for
  adaptive stopping). Adaptive sampling stops when the full interval
  width is at most 0.02 (or the 100,000-sample cap is hit). Fixed
  seed: the same numbers every run.
* **Exact probability on small graphs** — factoring
  (deletion-contraction) with memoisation, attempted when there are
  at most 24 probabilistic edges. Used to validate the estimator:
  on lab-03 the estimation error is 0.0002 at v0.4.
* **Rigorous bounds** that provably contain the true probability:
  a lower bound from edge-disjoint most-likely paths and an upper
  bound from the min-cut in −log(1−p) capacities. Lab-03's bounds
  are [0.9070, 0.9102] around the exact 0.9070.

## Why v0.2 is not v0.1

v0.1 counted enumerated simple paths (19 on the lab) and ranked choke
points by path count. That core was **refuted**: counting simple paths
is #P-complete, and shortest-path-only tools omit up to 79.71% of
paths (Zhang, Ward & Nguyen, IEEE CSF 2025, "Rethinking Attack Path
Management"). v0.2 replaces the metric:

* **Connection score** — max-flow with edge capacity = traversal
  probability. Polynomial, no path enumeration. The fix set is
  verified by flow == 0, not by re-enumerating paths.
* **Choke points by connection drop** — C(G) − C(G − e) per edge,
  plus a sparsest-cut-flavoured ranking by drop per unit cost.
* **Most-likely paths, not shortest** — edges carry a traversal
  probability (EPSS for exploits, documented priors elsewhere).
  On lab-03 the shortest path (1 step, probability = 0.00255) is the *least*
  likely path.
* **Shared-cost fixes via ILP** — one patch removing the same CVE
  from two hosts is NP-hard network interdiction; v0.2 solves it
  exactly by constraint generation (SciPy/HiGHS, optional) with a
  greedy fallback whose gap is now measured (v0.4), not unknown.
* **K8s + CI/CD edges** — service accounts, IRSA, GitOps, compromised
  GitHub Actions, OIDC. A compromised action is a 3-step path to
  cloud-admin with no CVE at all.
* **Public ground-truth benchmark** — three labelled labs with pinned
  numbers (`apo benchmark`). No such benchmark exists in
  the open.

The v0.1 enumeration is kept as a labelled baseline so the numbers
can be compared — not as the proof. Standard library only for the
core; SciPy is optional (shared-cost ILP only). Synthetic lab data
only — never scan real targets.

## Installation

**Requirements:** Python 3.8 or newer (developed on 3.12). No pip
packages are needed for the core — the standard library is enough.
SciPy is optional: it enables the exact shared-cost ILP solver
(HiGHS). Without it, the shared-cost fix set falls back to a greedy
heuristic whose optimality gap is reported as a measured number
(see above).

```bash
# 1. Get the code
git clone https://github.com/Esrafil1999/attack-path-optimiser.git
cd attack-path-optimiser

# 2. Install the `apo` command (with PDF reports; without [pdf] the
#    tool still works but writes HTML reports only)
pip install .[pdf]

# 3. (Optional) install SciPy for the exact ILP solver
pip install scipy

# 4. Verify the installation
apo --version                      # apo 0.5.0
apo --help                         # seven commands + glossary
python3 -m unittest discover -s tests   # 202 tests — OK
```

No other setup: the lab data (CISA KEV catalog, Metasploit module
map, EPSS cache) is bundled under `data/`, and the synthetic lab
inputs under `samples/` and `lab/`.

## Quick start

```bash
# The main flow: ONE command runs everything, then prints the report link
apo aggressive

# Or run one command at a time (each writes HTML + PDF and serves it):
apo scan --input samples/kev/nmap-sample.xml --client "Demo Client"
apo analyze --ad samples/bloodhound --cloud samples/cloud/aws-iam.json \
  --nessus samples/lab-nessus.csv --data data --config lab/config.json --shared-cost
apo enrich --input samples/kev/defectdojo-sample.csv --format defectdojo
apo audit --input samples/kev/nmap-sample.xml --client "Demo Client"
apo ssvc --input samples/kev/nessus-sample.csv --format nessus
apo benchmark --shared-cost

# Lab-02: lab-01 plus Kubernetes + CI/CD
apo analyze --ad samples/bloodhound --cloud samples/cloud/aws-iam.json \
  --nessus samples/lab-nessus.csv --data data \
  --config lab/lab-02-k8s-cicd/config.json --k8s samples/lab-02/k8s.json

# No serving, no browser — just the files:
apo analyze --ad samples/bloodhound --cloud samples/cloud/aws-iam.json \
  --nessus samples/lab-nessus.csv --data data --config lab/config.json \
  --no-serve --no-open
```

## Usage — the full command reference

Everything below is also available from the tool itself:
`apo --help`, `apo analyze --help`, `apo benchmark --help`.
Every flag is documented there with its default and an example.
Short flags work too: `-h`, `-v`, `-i`, `-o`, `-A` for aggressive.

### `scan` — quick audit from an Nmap XML (or a live Nmap run)

```
apo scan --input samples/kev/nmap-sample.xml --client "Demo Client"
apo scan --target 192.168.1.0/24 --client "Demo Client"   # live Nmap run, lab / written permission only
```

Reads an Nmap `-oX -sV` file (or runs Nmap on an explicit
`--target`), flags exposed and outdated services, ranks findings by
KEV + EPSS, and writes the white-label client report with the
multi-client visit history folded in. Every run writes
`scan.html` + `scan.pdf` and serves them on localhost.

### `aggressive` — ONE command that runs everything, skipping nothing

```
apo aggressive                 # lab samples, all five modes
apo aggressive example.com     # live Nmap on the target, then everything
apo -A                         # shorthand, same thing
apo -A --no-serve --mc-cap 8000   # the shorthand takes serve flags too
```

Runs scan + audit, enrich, ssvc, analyze (lab-01, shared-cost) and
benchmark in order, then combines the five reports into one
`aggressive.html` + `aggressive.pdf`. Any step that fails is reported
and the run continues; the exit code is 1 if any step failed, 0 if
all passed. This is the main flow: one command, nothing skipped.

### `analyze` — analyse one lab's inputs and print the full report

```
apo analyze --ad DIR --cloud FILE --nessus FILE --data DIR --config FILE
    [--k8s FILE] [--shared-cost]
    [--mc-width 0.02] [--mc-cap 100000] [--mc-seed 20261210]
    [--json FILE] [--html FILE] [--out-dir DIR] [--no-serve] [--no-open]
```

Every command also writes `<out-dir>/analyze.html` and
`<out-dir>/analyze.pdf` automatically and serves them on
127.0.0.1 — there is no separate `report` command.

| Flag | What it does | Default |
|---|---|---|
| `--ad DIR` | BloodHound collection directory (users, groups, computers, sessions JSON) | required |
| `--cloud FILE` | Cloud IAM JSON (roles, policies, instance profiles) | required |
| `--nessus FILE` | Nessus CSV of vulnerability findings | required |
| `--data DIR` | Data directory: `kev.json`, `msf-modules.json`, `epss-cache.json` | required |
| `--config FILE` | Lab config JSON (attacker node, owned users, crown jewels) | required |
| `--k8s FILE` | Kubernetes + CI/CD JSON (service accounts, IRSA, GitHub Actions) | off |
| `--shared-cost` | Also solve the shared-cost fix set (one patch, several edges) | off |
| `--mc-width N` | Monte Carlo stopping width: stop when the 99% CI width is ≤ N | 0.02 |
| `--mc-cap N` | Monte Carlo sample cap (hard ceiling) | 100000 |
| `--mc-seed N` | Monte Carlo seed (fixed → the same numbers every run) | 20261210 |
| `--json FILE` | Write the full report as JSON | off |
| `--html FILE` | Write the styled HTML report | off |

Example output (lab-01, abridged — the real report is 113 lines):

```
Attack-Path Optimiser 0.5.0
--- Graph ---
  Unified graph: 27 nodes, 38 edges (34 traversable)
  Inputs: 5 Nessus findings, 2 exploit edges created, 4 HAS_VULN provenance edges, 1 findings ignored
--- Connection ---
  Connection score: 2.5000  (max-flow with edge capacity = traversal probability)
--- Cheapest fix set (v0.2: EXACT min-cut, verified by flow) ---
  Total fix cost: 4  | connection 2.5000 -> 0.0000  (SEVERED)
  Cost per unit of connection severed: 1.60
  - [MEMBER_OF] m.lee -> Helpdesk (cost 1)
    Fix: Remove the account from the group
  ...
--- Reachability (estimate + 99% CI + bounds + exact) ---
  Domain Admins:
    Estimated reachability: 1.0000  99% CI [0.9925, 1.0000]  (N=64000, seed 20261210)
    Exact probability: 1.0000  (factoring, 167 calls)  estimation error: 0.0000
```

### `benchmark` — run all labelled labs and check ground truth

```
apo benchmark [--shared-cost] [--mc-cap 100000] [--json FILE]
```

Runs lab-01, lab-02 and lab-03, checks every pinned number
(connection score, fix cost, most-likely probability, choke top
edge, reachability estimate vs exact, shared cost) and prints
`Benchmark: 3/3 labs pass.` Any mismatch fails loudly with the
expected and actual values.

### `enrich` — enrich DefectDojo / OpenVAS findings with KEV + EPSS

```
apo enrich --input samples/kev/defectdojo-sample.csv --format defectdojo
apo enrich --input samples/kev/openvas-sample.csv --format openvas --out enriched.csv
```

Adds KEV status, EPSS, and the Metasploit module to each finding and
exports in DefectDojo-compatible import format (CSV / JSON). Ranking
is KEV first, then EPSS — CVSS is never shown and never decides a
priority. Writes `enrich.html` + `enrich.pdf`.

### `audit` — MSP / small-network audit with white-label client report

```
apo audit --input samples/kev/nmap-sample.xml --client "Demo Client"
apo audit --input scan.xml --client "Acme" --company "Synvora IT"
```

The same audit engine as `scan`, as its own command: exposed
services, outdated versions, default-credential flags, in plain
English, with the multi-client visit history appended (the old
`report` subcommand, folded in — there is no `report` command).
Writes `audit.html` + `audit.pdf`.

### `ssvc` — CISA SSVC v2.0 decision tree with audit trail

```
apo ssvc --input samples/kev/nessus-sample.csv --format nessus
apo ssvc --verify output/ssvc-trail.json
```

Four decision points — exploitation, automatable, technical impact,
mission prevalence — become Act / Attend / Track* / Track, with a
hashed, reproducible snapshot and an audit trail (DORA / PCI /
BOD 19-02 evidence). `--verify` checks a previously written trail
and exits. Writes `ssvc.html` + `ssvc.pdf` plus `ssvc-trail.json`.

## What it does, in 30 seconds

1. **Ingests the scanner and collector files** into one graph:
   BloodHound AD collections, a cloud IAM file, a Nessus CSV, and a
   Kubernetes + CI/CD JSON file (plus an Nmap XML for the audit
   modes). A finding becomes a traversable exploit edge
   only when the CVE is in CISA KEV or Metasploit ships an exploit
   module for it — dead-end vulnerabilities stay as provenance.
2. **Scores the connection** (max-flow with probability capacities)
   and ranks choke points by the connection each edge carries.
3. **Ranks paths by likelihood** (EPSS + documented priors) and
   reports the top-5 most-likely paths.
4. **Computes the exact minimum-cost fix set** (Edmonds-Karp
   max-flow / min-cut), verifies it by flow == 0, and compares it
   with a greedy-by-connection baseline and the shared-cost ILP.
5. **Measures the reachability probability** — Monte Carlo
   estimate with 99% CI, exact value on small graphs, rigorous
   bounds — and reports the measured gap between the connection
   score and the estimate, per crown jewel.
6. **Compares against the BloodHound-only baseline** (AD edges,
   owned user as start) and shows what the baseline fix leaves open
   — in paths *and* in connection.

## Results on the benchmark labs

| Lab | Paths (v0.1) | Connection | Fix cost | Most-likely path | Reachability (99% CI) |
|---|---|---|---|---|---|
| lab-01-corp | 19 (baseline: 1) | 2.5 → 0 | 4 (shared: 4) | probability = 1.0, 8 steps (shortest: 4) | exact 1.0 (both targets); CI [0.9925, 1.0000], N=64000; gap 0.70 / 0.00 |
| lab-02-k8s-cicd | 40 (baseline: 1) | 3.1 → 0 | 6 (shared: 6) | probability = 1.0, 7 steps (shortest: 3) | exact 1.0 (all 3 targets); CI [0.9925, 1.0000], N=64000; gap 0.70 / 0.00 / 0.50 |
| lab-03-decoy | 3 (baseline: 0) | 1.4 → 0 | 6 (shared: 4) | probability = 0.69461, 3 steps (shortest: 1) | est 0.9068, CI [0.8992, 0.9143], N=64000, exact 0.9070, bounds [0.9070, 0.9102], error 0.0002, gap 0.50 |

The headline: the baseline's "cheapest fix" (remove one GenericAll
ACE, cost 1) leaves 14 of 19 paths open on lab-01 — and in
connection terms it removes only 0.3 of 2.5. The v0.2 fix set costs
4 and severs all connection — verified by flow, not by counting.

Lab-03 is the sharpest result: the shortest path (1 step,
probability = 0.00255) is the least likely path, and one patch (shared-cost
ILP, cost 4) beats the edge-cost min-cut (cost 6) because the same
CVE sits on two hosts.

## Performance at scale (measured 2026-12-10, v0.5)

A synthetic estate of **10,000 nodes, 15,537 edges** (8,000 users,
1,500 computers, 400 groups, 50 servers, 20 cloud roles, 28 service
accounts; planted backbone so the 5 owned users reach both crown
jewels). Fixed seed; `python3 scripts/bench_large.py`. Total harness
time: 28.7s. The full results are written to `output/perf-10k.json`
when you run the harness yourself.

| Step | Time (v0.5) | v0.4 | Result |
|---|---|---|---|
| Connection score (one max-flow) | **0.134s** | 58.1s | score 6.55 |
| Choke ranking (full, all 15,537 edges) | **17.8s, measured** | ~902,777s projected (≈10.4 days) | 28 edges carry a drop; top drop 1.0 |
| Monte Carlo reachability, 99% CI, one target | **8.6s** | 8.3s | 64,000 samples, estimate 1.0, CI width 0.0150, stopped early |
| Shared-cost ILP (SciPy/HiGHS) | **2.1s** | 6.7s | cost 5, 8 iterations, proven optimal, gap 0.0% |
| Exact factoring | **0.03s** | 0.012s | refuses: 5,853 probabilistic edges exceeds the cap of 24 |

What fixed it: an adjacency index on the graph (lazy, invalidated
on mutation), Edmonds-Karp rewritten with a per-round residual
adjacency instead of scanning all edges, and a flow-carrying
optimisation in the choke ranking — edges whose (u, v) pair carries
no flow in the current max-flow have a drop of exactly 0.0 (the
max-flow found is still feasible without them), so they are not
re-run. The v0.4 bottleneck was `Graph.successors()` as a linear
scan: BFS and Edmonds-Karp were O(V×E).

## Project layout

```
apo/                  the tool (stdlib core; SciPy optional for the ILP)
  graph.py            typed directed graph (AD + vuln + cloud + K8s + CI/CD)
  ingest.py           Nessus / BloodHound / cloud IAM parsers + unification
  k8s.py              Kubernetes + CI/CD parser
  probability.py      per-edge traversal probability, most-likely paths
  connection.py       connection score, choke ranking, flow verification
  reachability.py     Monte Carlo estimate + 99% CI, exact factoring,
                      rigorous bounds, measured proxy-vs-estimate gap
  fixset.py           exact min-cut (Edmonds-Karp) + greedy baseline + verify
  ilp.py              shared-cost fix sets (constraint generation + HiGHS),
                      packing lower bound for the greedy fallback (v0.4)
  paths.py            BFS shortest path + bounded enumeration (v0.1 baseline)
  perf.py             large-graph generator + timing harness (v0.4; v0.5 runs
                      the full choke ranking with a timeout, no projection)
  report.py           terminal + JSON + HTML reporting (glossary in HTML)
  kev.py              vendored KEV prioritizer (v0.3): enrich / audit / ssvc
                      engines — ranking by KEV + EPSS, never CVSS
  glossary.py         plain-English glossary (help + HTML reports)
  pdfreport.py        HTML -> PDF via fpdf2 (graceful without fpdf2)
  serve.py            localhost server (127.0.0.1, ephemeral port)
  cli.py              seven commands (scan, aggressive, analyze, enrich,
                      audit, ssvc, benchmark), full --help tree + glossary
pyproject.toml        `pip install .[pdf]` -> the `apo` console command
main.py               entry point (fallback: `python3 main.py ...`)
scripts/bench_large.py    benchmark the tool at ~10,000 nodes
demo/                 demo script, cast, MP4 (1280x720, 77s) + cast-to-MP4
                    renderer (the venv is recreated by the script; it is
                    not committed)
samples/              synthetic lab inputs (BloodHound JSON, cloud IAM, Nessus CSV, K8s JSON)
lab/                  lab configs + scenario docs + ground-truth.json (3 labs)
data/                 CISA KEV catalog (1,815), Metasploit module map (3,234 CVEs), EPSS cache (1,821)
output/               regenerated by running the tool (JSON + HTML + PDF
                    reports, perf-10k.json) — not committed
tests/                202 tests, all passing (incl. tests/test_v05.py
                    and tests/test_final_check.py)
ARCHITECTURE.md       the CSF refutation, the connection metric, the measured gap, limits, roadmap
REPORT.md             build report, evaluation numbers, honest gaps
```

## Tests

```bash
python3 -m unittest discover -s tests
# Ran 202 tests — OK
```

Coverage includes: the 99% CI (coverage 200/200 on the diamond
graph; adaptive stopping at 64,000 samples), the packing lower bound
(hand-computed bounds; the reported gap is always a number), the
complete `--help` text (every flag documented, version flag, no
stale 95%), the HTML report, the perf harness at small scale, and
the 3-lab ground-truth benchmark. v0.5 adds `tests/test_v05.py`:
exactly seven subcommands and no `report`; `aggressive` runs all
five modes on lab data; every command produces a PDF; the localhost
server serves the PDF (fetched, checked for `%PDF`); help contains
the glossary; no bare "p" header; `apo --help` and `apo scan` work
after `pip install .[pdf]` in a fresh venv; and the graceful
no-fpdf2 path (HTML only, clear message, no crash). The KEV test
suites (`tests/test_kev_ranking.py`, `tests/test_kev_v03.py`) are
ported from the kev-prioritizer and updated for the v0.5 ranking
(P3 = EPSS ≥ 0.10; score without CVSS; SSVC impact from KEV/EPSS).

## Demo video

`demo/attack-path-optimiser-v05-final-demo.mp4` (1280×720, 77s) — the
real tool running, slow pace: `apo --help`, then all seven commands
one after another (scan, aggressive, analyze, enrich, audit, ssvc,
benchmark), ending with the localhost link printed and the served
PDF fetched (HTTP 200, `%PDF-1.3`). The asciinema cast sits
alongside it (`demo/attack-path-optimiser-v05-final-demo.cast`);
re-record with `bash demo/demo-v05-final-script.sh` under asciinema
(see the header of the script) and re-render with
`python3 demo/render_cast.py demo/attack-path-optimiser-v05-final-demo.cast
demo/attack-path-optimiser-v05-final-demo.mp4`. The script creates
its own venv first (`python3 -m venv demo/venv && demo/venv/bin/pip
install -q ".[pdf]"`); the venv itself is not committed.

## Limits (read before trusting it)

- The connection score is a **proxy**, not the true s-t reachability
  probability (computing that exactly is #P-complete). Since v0.3
  the gap is measured, not unknown: every run reports the estimate
  with a 99% CI, the exact value on small graphs, and rigorous
  bounds. The estimate is not the truth — the exact value can sit
  outside any single 99% CI about 1% of the time by construction.
- The ILP greedy fallback's reported gap is measured against a
  packing lower bound; the bound can be loose (lab-01: 33.3%
  reported, while the greedy set is in fact optimal — the bound
  only proves ≥3). The reported gap is an upper bound on the true
  gap, and it is labelled as such wherever it appears.
- Priors (Kerberoast 0.5, session 0.7, compromised action 0.6, …)
  are judgements, not measurements. EPSS is the only measured
  likelihood, and it is global, not environment-specific.
- The proof is only as good as the model: unknown vulns, ACLs and
  cloud permissions are not in the graph. "0 connection" means "0
  connection in the modelled graph".
- At ~10,000 nodes the connection score takes 0.13s and the full
  choke ranking 17.8s (v0.5, measured). Monte Carlo and the ILP stay
  fast (8.6s and 2.1s).
- No DCSync, delegation, GPO abuse, ADCS, or shadow credentials yet.
- Synthetic data only — no real AD or cloud account has been tested.

See [ARCHITECTURE.md](ARCHITECTURE.md) §7 for the full list and
[REPORT.md](REPORT.md) for the evaluation.

## Version history

- **v0.5 (2026-12-10)** — one tool, seven commands (`apo` via
  `pip install .[pdf]`); `aggressive` runs everything; every
  command writes HTML + PDF and serves it on localhost; glossary
  in help and reports; "probability" in full, no CVSS in reports;
  10,000-node choke ranking 17.8s measured (was ~10.4 days
  projected) via adjacency index; 202 tests; 77s demo video.
- **v0.4 (2026-12-10)** — 99% CI (64,000 samples); ILP greedy
  gap measured via packing lower bound; complete `--help` tree +
  `--version`; styled HTML report; 10,000-node performance
  measured; 108 tests.
- **v0.3 (2026-12-10)** — reachability gap measured: Monte Carlo
  estimate + 95% CI, exact factoring ≤24 edges, rigorous bounds.
- **v0.2 (2026-12-10)** — connection (max-flow) replaces path
  counting; most-likely paths; shared-cost ILP; K8s + CI/CD;
  ground-truth benchmark.
- **v0.1 (2026-12-10)** — path enumeration prototype; method
  refuted by Zhang/Ward/Nguyen (IEEE CSF 2025), kept as a baseline.
