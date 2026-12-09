# Attack-Path Optimiser — v0.5 build report

Date: 2026-12-10. Status: v0.5 complete, all tests passing (202 after
the final check below; 194 after the v0.5-final pass; 192 at v0.5).
Nothing published to GitHub; no accounts touched; synthetic lab data
only — no real targets scanned. (The v0.4 build report follows below,
kept as history.)

# v0.5 FINAL CHECK — last audit before publication (2026-12-10)

The user ordered one last final check: read every file, fix every
remaining error, then the tool goes on GitHub. This section is that
check. No new features — only fixes, publication prep, and a fresh
demo video (the fixes changed visible output, so the old video was
re-recorded).

## Bugs found and fixed in this check

1. **KEV overdue used a hard-coded date.** `path_kev_urgency`
   (`apo/probability.py`) compared KEV due dates against the literal
   `"2026-12-10"`. The day after that date it would have marked every
   due date overdue — or none. Fixed: it uses today's date
   (`datetime.date.today()`). Regression test:
   `TestKevUrgencyUsesToday`.
2. **A graph with no finite fix set crashed with a traceback.**
   `min_cut_fixset`, `greedy_fixset`, `greedy_connection_fixset`
   and the ILP greedy cover raise ValueError when a path can only be
   severed by a structural (unfixable) edge — and `analyze()` called
   them unconditionally. Any user graph with a structural-only path
   died with a traceback. Fixed: `analyze()` catches it and reports
   `"severable": false` with the reason (`apo/cli.py`); the terminal
   and HTML reports print "No finite fix set" instead of crashing.
   Regression test: `TestUnseverableGraph`.
3. **Already-disconnected graph crashed the report.**
   `connection_fixset` returns `cost_per_connection: None` when the
   score is already 0, and both report writers formatted it with
   `:.2f`. Fixed: safe formatting (`n/a`) in `apo/report.py`.
   Regression test: `TestUnseverableGraph.test_disconnected_graph_renders`.
4. **Benchmark printing crashed on labs with no path.**
   `print_benchmark` / `write_benchmark_html` formatted
   `most_likely_probability` with `:.4f` (None when there is no
   most-likely path) and printed a literal "None" for `shortest_len`.
   Fixed: safe formatting in both (`apo/cli.py`, `apo/report.py`).
   Regression test: `TestBenchmarkNoneFormatting`.
5. **Dead code removed.** `path_to_text` and `build_report`
   (`apo/report.py`) had no callers; the duplicate dead
   `elif kind == "table"` branch in `html_to_pdf` (`apo/pdfreport.py`)
   could never run (the first branch `continue`s).
6. **`apo -A` ignored serve flags.** The shorthand force-set
   `out_dir` / `no_serve` / `no_open` / `serve_seconds` / `mc_cap`
   to defaults, and `apo -A --no-serve` died with "unrecognized
   arguments". Fixed: the flags live on the top-level parser and the
   `-A` path honours them (`apo/cli.py`). Regression test:
   `TestAggressiveShorthandFlags`.
7. **Stale docstrings.** `measure_large_graph` (`apo/perf.py`) still
   said the choke ranking "is projected from the measured single
   max-flow time" (v0.5 measures it for real); `scripts/bench_large.py`
   still said the ranking is "a projection from a 5-edge sample".
   Both fixed.
8. **Duplicate Nessus rows double-counted capacity.** The same CVE on
   the same host created twin EXPLOITS / HAS_VULN edges; `remove_edges`
   keys on (src, kind, dst), so twins collapsed on removal while
   their capacity double-counted in the max-flow. Fixed: dedupe per
   (host, CVE) in `apo/ingest.py`. Regression test:
   `TestIngestDedupe`.
9. **Stale "kevprioritizer" branding everywhere in the vendored engine.**
   Footers, the SSVC table header, the audit print line, the audit-trail
   JSON `"tool"`, the DefectDojo enrichment header, the User-Agent
   (`kevprioritizer/0.1`), the argparse `prog` names and the module
   docstring still said the old tool's name — visible in terminal
   output, HTML reports and audit evidence. Fixed: everything says
   `apo` / `apo/0.5.0` (`apo/kev.py`). The internal `report`
   subcommand is removed (its writer, `write_clients_report_html`,
   stays — it is folded into every audit report); the module
   docstring now describes the vendored engine, and the SSVC
   docstring glitch (a leftover "else Partial." line) is fixed.
   EPSS cells in the SSVC and audit HTML now print 3 decimals like
   everywhere else (they printed raw floats); the unused `exposed`
   set in `audit_services` is removed. Regression tests:
   `TestNoKevprioritizerBranding`, and the old `test_report_command`
   is now `test_clients_report_writer`.
10. **README was wrong in four places.** The install section said the
    repository "is not published yet" (now: `git clone` the
    attack-path-optimiser URL); the `analyze` example output showed
    33 nodes / 30 traversable edges (real: 27 nodes, 38 edges, 34
    traversable, 113 lines, not 105); the results table used a bare
    "p = 1.0" / "p = 0.00255" (now "probability" in full); "Ingests
    five sources" listed four (now worded correctly). The usage
    reference now documents all seven commands (scan, aggressive,
    enrich, audit, ssvc were missing); the demo-video section names
    the final video; test counts updated to 202.
11. **Publication files were missing.** No LICENSE, no .gitignore,
    and `pyproject.toml` still pointed at the old repo (Homepage)
    with the old description. Fixed: MIT LICENSE (Copyright 2026 Md
    Esrafil Hossen); .gitignore excludes `__pycache__`, `.venv`,
    `build/`, `*.egg-info/`, `demo/venv/` and `output/` (regenerated
    files are not committed); description is now "Attack-path
    optimiser — cheapest fix set that provably severs every path to
    crown jewels, with 99% confidence reachability"; Homepage is
    https://github.com/Esrafil1999/attack-path-optimiser. Old demo
    files from the previous tool (`demo/kev-prioritizer-v04-demo.*`,
    `demo-v04-script.sh`, `demo-v05-script.sh`) deleted; the demo
    script's record comment named the wrong script file (fixed).
    `demo/render_cast.py` usage pointed at the deleted v0.4 files
    (fixed) and crashed on a cast with no events (guarded).

## Re-verified numbers (all measured fresh in this check)

- **Tests: 202 passing** (`python3 -m unittest discover -s tests`,
  33.5s) — the 194 from the v0.5-final pass plus 8 new regression
  tests in `tests/test_final_check.py`.
- **99% CI (default Monte Carlo settings, 64,000 samples):**
  lab-03 DB01 estimate **0.9068**, 99% CI **[0.8992, 0.9143]**, exact
  **0.9070**, error **0.0002**. Lab-01/02: estimate 1.0000, CI
  [0.9925, 1.0000], exact 1.0, error 0.0000.
- **Benchmark: 3/3 labs pass, 10/10 checks each.**
- **ILP gap: 0.0% on all 3 labs** (lab-01 cost 4.0, lab-02 cost 6.0,
  lab-03 cost 4.0; proven optimal; severed; solver scipy.milp/HiGHS),
  measured by running `analyze(..., shared_cost=True)` per lab with
  each lab's own inputs.
- **10,000 nodes (15,537 edges), re-run:** connection score
  **0.134s**, full choke ranking **17.4s** for all 15,537 edges —
  actually measured, not projected; Monte Carlo 99% **8.6s**
  (64,000 samples, CI width 0.015); ILP **2.2s**, cost 5, gap 0.0%;
  exact factoring correctly refuses (5,853 probabilistic edges >
  cap 24). Harness 28.2s. `output/perf-10k.json` says version 0.5.0.
- **Localhost serving, re-verified:** `http://127.0.0.1:50907/scan.pdf`
  → HTTP **200**, 12,591 bytes, starts `%PDF-1.3`, byte-identical
  to the file on disk.
- **Fresh-venv install, re-verified:** `pip install .[pdf]` in a
  fresh venv, then `apo --version` (0.5.0), `apo --help` (seven
  commands + glossary) and `apo scan` work and produce a real PDF
  (`%PDF-` magic).
- **Aggressive, re-verified:** all five modes ran, nothing skipped,
  combined HTML + PDF written, exit code 0 — including via the
  shorthand `apo -A --no-serve --no-open --mc-cap 8000`.
- **Sweeps on the regenerated `output/`:** zero `cvss` anywhere
  (files and terminal logs); zero Bengali characters in any project
  file; no secrets, credentials, API keys, personal data (no phone,
  no email) or absolute local paths in the code or docs. The only
  "API-key" hit is a CISA KEV vulnerability description (data, not
  a credential).
- **New demo video (required — the branding fix changed visible
  output):** `demo/attack-path-optimiser-v05-final-demo.mp4`
  (1280×720, 77.9s, 2,311,968 bytes) + cast alongside it —
  re-recorded live with the fixed tool: `apo --help`, then all seven
  commands in order, ending with the localhost link and the served
  PDF (HTTP 200, `%PDF-1.3`). The cast contains zero
  "kevprioritizer" and shows "Network audit — Demo Client
  (apo v0.5.0)". Three frames viewed by eye: glossary, analyze /
  enrich output, benchmark 3/3 pass. Script:
  `demo/demo-v05-final-script.sh`.

## Publication checklist

- Repo name: `attack-path-optimiser` →
  https://github.com/Esrafil1999/attack-path-optimiser
- README: complete (install via pip, 7 commands with examples,
  aggressive mode, localhost PDF link, glossary, limits, version
  history). English only.
- pyproject description + Homepage: fixed (see above).
- Topics to set on GitHub: attack-graph, bloodhound,
  vulnerability-management, kev, epss, ssvc, cybersecurity.
- LICENSE: MIT, Copyright 2026 Md Esrafil Hossen. Present.
- .gitignore: present (excludes `__pycache__`, `.venv`, `build/`,
  `*.egg-info/`, `demo/venv/`, `output/`).
- Demo video: INCLUDED in the repo (2.3 MB — small enough); the
  venv and the regenerated reports are NOT committed.
- Secrets sweep: clean (see above).
- Old GitHub repo to delete first: https://github.com/Esrafil1999/kev-prioritizer
  (v0.1, superseded). Delete + upload happen through the user's own
  browser, not from here.

## What is still below 99% (honest limits)

- **Exact s-t reachability is #P-complete in general** — the 99% CI
  misses the exact value on about 1% of runs by construction. That
  is the definition of 99%, not a defect; it is measured, not hidden.
- **Priors are judgements** (Kerberoast 0.5, session 0.7, …); EPSS
  is global, not environment-specific; edge independence is assumed.
- **No real AD/cloud testing, no GOAD run, no DCSync/delegation/
  ADCS/shadow-credential edges, no CI.** Same as v0.5.
- **100k-edge graphs still unmeasured.** The 10k-node numbers are
  measured; 100k-edge is not claimed.

---

## What was deleted and regenerated

Deleted: every generated file in `output/` (`*.json`, `*.html`,
`*.pdf`, `perf-10k.json`, `v05-demo/`, all `demo-*/` dirs) and the
old demo video + cast (`demo/attack-path-optimiser-v05-demo.mp4`,
`.cast`). Source code, tests, data, samples and labs were kept.

Regenerated fresh by actually running the tool (nothing copied):
`analyze` (canonical `output/analyze.*` and `output/report.*`),
`benchmark` (canonical `output/benchmark.*` plus `output/demo-benchmark/`),
`scan`, `enrich`, `audit`, `ssvc` (into `output/demo-*/`),
`aggressive` (into `output/demo-aggressive/`), `scripts/bench_large.py`
(`output/perf-10k.json`), and the demo video itself, which re-ran all
seven commands live into `output/demo-*/` and `output/demo-serve/`.

## Problems found and fixed in this pass

1. **Custom `--json`/`--html` got the wrong PDF.** `analyze --json
   /tmp/x/report.json --html /tmp/x/report.html` wrote its PDF to
   `output/analyze.pdf` — the PDF of a different, possibly stale HTML
   file — while the user's own report.html had no PDF at all. Fixed:
   `_finish()` now takes the HTML path actually written and builds
   the PDF next to it (`apo/cli.py`). Regression test:
   `TestCustomReportPaths.test_custom_html_gets_matching_pdf`.
2. **Custom output paths crashed on a missing directory.**
   `--json/--html` into a directory that did not exist yet raised
   `FileNotFoundError`. Fixed: `write_json`, `write_html_report`,
   `write_benchmark_html` (`apo/report.py`) and `html_to_pdf`
   (`apo/pdfreport.py`) now create parent directories. Same
   regression test covers it (fresh nested directory).
3. **CVSS was still in the JSON report exports.** Terminal, HTML and
   PDF never showed CVSS, and ranking never used it — but the JSON
   data export still carried `cvss` in finding metadata, so the
   "no CVSS in any report" claim was not fully true. Fixed:
   `write_json` now strips every `cvss` key recursively before
   writing (`apo/report.py:_strip_cvss`); the raw value stays in the
   in-memory graph only. Regression test:
   `TestNoCvssInReports.test_analyze_reports_have_no_cvss` (terminal,
   HTML, JSON structure and PDF text). Verified afterwards: a sweep
   of all of `output/` finds no `cvss` anywhere.
4. **Stale version string.** `scripts/bench_large.py` hard-coded
   `"version": "0.4.0"` in `perf-10k.json`. Fixed: it now reads
   `apo.cli.VERSION`. `perf-10k.json` now says 0.5.0.

## Re-verified numbers (all measured fresh in this pass)

- **Tests: 194 passing** (`python3 -m unittest discover -s tests`,
  33.7s) — the 192 from v0.5 plus the 2 new regression tests above.
- **99% CI (default Monte Carlo settings, 64,000 samples):**
  lab-03 DB01 estimate **0.9068**, 99% CI **[0.8992, 0.9143]**, exact
  **0.9070**, error **0.0002**. Lab-01/02: estimate 1.0000, CI
  [0.9925, 1.0000], exact 1.0, error 0.0000. (The demo video runs
  with `--mc-cap 8000` for speed, so its lab-03 line reads estimate
  0.9087, CI [0.8888, 0.9287], error 0.0018 — wider, still passing;
  the canonical numbers above use the full default.)
- **Benchmark: 3/3 labs pass, 10/10 checks each.**
- **ILP gap: 0.0% on all 3 labs**, measured directly
  (lab-01 cost 4.0, lab-02 cost 6.0, lab-03 cost 4.0; lower bound
  equals cost; proven optimal; severed; solver scipy.milp/HiGHS).
  Note: the benchmark JSON records the shared-cost check as a
  boolean only; the gap percentages above were measured by running
  `analyze(..., shared_cost=True)` per lab.
- **10,000 nodes (15,537 edges), re-run:** connection score
  **0.137s** (v0.5: 0.134s), full choke ranking **17.5s** for all
  15,537 edges — actually measured, not projected (v0.5: 17.8s);
  Monte Carlo 99% **8.7s** (64,000 samples, CI width 0.015); ILP
  **2.0s**, cost 5, gap 0.0%; exact factoring correctly refuses
  (5,853 probabilistic edges > cap 24). Harness 28.6s.
- **Localhost serving, re-verified:** `http://127.0.0.1:50073/scan.pdf`
  → HTTP **200**, 11,019 bytes, starts `%PDF-1.3`, byte-identical
  to the file on disk; the HTML link also returns 200.
- **Help/glossary, re-checked:** top-level `--help` plus all seven
  subcommand helps complete; glossary present in help and in every
  HTML report; the word "probability" written in full everywhere
  (9 occurrences in `output/report.html`); no bare `p` column
  header in any output; English-only verified (zero Bengali
  characters in any project file).
- **Fresh-venv install, re-verified by the suite:** `pip install
  .[pdf]` in a fresh venv, then `apo --help` and `apo scan` work
  and produce a real PDF.
- **Aggressive, re-verified:** all five modes ran, nothing skipped,
  combined HTML + PDF written (`output/demo-aggressive/`,
  14 files), exit code 0.
- **Final demo video:** `demo/attack-path-optimiser-v05-final-demo.mp4`
  (1280×720, 76.9s) + cast alongside it — `apo --help`, then all
  seven commands in order, ending with the localhost link and the
  served PDF (HTTP 200, `%PDF-1.3`). Three frames viewed by eye:
  glossary, analyze/enrich output, benchmark 3/3 pass. Script:
  `demo/demo-v05-final-script.sh`.

## What is still below 99% (honest limits)

- **Exact s-t reachability is #P-complete in general** — the 99% CI
  misses the exact value on about 1% of runs by construction. That
  is the definition of 99%, not a defect; it is measured, not hidden.
- **Priors are judgements** (Kerberoast 0.5, session 0.7, …); EPSS
  is global, not environment-specific; edge independence is assumed.
- **No real AD/cloud testing, no GOAD run, no DCSync/delegation/
  ADCS/shadow-credential edges, no CI.** Same as v0.5.
- **100k-edge graphs still unmeasured.** The 10k-node numbers are
  measured; 100k-edge is not claimed.
- ~~**`pyproject.toml` Homepage still points to the kev-prioritizer
  repo** (no attack-path repo exists/published) — needs a decision
  if/when published. The vendored `apo/kev.py` still has its own
  internal `main()` with a `report` subcommand at library level;
  the user-facing `apo` CLI has exactly seven and no `report`.~~
  RESOLVED in the final check above: the Homepage now points to
  `attack-path-optimiser`, and the internal `report` subcommand is
  removed from `apo/kev.py`.

---

## Why v0.5 exists: one tool, seven commands, usable

The user ordered: merge everything into ONE tool with exactly SEVEN
working commands, `apo` as the command name, aggressive mode, and
automatic PDF reports served on localhost — plus the leftover v0.4
performance item (the 10,000-node choke ranking). v0.5 does all of
it, and keeps the 99% CI and the measured ILP gap.

## What was built (v0.5)

- **Merged CLI** (`apo/cli.py`, rebuilt): exactly seven
  subcommands — `scan`, `aggressive`, `analyze`, `enrich`, `audit`,
  `ssvc`, `benchmark`. No `report` subcommand: the old kev `report`
  (multi-client MSP reports from the visit store) is folded into
  the automatic audit report (`_audit_with_clients`). `aggressive`
  runs all five modes (scan+audit, enrich, ssvc, analyze,
  benchmark) and combines their HTML into one report. `-A/--aggressive
  [TARGET]` shorthand on the top level; `-v/--version` reports
  `apo 0.5.0`.
- **Vendored KEV engine** (`apo/kev.py`, from
  flagship-kev-prioritizer v0.3, 2,082 lines): enrich (DefectDojo /
  OpenVAS, KEV+EPSS+Metasploit), audit (MSP, white-label, visit
  comparison), SSVC (CISA v2.0, audit trail + `--verify`). `BASE_DIR`
  override so the unified CLI points the engine at the merged
  `data/`. Data copied: `service-risks.json`, `clients.json`;
  samples copied to `samples/kev/`.
- **CVSS removed from all report output.** Ranking: P3 is now
  EPSS ≥ 0.10 only (no CVSS ≥ 7.0 condition); score = 100 if KEV +
  EPSS×10; sort by EPSS only. SSVC technical impact: Total if in
  KEV or EPSS ≥ 0.50, else Partial. CVSS is still parsed from raw
  scanner input (it lives on the Finding object) but is never
  shown or used for any decision.
- **Glossary** (`apo/glossary.py`): plain-English meaning of every
  term — probability, connection score, fix cost (1 = trivial,
  8 = big project), drop, choke point, crown jewel, 99% CI, N
  (samples), KEV urgency, EPSS, KEV, SSVC, aggressive mode,
  localhost link. In `--help` and appended to every HTML report.
- **"probability" in full, everywhere.** Terminal `p=` became
  `probability=`; the HTML most-likely table header is
  `probability`, never a bare `p`.
- **PDF reports** (`apo/pdfreport.py`): generic HTML → PDF via
  fpdf2 (pure Python, no browser, no network). If fpdf2 is missing,
  the command writes the HTML and prints a clear message saying
  PDF needs `pip install fpdf2` — it never crashes (the module
  imports cleanly without fpdf2). Two real bugs found while
  verifying it: (1) fpdf2 core fonts are latin-1 only, so an em
  dash in a title crashed the render — fixed with a latin-1
  sanitizer; (2) fpdf2 `multi_cell` defaults to `new_x="RIGHT"`,
  leaving the cursor at the right margin so the next block got
  zero width — fixed by forcing `new_x="LMARGIN", new_y="NEXT"`
  on every cell.
- **Localhost serving** (`apo/serve.py`): stdlib `http.server`
  only, bound to 127.0.0.1, ephemeral port, background thread.
  Every command prints the link (e.g.
  `http://127.0.0.1:PORT/report.pdf`) and opens it in the default
  browser; `--no-serve`, `--no-open`, `--serve-seconds N`; stops
  cleanly on Ctrl+C. Verified by fetching the served PDF with
  curl/urllib and checking the bytes start with `%PDF` and match
  the file on disk byte-for-byte.
- **Installable as `apo`** (`pyproject.toml`): console entry
  point `apo = apo.cli:main`; `pip install .[pdf]` installs the
  command plus fpdf2; core is stdlib-only, SciPy is an optional
  `all` extra. `main.py` stays as a fallback. One gap found while
  verifying: `_project_root()` resolved data/ from the package
  directory, which does not exist for an installed console script
  — fixed to fall back to the current working directory when the
  package directory has no `data/kev.json`.
- **Performance fix** (`apo/graph.py`, `apo/connection.py`,
  `apo/fixset.py`, `apo/perf.py`): adjacency index (lazy, dirty
  flag on mutation); Edmonds-Karp with per-round residual
  adjacency; choke ranking only re-runs max-flow for edges whose
  (u, v) pair carries flow (drop exactly 0.0 otherwise — proven:
  the max-flow found is still feasible without the edge).
  `measure_large_graph` now runs the full choke ranking with a
  timeout and reports the real measured time instead of projecting.
- **Docs**: README.md (v0.5: install, seven commands, aggressive,
  localhost, glossary, CVSS removal, new 10k numbers),
  ARCHITECTURE.md (v0.5 section: merge, adjacency index, the
  flow-carrying proof), this REPORT.md.
- **Demo video** (`demo/`): new real recording
  `attack-path-optimiser-v05-demo.mp4` (1280×720, 77s, slow pace):
  `apo --help`, then scan, aggressive, analyze, enrich, audit,
  ssvc, benchmark, ending with the localhost link printed and the
  served PDF fetched (HTTP 200, `%PDF-1.3`). Cast alongside it;
  `demo/render_cast.py` re-renders it. Frames verified by eye.
  The demo script is `demo/demo-v05-script.sh`; it installs the
  tool into `demo/venv` first (`pip install .[pdf]`).

## Measured numbers (v0.5)

99% CI and ILP gap unchanged from v0.4 (lab-03: estimate 0.9068,
99% CI [0.8992, 0.9143], exact 0.9070, error 0.0002; ILP gap
0.0% on all 3 labs). New:

| Step (10,000 nodes, 15,537 edges) | v0.5 measured | v0.4 |
|---|---|---|
| Connection score (one max-flow) | **0.134s** | 58.1s |
| Choke ranking (full, all 15,537 edges) | **17.8s** | ~902,777s projected (≈10.4 days) |
| Monte Carlo 99%, one target | **8.6s** | 8.3s |
| Shared-cost ILP (SciPy/HiGHS) | **2.1s** | 6.7s |
| Exact factoring | **0.03s** | 0.012s (refuses: 5,853 probabilistic edges > cap 24) |

Full numbers in `output/perf-10k.json` (harness total 28.7s).
`apo aggressive` on the lab data finishes in ~4.4s.

## Tests (v0.5): 192 passing

- 108 original tests (v0.4), all passing — including the 3
  version-string assertions updated from 0.4.0 to 0.5.0 and the
  help tests strengthened (all seven commands listed, glossary
  present, `apo` examples).
- 64 KEV tests ported from flagship-kev-prioritizer
  (`tests/test_kev_ranking.py`, `tests/test_kev_v03.py`) and
  updated for the v0.5 ranking (P3 = EPSS ≥ 0.10; score without
  CVSS; SSVC impact from KEV/EPSS; `numerical_severity` removed
  from the DefectDojo JSON export; sample paths moved to
  `samples/kev/`).
- 18 new v0.5 tests (`tests/test_v05.py`): exactly seven
  subcommands and no `report`; every subcommand has `--help`;
  help contains the glossary; no bare `p` header in analyze
  output or HTML; every command produces a PDF on lab data;
  `aggressive` runs all five modes and produces the combined
  report; the localhost server serves the PDF (fetched, checked
  for `%PDF`); the no-fpdf2 path returns False with a clear
  message and no crash; `apo --help` and `apo scan` work after
  `pip install .[pdf]` in a fresh venv (scan produces a real PDF
  from the repo root).
- `--clients` / `--risks` options added to `scan` and `audit` so
  tests (and users) can point the visit store elsewhere instead
  of mutating the project `data/clients.json`; `--mc-cap` wired
  through `run_benchmark` and the `benchmark` subcommand.

## Bugs found and fixed during the v0.5 build

1. **fpdf2 was not installed in this environment** (the v0.4
   summary said it was). Installed 2.9.0; the missing-fpdf2 path
   is now covered by a test.
2. **`_ReportPDF(FPDF)` crashed at import when fpdf2 was missing**
   (`NoneType takes no arguments`) — the class is now defined
   only when fpdf2 imports, with `_ReportPDF = None` otherwise.
3. **Em dash in a PDF title crashed the render** (latin-1 core
   fonts) — sanitizer added (`_latin1`).
4. **`multi_cell` cursor bug** (see above) — every cell now
   forces `new_x="LMARGIN", new_y="NEXT"`.
5. **`cmd_analyze` / `cmd_benchmark` wrote JSON/HTML before the
   out dir existed** — out dir is now created first.
6. **Benchmark `shared_cost` check failed without
   `--shared-cost`** — the check needs the ILP computed; the v0.5
   test runs with `--shared-cost`, matching the v0.4 suite.
7. **Installed `apo` could not find `data/`** (see above) —
   `_project_root()` falls back to the working directory.

## What I could NOT do (honest limits, v0.5)

- **No real AD or cloud testing.** Same as v0.4: no real
  collection has been run through the parsers.
- **No GOAD run yet.** Same as v0.4.
- **No DCSync, delegation, GPO abuse, ADCS, shadow credentials.**
  Same as v0.4.
- **100k-edge graphs still unmeasured.** The 10k-node numbers are
  measured; 100k-edge is not claimed.
- **The v0.4 "no adjacency index" item is now DONE** (this build).

---

# Attack-Path Optimiser — v0.4 build report

Date: 2026-12-10. Status: v0.4 complete, all tests passing (108).
Nothing published to GitHub; no accounts touched; synthetic lab data
only — no real targets scanned.

## Why v0.4 exists: 99%, no gaps left, and usable

The user ordered: reach 99% — 100% is not required, but the 5%
gap is where a competitor slips in — and the tool must be USABLE:
installation, commands, and a complete detailed `--help` for
everything. v0.4 does both: the Monte Carlo estimator moves from a
95% to a 99% confidence interval, the last disclosed "unknown" (the
ILP greedy-fallback gap) becomes a measured number, and the tool
grows a complete help tree, an HTML report, installation docs, and
measured performance at 10,000 nodes.

## What was built (v0.4)

- **99% CI** (`apo/reachability.py`): `CONFIDENCE_LEVEL = 0.99`,
  `ALPHA = 0.01`; the Bonferroni split for adaptive stopping is
  unchanged (alpha is divided by the number of checkpoints). The
  adaptive stopping width stays ≤ 0.02 — at 99% that needs
  **64,000 samples** (was 32,000 at 95%). `analyze_reachability`
  returns version `"0.4.0"` and `confidence_level`.
- **Measured ILP gap** (`apo/ilp.py`): new `_packing_lower_bound()`
  — a set of witness paths no single action can cover twice, i.e. a
  feasible solution of the dual of the LP relaxation, computed with
  BFS only (no solver needed — exactly what the fallback path
  needs). Wired into `shared_cost_fixset` (new `force_greedy`
  parameter for deterministic testing) and
  `greedy_connection_shared_cost`. The returned dict always carries
  `lower_bound` and `optimality_gap_pct` as numbers: the ILP path
  reports gap 0.0 via MIP gap; the fallback path reports the
  measured gap vs the packing bound. No "unknown" gap remains
  anywhere in the code except the #P-completeness statements.
- **Complete help system** (`apo/cli.py`, rewritten): top-level
  `--help` lists every subcommand with a one-line description plus
  an EXAMPLES block; `analyze --help` and `benchmark --help`
  document every flag with defaults and an example command with
  expected output; `--version` reports `apo 0.4.0`. `main.py`
  docstring rewritten for v0.4.
- **HTML report** (`apo/report.py`): new `write_html_report()` —
  self-contained HTML, inline CSS, no external assets; sections
  for graph, connection, most-likely paths, choke points, fix set,
  reachability (per-target table with estimate / 99% CI / exact /
  bounds / gap / error), shared-cost with the measured lower bound
  and gap, the BloodHound-only baseline, and a limits footer. All
  user-derived strings are HTML-escaped. `--html` flag on
  `analyze`.
- **Performance harness** (`apo/perf.py`, `scripts/bench_large.py`):
  `generate_large_graph()` builds a ~10,000-node synthetic estate
  (fixed seed 20261210; planted backbone so the 5 owned users
  reach both crown jewels) and `measure_large_graph()` times each
  core step with per-step timeouts — a step that does not finish
  is reported as "did not complete in Ns", never faked.
- **README.md** — full rewrite: features, installation (clone,
  Python 3.8+, no pip packages for core, optional SciPy, verify),
  quickstart, full command reference with a flag table, outputs,
  results, measured performance, layout, tests, demo video, limits,
  version history.
- **Demo video** (`demo/`) — new real recording
  `kev-prioritizer-v04-demo.mp4` (1280×720, 25s): `--help`, then
  an `analyze` run showing the 99% CI and the fix set. The
  asciinema cast sits alongside it; `demo/render_cast.py` (pyte +
  Pillow + ffmpeg) re-renders it. Frames verified by eye.
- `tests/` — 108 tests, all passing (90 original + 9 CLI + 5
  ILP/packing + 4 perf): the 99% CI (coverage 200/200; adaptive
  stopping at 64,000 samples), the packing bound (hand-computed
  bounds; the reported gap is always a number), the `--help` text,
  the HTML report, the perf harness at small scale, and the 3-lab
  ground-truth benchmark.

## Measured numbers (all three labs, v0.4)

Run: `python3 main.py benchmark --shared-cost` — 3/3 labs pass.

| Target | Connection | Estimate (99% CI) | N | Exact | Bounds | Gap proxy−est | Error |
|---|---|---|---|---|---|---|---|
| lab-01 Domain Admins | 1.7000 | 1.0000 [0.9925, 1.0000] | 64000 | 1.0 | [1.0000, 1.0000] | 0.7000 | 0.0000 |
| lab-01 cloud-admin | 1.0000 | 1.0000 [0.9925, 1.0000] | 64000 | 1.0 | [1.0000, 1.0000] | 0.0000 | 0.0000 |
| lab-02 Domain Admins | 1.7000 | 1.0000 [0.9925, 1.0000] | 64000 | 1.0 | [1.0000, 1.0000] | 0.7000 | 0.0000 |
| lab-02 cloud-admin | 1.0000 | 1.0000 [0.9925, 1.0000] | 64000 | 1.0 | [1.0000, 1.0000] | 0.0000 | 0.0000 |
| lab-02 cluster-admin | 1.5000 | 1.0000 [0.9925, 1.0000] | 64000 | 1.0 | [1.0000, 1.0000] | 0.5000 | 0.0000 |
| lab-03 DB01 | 1.4025 | 0.9068 [0.8992, 0.9143] | 64000 | 0.9070 | [0.9070, 0.9102] | 0.4958 | 0.0002 |

CI coverage (diamond graph, 200 seeded runs, 99% CI): **200/200**
contained the exact value — the Hoeffding bound is conservative
and over-covers (expected ≈198/200). Lab-03's estimate moved from
0.9069 (v0.3, 95%) to 0.9068 (v0.4, 99%) because the seed is the
same but the sample count doubled; the error vs exact is 0.0002.

## ILP gap, measured (v0.4)

| Lab | Exact ILP cost | Exact gap | Greedy cost | Packing bound | Greedy gap |
|---|---|---|---|---|---|
| lab-01 | 4 | 0.0% | 4 | 3.0 | 33.3% |
| lab-02 | 6 | 0.0% | 6 | 6.0 | 0.0% |
| lab-03 | 4 | 0.0% | 4 | 4.0 | 0.0% |

The exact ILP proves optimality on all three labs (gap 0.0%).
The greedy fallback's gap is now a number on every run — but read
it honestly: the packing bound can be loose. On lab-01 the greedy
set costs 4 (in fact optimal) while the bound only proves ≥3, so
the reported 33.3% is an **upper bound** on the true gap, not the
true gap. On lab-02 and lab-03 the bound is tight (6 and 4), so
the reported 0.0% proves the greedy set optimal there. Hand
verification in the tests: shared-CVE graph bound 2 = optimum 2;
hand graph bound 2 ≤ optimum 3; the bound never exceeds the ILP
optimum.

## Performance at scale (measured 2026-12-10)

Synthetic estate: **10,000 nodes, 15,537 edges** (8,000 users,
1,500 computers, 400 groups, 50 servers, 20 cloud roles, 28
service accounts), generated in 0.1s. Run:
`python3 scripts/bench_large.py --timeout 600`. Total harness
time: 73.1s. Full numbers in `output/perf-10k.json`.

| Step | Time | Result |
|---|---|---|
| Connection score (one max-flow) | **58.1s** | score 6.55 |
| Choke ranking (one max-flow per edge) | **~902,777s projected** (≈10.4 days) | impractical — see below |
| Monte Carlo 99%, one target | **8.3s** | 64,000 samples, estimate 1.0, width 0.0150 |
| Shared-cost ILP (SciPy/HiGHS) | **6.7s** | cost 5, 8 iterations, proven optimal, gap 0.0% |
| Exact factoring | **0.012s** | refuses: 5,853 probabilistic edges > cap 24 |

The bottleneck is the max-flow: `Graph.successors()` is a linear
scan over all edges, so BFS and Edmonds-Karp are O(V×E). The
choke ranking needs one max-flow per edge, so at 10,000 nodes it
is impractical — the projection is an estimate from the measured
single-flow time, labelled as such, not a measurement of the full
run. The fix is an adjacency index, planned for v0.5. (Calibration
at 2,000 nodes: connection score 7.3s, BFS 0.011s.)

## Bugs found and fixed during the build

1. **`%(version)s` is not substituted in argparse descriptions.**
   Only `%(prog)s` is. The top-level help printed a literal
   `%(version)s`; fixed with an f-string.
2. **Perf generator hardcoded sample counts** (150 instance
   profiles, 50 leaked credentials, 10 Domain-Admin groups) that
   exceeded small populations in the tests. Fixed with
   `min(count, population)`.
3. **Two stale test assertions** (a wrong assertion string in the
   CLI tests; a stale `"0.3.0"` version assertion in the
   reachability tests) — updated to the v0.4 behaviour, not
   weakened.
4. **A stale "v0.3 reachability" label** in the benchmark printer
   — now reads "v0.4 reachability (99% CI, gap measured)".

## What I could NOT do (honest limits)

- **No adjacency index yet.** The connection score takes 58s at
  10,000 nodes and the full choke ranking is impractical there.
  The fix (adjacency index) is a v0.5 item; the numbers are
  reported honestly, not hidden.
- **No real AD or cloud testing.** The parsers handle the
  SharpHound shape as documented, but no real collection has been
  run through them. Real collections have quirks this prototype
  has not met.
- **No GOAD run yet.** The benchmark plan calls for a real GOAD lab
  import; v0.4 uses the synthetic mini-labs only.
- **No DCSync, delegation, GPO abuse, ADCS, shadow credentials.**
  The edge catalogue is a starter set.
- **The estimate is not the truth.** A 99% CI means the exact
  value sits outside the interval on about 1% of runs by
  construction; the exact value is only computed on graphs with
  at most 24 probabilistic edges. The bounds are rigorous but can
  be loose. The packing lower bound can be loose too (lab-01:
  33.3% reported gap on an in-fact optimal greedy set).
- **Priors are judgements.** Kerberoast 0.5, session 0.7 and the
  other priors are documented guesses; EPSS is global, not
  environment-specific; path probabilities assume independence.
- **K8s/CI-CD data is hand-written JSON.** No real cluster or
  workflow has been ingested.
- **No CI.** Terminal + JSON + HTML only; tests run locally.

## Roadmap (toward a credible v1)

1. **v0.5: adjacency index** — O(1) successor lookup; re-measure
   the 10k-node timings; full choke ranking at scale.
2. Real GOAD lab import + published numbers; side-by-side with
   BloodHound on the same lab.
3. Full BloodHound edge catalogue (DCSync, delegation, ADCS
   ESC1–8, shadow credentials, ReadLAPSPassword).
4. Node-removal fixes via node splitting; fix dependencies.
5. Methodology write-up + live demo video of the GOAD run.

Full roadmap and limits: ARCHITECTURE.md §7–8.

---

# Attack-Path Optimiser — v0.3 build report

Date: 2026-12-10. Status: v0.3 complete, all tests passing (90).
Nothing published to GitHub; no accounts touched; synthetic lab data
only — no real targets scanned.

## Why v0.3 exists: the gap was unknown

v0.2 ended with one disclosed unknown: the connection score is a
max-flow proxy, and the gap between it and the true s-t
reachability probability was "unknown". The user ordered that gap
fixed first, anyhow, right now. v0.3 does it — not by computing the
exact probability (that is #P-complete in general and nobody can do
it in polynomial time), but by replacing the unknown with a
measurement: a Monte Carlo estimate with a 95% CI, the exact value
on small graphs, and rigorous bounds that provably contain the
truth.

## What was built (v0.3)

- `apo/reachability.py` (new) — the gap-closure module:
  * **Monte Carlo estimator** with a 95% Hoeffding CI,
    Bonferroni-corrected for adaptive stopping across 7
    checkpoints; stops when the full interval width is at most
    0.02 (or the 100,000-sample cap is hit). Fixed seed
    (20261210): the same numbers every run.
  * **Exact enumerator** — factoring (deletion-contraction) with
    memoisation, attempted when there are at most 24 probabilistic
    edges. Branching only happens on probabilistic edges, so all
    three labs (8, 13, 5) are far inside the cap.
  * **Rigorous bounds** — lower bound from edge-disjoint
    most-likely paths (independent events), upper bound from the
    min-cut in −log(1−p) capacities (every s-t cut must have an
    edge present).
  * **Per-target analysis** — connection score, estimate with CI,
    exact value when computable, bounds, and the measured gap
    between the proxy and the estimate (a number, with the unit
    caveat: route-capacity vs probability).
- `apo/cli.py` — `analyze` now reports a `reachability` section
  per crown jewel; new `--mc-width` / `--mc-cap` / `--mc-seed`
  flags; `benchmark` checks the measurement itself (exact inside
  the CI, bounds containing the exact value, estimate close to
  exact, exact matching ground truth); version 0.3.0.
- `apo/report.py` — terminal reachability section.
- `apo/connection.py` — docstring updated: the proxy is unchanged,
  the unknown around it is gone (points to reachability.py).
- `lab/*/ground-truth.json` — exact reachability values pinned
  per target (lab-01: 1.0 / 1.0; lab-02: 1.0 / 1.0 / 1.0; lab-03:
  0.9069747686828551).
- `tests/test_reachability.py` — 19 new tests (90 total, all
  passing): hand-computed exact values (single, parallel, series,
  diamond, deterministic, disconnected, mixed, irrelevant edge),
  MC accuracy vs exact, a 200-run CI-coverage check (≥90%
  required), bounds containing the exact value, determinism,
  exact-not-computable case, and lab integration.

## Measured numbers (all three labs)

Run: `python3 main.py benchmark --shared-cost` — 3/3 labs pass.

| Target | Connection | Estimate (95% CI) | N | Exact | Bounds | Gap proxy−est | Error |
|---|---|---|---|---|---|---|---|
| lab-01 Domain Admins | 1.7000 | 1.0000 [0.9906, 1.0000] | 32000 | 1.0 | [1.0000, 1.0000] | 0.7000 | 0.0000 |
| lab-01 cloud-admin | 1.0000 | 1.0000 [0.9906, 1.0000] | 32000 | 1.0 | [1.0000, 1.0000] | 0.0000 | 0.0000 |
| lab-02 Domain Admins | 1.7000 | 1.0000 [0.9906, 1.0000] | 32000 | 1.0 | [1.0000, 1.0000] | 0.7000 | 0.0000 |
| lab-02 cloud-admin | 1.0000 | 1.0000 [0.9906, 1.0000] | 32000 | 1.0 | [1.0000, 1.0000] | 0.0000 | 0.0000 |
| lab-02 cluster-admin | 1.5000 | 1.0000 [0.9906, 1.0000] | 32000 | 1.0 | [1.0000, 1.0000] | 0.5000 | 0.0000 |
| lab-03 DB01 | 1.4025 | 0.9069 [0.8975, 0.9163] | 32000 | 0.9070 | [0.9070, 0.9102] | 0.4957 | 0.0001 |

Why lab-01/02 are exact 1.0: a deterministic (all p = 1.0) path
exists to each crown jewel — the phished-credentials start plus
AD edges that the model treats as deterministic. That is the
model speaking, not a bug: the interesting probability lives in
lab-03, where every route runs through probabilistic edges and
the estimate (0.9069) lands 0.0001 from the exact value
(0.9070), inside bounds [0.9070, 0.9102] that are only 0.0032
wide. The gap column is the proxy minus the estimate: the
connection score counts parallel route-capacity (it can exceed
1), the estimate is a probability (it cannot) — the gap is a
scale difference, and the estimation error is the number that
says how close the estimate is to the truth.

## Bugs found and fixed during the build

1. **Bounds used the wrong probability source.** The lower bound
   first took path probabilities from `most_likely_paths`, which
   scores edges with `edge_probability()` — a different source of
   truth than an explicit prob_list handed in by a caller. On the
   single-edge test it returned a lower bound of 1.0 for a 0.5
   edge. Fixed: path probabilities are recomputed from the same
   prob_list the estimator and the exact value use.
2. **Factoring collapsed parallel edges.** The state was a
   frozenset of (src, dst, p) tuples, so two parallel 0.5 edges
   became one and the exact value came out 0.5 instead of 0.75.
   Fixed: edges carry an index in the factoring state, so parallel
   edges stay distinct; contraction combines them correctly
   (p = 1 − prod(1 − p_i)).
3. **The gap column needed a unit label.** The first draft reported
   the proxy-minus-estimate gap without saying the units differ.
   It now carries the caveat in the output and the docs.

## What I could NOT do (honest limits)

- **No real AD or cloud testing.** The parsers handle the
  SharpHound shape as documented, but no real collection has been
  run through them. Real collections have quirks this prototype
  has not met.
- **No GOAD run yet.** The benchmark plan calls for a real GOAD lab
  import; v0.3 uses the synthetic mini-labs only.
- **No DCSync, delegation, GPO abuse, ADCS, shadow credentials.**
  The edge catalogue is a starter set.
- **No performance data at scale.** The choke ranking costs one
  max-flow per edge (O(E) flows) and the ILP iteration count is
  data-dependent; both are unmeasured on large graphs. Monte Carlo
  on a very large graph costs up to 100,000 samples per crown
  jewel (each sample is a BFS); that cost is also unmeasured.
- **The estimate is not the truth.** A 95% CI means the exact
  value sits outside the interval on about 5% of runs by
  construction; the exact value is only computed on graphs with
  at most 24 probabilistic edges. The bounds are rigorous but can
  be loose.
- **Priors are judgements.** Kerberoast 0.5, session 0.7 and the
  other priors are documented guesses; EPSS is global, not
  environment-specific; path probabilities assume independence.
- **K8s/CI-CD data is hand-written JSON.** No real cluster or
  workflow has been ingested.
- **No CI, no demo video, no HTML report.** Terminal + JSON only.

## Roadmap (toward a credible v1)

1. Real GOAD lab import + published numbers; side-by-side with
   BloodHound on the same lab.
2. Full BloodHound edge catalogue (DCSync, delegation, ADCS
   ESC1–8, shadow credentials, ReadLAPSPassword).
3. Node-removal fixes via node splitting; fix dependencies.
4. Performance numbers on 10k-node / 100k-edge graphs; cheaper
   choke ranking if O(E) flows prove too slow.
5. Methodology write-up + live demo video of the GOAD run.

Full roadmap and limits: ARCHITECTURE.md §7–8.

---

## Why v0.2 exists: the v0.1 core was refuted

v0.1 counted enumerated simple paths and ranked choke points by path
count. New research — Zhang, Ward & Nguyen, "Rethinking Attack Path
Management", IEEE CSF 2025 — refutes that core: counting simple paths
is #P-complete, and shortest-path-only tools omit up to 79.71% of
paths. v0.2 rebuilds the optimiser on the correct foundation
(connection-based metric) instead of polishing the wrong one. The
v0.1 code is kept as a labelled baseline; all 40 v0.1 tests still
pass unchanged.

## What was built (v0.2)

- `apo/probability.py` — per-edge traversal probability (EPSS for
  exploits; KEV 0.5 / MSF 0.1 fallbacks; documented priors for
  steps that can fail), path probability, most-likely paths by
  best-first search (no enumeration), KEV due-date urgency.
- `apo/connection.py` — connection score (max-flow with probability
  capacities), per-edge connection drops (one max-flow per edge),
  sparsest-choke ranking (drop per unit cost), the v0.2 fix set
  (exact min-cut, verified by flow == 0), greedy-by-connection
  baseline with its gap reported.
- `apo/ilp.py` — shared-cost fix sets by constraint generation:
  `patch:<CVE>` / `disable:<principal>` / `edge:<key>` actions,
  shortest-path separation oracle, SciPy/HiGHS ILP when available
  (optional dependency), greedy fallback labelled NOT PROVEN OPTIMAL.
- `apo/k8s.py` — Kubernetes + CI/CD parser (service accounts, RBAC,
  IRSA, GitOps, compromised GitHub Actions, OIDC). A GHA_RUN edge
  exists only when the workflow runs a compromised action.
- `apo/graph.py` / `apo/ingest.py` — 11 new edge kinds, per-edge cost
  overrides in BloodHound input files, KEV due dates on exploit
  edges, K8s wiring into the unification.
- `apo/cli.py` — `analyze` now reports the v0.2 connection section
  first (v0.1 enumeration is a labelled baseline); new `benchmark`
  command; `--k8s` and `--shared-cost` flags.
- `lab/` — the public ground-truth benchmark seed: lab-01 (existing),
  lab-02 (K8s/CI-CD layer), lab-03 (decoy + shared-cost), each with
  config, scenario doc and pinned `ground-truth.json`.
- `tests/` — 71 tests, all passing (40 v0.1 untouched + 31 new).

## Evaluation: v0.2 vs v0.1 on the v0.1 lab

Run: `python3 main.py analyze --ad samples/bloodhound --cloud
samples/cloud/aws-iam.json --nessus samples/lab-nessus.csv --data
data --config lab/config.json --shared-cost`

| Metric | v0.1 (path counting) | v0.2 (connection) |
|---|---|---|
| Attack paths found | 19 (baseline: 1) | 19 enumerated as baseline; headline is connection 2.5 |
| Shortest path | 4 steps | 4 steps; most-likely path is 8 steps (p = 1.0) |
| Cheapest fix set | cost 4 (3 fixes) | cost 4 (same 3 edges) — the cut was already right |
| Verification | re-enumerate paths (0 remain) | max-flow 2.5 → 0.0 (polynomial, no enumeration) |
| Choke ranking | by path count (12, 12, 10…) | by connection drop (1.0, 1.0, 1.0…; sparsest: 1.0/cost) |
| Baseline fix leaves open | 14 of 19 paths | 14 of 19 paths; connection 2.2 of 2.5 (removes only 0.3) |
| Greedy gap | 0% on this lab | 0% (greedy-by-connection also 4) |
| Shared-cost fix set | not implemented | cost 4 (ILP, proven optimal, MIP gap 0.0) — finds an alternative optimum: disable `dev-backup` + remove a.smith from Domain Admins |

The honest headline: **on this lab the fix set did not change**.
The v0.1 min-cut was already the right answer for the edge-cost
model. What changed is the *metric* (connection instead of path
counting), the *verification* (flow instead of enumeration), the
*ranking* (likelihood instead of length), and the *model*
(shared costs, K8s/CI-CD). The value of v0.2 is not a different
answer on a 27-node lab — it is an answer that still works when the
lab has 10,000 nodes and the path count is uncountable.

## Benchmark results (3/3 labs pass)

Run: `python3 main.py benchmark --shared-cost`

| Lab | Paths | Connection | Fix cost | Shared cost | Most-likely vs shortest |
|---|---|---|---|---|---|
| lab-01-corp | 19 | 2.5 → 0 | 4 | 4 (ILP) | p=1.0, 8 steps vs 4 steps |
| lab-02-k8s-cicd | 40 | 3.1 → 0 | 6 | 6 (ILP) | p=1.0, 7 steps vs 3 steps (CI/CD, no CVE) |
| lab-03-decoy | 3 | 1.4 → 0 | 6 | 4 (ILP) | p=0.69461, 3 steps vs 1 step (p=0.00255) |

Lab-02 proves the K8s/CI-CD layer matters: a compromised GitHub
Action gives a 3-step path to cloud-admin with no vulnerability at
all, and the estate grows from 19 to 40 paths. Lab-03 proves the two
v0.2 claims that v0.1 could not even state: the shortest path is the
*least* likely path, and one patch beats two edge fixes.

## Bugs found and fixed during the build

1. **SciPy `milp` bounds API.** `bounds=[(0, 1)] * n` is rejected by
   SciPy 1.11 (`bounds` must be a `Bounds` instance). Fixed with
   `Bounds(lb=zeros, ub=ones)`. The first lab-03 run silently fell
   back to greedy and labelled the result NOT PROVEN OPTIMAL — the
   fallback worked as designed, but the ILP is the intended path.
2. **Most-likely tie-break.** Paths with equal probability were
   ordered by heap insertion order (arbitrary). Ties are now broken
   by fewer steps, documented as a tie-break, not a probability.
3. **Probability display precision.** EPSS 0.99999 printed as
   1.0000 at four decimals, hiding the difference from 1.0.
   Probabilities now print at six significant digits.
4. **Omission metric on labs with no baseline.** Lab-03 has no owned
   users, so the BloodHound baseline has no starting position and
   the omission formula gave a misleading 100%. It now reports
   "not applicable" instead of a number.
5. **A number I almost wrote down wrong.** The draft claimed the
   baseline fix leaves the connection at 1.7 of 2.5; the measured
   value is 2.2 of 2.5. Every number in this report was computed by
   running the tool, not estimated.

## What I could NOT do (honest limits)

- **No real AD or cloud testing.** The parsers handle the
  SharpHound shape as documented, but no real collection has been
  run through them. Real collections have quirks this prototype
  has not met.
- **No GOAD run yet.** The benchmark plan calls for a real GOAD lab
  import; v0.2 uses the synthetic mini-labs only.
- **No DCSync, delegation, GPO abuse, ADCS, shadow credentials.**
  The edge catalogue is a starter set.
- **No performance data at scale.** The choke ranking costs one
  max-flow per edge (O(E) flows) and the ILP iteration count is
  data-dependent; both are unmeasured on large graphs.
- **The connection score is a proxy.** Max-flow with probability
  capacities is not the true s-t reachability probability (that is
  #P-complete). The gap is unknown. *(v0.2 limit, as written at the
  time — closed by v0.3; see the v0.3 section above.)*
- **Priors are judgements.** Kerberoast 0.5, session 0.7 and the
  other priors are documented guesses; EPSS is global, not
  environment-specific; path probabilities assume independence.
- **K8s/CI-CD data is hand-written JSON.** No real cluster or
  workflow has been ingested.
- **No CI, no demo video, no HTML report.** Terminal + JSON only.

## Roadmap (toward a credible v1)

1. Real GOAD lab import + published numbers; side-by-side with
   BloodHound on the same lab.
2. Full BloodHound edge catalogue (DCSync, delegation, ADCS
   ESC1–8, shadow credentials, ReadLAPSPassword).
3. Node-removal fixes via node splitting; fix dependencies.
4. Performance numbers on 10k-node / 100k-edge graphs; cheaper
   choke ranking if O(E) flows prove too slow.
5. Methodology write-up + live demo video of the GOAD run.

Full roadmap and limits: ARCHITECTURE.md §7–8.
