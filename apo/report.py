"""Reporting: terminal output, JSON export, and HTML report of an
analysis run."""

from __future__ import annotations

import html
import json


def _ensure_parent(path: str) -> None:
    """Create the parent directory of an output path, if needed.

    A custom --json/--html path in a directory that does not exist
    yet used to crash with FileNotFoundError; the tool creates it.
    """
    from pathlib import Path
    parent = Path(path).parent
    if str(parent):
        parent.mkdir(parents=True, exist_ok=True)

def print_report(report: dict) -> None:
    print("=" * 78)
    print("ATTACK-PATH OPTIMISER  v0.5  —  connection-based analysis, measured reachability")
    print("=" * 78)
    stats = report["graph_stats"]
    print(f"\nUnified graph: {stats['nodes']} nodes, {stats['edges']} edges "
          f"({stats['traversable_edges']} traversable)")
    print(f"Inputs: {report['context']['findings']} Nessus findings, "
          f"{report['context']['exploit_edges']} exploit edges created, "
          f"{report['context']['provenance_edges']} HAS_VULN provenance edges, "
          f"{report['context']['ignored_findings']} findings ignored "
          f"(no CVE or unknown host)")
    if report["context"].get("k8s_stats"):
        ks = report["context"]["k8s_stats"]
        print(f"K8s/CI-CD: {ks['nodes']} nodes, {ks['traversable_edges']} traversable edges")
    print(f"KEV catalog: {report['context']['kev_size']} entries; "
          f"Metasploit map: {report['context']['msf_size']} CVEs; "
          f"kerberoastable accounts: {', '.join(report['context']['kerberoastable']) or 'none'}")
    print(f"Starts: {', '.join(report['starts'])}")
    print(f"Crown jewels: {', '.join(report['targets'])}")

    # --- v0.2 headline: connection-based analysis ----------------------
    conn = report["connection"]
    print("\n--- Connection (v0.2 headline, no path enumeration) ---")
    print(f"  Connection score: {conn['score']:.4f}  ({conn['unit']})")
    if conn["shortest_path_only_omission_pct"] is None:
        print("  Shortest-path-only omission: not applicable (no AD baseline — "
              "this lab has no owned users to start from)")
    else:
        print(f"  Shortest-path-only analysis omits "
              f"{conn['shortest_path_only_omission_pct']:.1f}% of the unified path set "
              f"(CSF 2025 reports up to 79.71% on real graphs)")
    print("\n  Most-likely paths (probability, not fewest steps):")
    for i, item in enumerate(conn["most_likely_paths"], 1):
        urg = item["kev_urgency"]
        print(f"    #{i}  probability={item['probability']:.6g}  ({item['steps']} steps)  ->  "
              f"{item['path'][-1]['dst']}"
              + (f"  [KEV due {urg['earliest_due']}; overdue: {', '.join(urg['overdue'])}]"
                 if urg["earliest_due"] else ""))
    if not conn["most_likely_complete"]:
        print("    (most-likely list is truncated: the expansion budget bound.)")

    print("\n  Choke points by CONNECTION carried (not by path count):")
    for row in conn["choke_by_connection"][:8]:
        print(f"    drop {row['drop']:.3f}  cost {row['cost'] if row['cost'] is not None else 'inf':>3}  "
              f"{row['src']} --[{row['kind']}]--> {row['dst']}")
    print("\n  Sparsest choke (most connection removed per unit cost):")
    for row in conn["sparsest_choke"][:5]:
        print(f"    {row['drop_per_cost']:.3f} per cost  "
              f"{row['src']} --[{row['kind']}]--> {row['dst']}  (cost {row['cost']})")

    fix = conn["fixset"]
    print("\n--- Cheapest fix set (v0.2: EXACT min-cut, verified by flow) ---")
    if not fix.get("severable", True):
        print(f"  No finite fix set: {fix.get('unseverable_reason')}")
        print("  At least one attack path can only be severed by removing "
              "a structural (unfixable) edge — the connection cannot be "
              "cut by fixing anything.")
    else:
        print(f"  Total fix cost: {fix['cost']}  |  connection {fix['score_before']:.4f} -> "
              f"{fix['score_after']:.4f}  ({'SEVERED' if fix['severed'] else 'STILL CONNECTED'})")
        print(f"  Cost per unit of connection severed: "
              f"{_fmt(fix['cost_per_connection'], 2)}")
        for edge in fix["edges"]:
            print(f"    - [{edge['kind']}] {edge['src']} -> {edge['dst']}  (cost {edge['cost']})")
            print(f"        Fix: {edge['fix']}")
    print(f"  Optimality: {fix['optimality']}")

    gc = conn["greedy_connection"]
    print("\n--- Greedy-by-connection baseline ---")
    if not gc.get("severable", True):
        print(f"  No finite fix set: {gc.get('unseverable_reason')}")
    else:
        print(f"  Total fix cost: {gc['cost']} (optimal is {fix['cost']}; gap "
              f"{_fmt(gc['gap_pct'], 0)}%)")
    print(f"  Optimality: {gc['optimality']}")

    # --- v0.3: reachability — the gap is now a measured number --------
    reach = report["reachability"]
    print("\n--- Reachability (estimate + 99% CI + bounds + exact) ---")
    print(f"  Method: {reach['method']}")
    for t in reach["per_target"]:
        print(f"\n  {t['target']}:")
        print(f"    Connection score (proxy): {t['connection_score']:.4f}")
        print(f"    Estimated reachability: {t['estimate']:.4f}  "
              f"99% CI [{t['ci_low']:.4f}, {t['ci_high']:.4f}]  "
              f"(N={t['samples']}, seed {t['seed']})")
        if t["exact"] is not None:
            print(f"    Exact probability: {t['exact']:.4f}  "
                  f"(factoring, {t['exact_calls']} calls)  "
                  f"estimation error: {t['estimation_error_vs_exact']:.4f}  "
                  f"exact inside CI: {'yes' if t['exact_inside_ci'] else 'NO'}")
        else:
            print(f"    Exact probability: not computable — {t['exact_reason']}")
        print(f"    Bounds: [{t['lower_bound']:.4f}, {t['upper_bound']:.4f}]  "
              f"(width {t['bounds_width']:.4f})  "
              f"bounds contain exact: {'yes' if t['bounds_contain_exact'] else 'NO'}")
        print(f"    Measured gap (proxy minus estimate): {t['gap_proxy_vs_estimate']:.4f}  "
              f"(units differ: route-capacity vs probability — see method note)")

    if report.get("shared_cost"):
        sc = report["shared_cost"]
        print("\n--- Shared-cost fix set (one fix, several edges) ---")
        if not sc.get("severable", True):
            print(f"  No finite fix set: {sc.get('unseverable_reason')}")
        else:
            print(f"  Solver: {sc['solver']}  |  cost: {sc['cost']}  |  "
                  f"path constraints generated: {sc['generated_path_constraints']}  |  "
                  f"proven optimal: {sc['proven_optimal']}  |  severed: {sc['severed']}")
            for action in sc["actions"]:
                print(f"    - {action['id']}  (cost {action['cost']})  {action['description']}")
        print(f"  Optimality: {sc['optimality']}")

    # --- v0.1 baseline (path-counting; kept for comparison, not proof) --
    print("\n--- v0.1 baseline (path-counting — refuted metric, kept for comparison) ---")
    print(f"  Attack paths enumerated: {len(report['paths'])} "
          f"(shortest: {_fmt_steps(report['shortest_len'])})")
    print(f"  Choke points by path count (top):")
    for row in report["choke_points"][:5]:
        print(f"    {row['paths']:>2} paths   cost {row['cost'] if row['cost'] is not None else 'inf':>3}   "
              f"{row['src']} --[{row['kind']}]--> {row['dst']}")

    print("\n--- v0.1 exact min-cut (same cut as v0.2 on this graph) ---")
    if not report["min_cut"].get("severable", True):
        print(f"  No finite fix set: {report['min_cut'].get('unseverable_reason')}")
    else:
        print(f"  Total fix cost: {report['min_cut']['cost']}")
    print(f"  Verification: after applying the fix set, "
          f"{report['min_cut']['verification']['paths_remaining']} paths remain "
          f"({'SEVERED' if report['min_cut']['verification']['severed'] else 'STILL OPEN'})")

    print("\n--- BloodHound-only baseline (AD edges, owned user as start) ---")
    b = report["baseline"]
    print(f"  Paths found: {len(b['paths'])} (unified graph finds {len(report['paths'])})")
    print(f"  Shortest path: {_fmt_steps(b['shortest_len'])} "
          f"(unified shortest: {_fmt_steps(report['shortest_len'])})")
    if not b["min_cut"].get("severable", True):
        print(f"  Baseline cheapest fix: no finite fix set — "
              f"{b['min_cut'].get('unseverable_reason')}")
    else:
        print(f"  Baseline cheapest fix cost: {b['min_cut']['cost']}")
    for edge in b["min_cut"]["edges"]:
        print(f"    - [{edge['kind']}] {edge['src']} -> {edge['dst']}  (cost {edge['cost']})")
    print(f"  After applying the BASELINE fix set to the UNIFIED graph, "
          f"{b['unified_paths_after_baseline_fix']} of {len(report['paths'])} paths "
          f"are still open — the baseline fix leaves the estate exposed.")

    print(f"\n--- Boundary crossings ---")
    print(f"  Paths using at least one non-AD edge (vuln or cloud): "
          f"{report['cross_boundary_count']} of {len(report['paths'])}")
    print(f"  Paths using at least one cloud edge: {report['cloud_crossing_count']} of {len(report['paths'])}")
    print("\n" + "=" * 78)


def write_benchmark_html(bench: dict, path: str) -> None:
    """Write a self-contained styled HTML report of a benchmark run (v0.5).

    Same numbers as the terminal report and the JSON export — one
    benchmark, three presentations. Everything user-derived is HTML
    escaped.
    """
    import datetime

    rows = []
    rows.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
                f"<title>Attack-Path Optimiser {_esc(bench['version'])} — benchmark report</title>\n"
                f"<style>{_HTML_CSS}</style>\n</head>\n<body>\n")
    rows.append(f"<h1>Attack-Path Optimiser {_esc(bench['version'])} — benchmark report</h1>\n")
    rows.append(f"<p class=\"muted\">Generated "
                f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · "
                f"{bench['passed']}/{bench['total']} labs pass</p>\n")
    for r in bench["labs"]:
        status = "PASS" if r["passed"] else "FAIL"
        rows.append(f"<h2>[{status}] {_esc(r['lab'])}</h2>\n")
        rows.append(f"<p>{r['nodes']} nodes, {r['traversable_edges']} traversable edges · "
                    f"v0.1 paths enumerated: {r['paths_enumerated_v01']} "
                    f"(baseline shortest-path-only: {r['baseline_paths']}) · "
                    f"connection score: {r['connection_score']:.4f} · "
                    f"fix cost: {r['connection_fix_cost'] if r['connection_fix_cost'] is not None else 'cannot be severed'} · "
                    f"most-likely path: probability "
                    f"{_fmt(r['most_likely_probability'])} "
                    f"({_fmt_steps(r['most_likely_steps'])}; shortest path is "
                    f"{_fmt_steps(r['shortest_len'])})</p>\n")
        rows.append("<h3>Reachability (99% CI, gap measured)</h3>\n"
                    "<table><tr><th>crown jewel</th>"
                    "<th class=\"num\">connection (proxy)</th>"
                    "<th class=\"num\">estimate</th><th class=\"num\">99% CI</th>"
                    "<th class=\"num\">N</th><th class=\"num\">exact</th>"
                    "<th class=\"num\">bounds</th><th class=\"num\">gap proxy−est</th>"
                    "<th class=\"num\">error vs exact</th></tr>\n")
        for target, t in r["reachability"].items():
            rows.append(f"<tr><td>{_esc(target)}</td>"
                        f"<td class=\"num\">{t['connection_score']:.4f}</td>"
                        f"<td class=\"num\">{t['estimate']:.4f}</td>"
                        f"<td class=\"num\">[{t['ci_low']:.4f}, {t['ci_high']:.4f}]</td>"
                        f"<td class=\"num\">{t['samples']}</td>"
                        f"<td class=\"num\">{_fmt(t['exact'])}</td>"
                        f"<td class=\"num\">[{t['lower_bound']:.4f}, {t['upper_bound']:.4f}]</td>"
                        f"<td class=\"num\">{t['gap_proxy_vs_estimate']:.4f}</td>"
                        f"<td class=\"num\">{_fmt(t['estimation_error_vs_exact'])}</td></tr>\n")
        rows.append("</table>\n")
        rows.append("<h3>Checks</h3>\n<table><tr><th>check</th><th>result</th></tr>\n")
        for name, ok in r["checks"].items():
            rows.append(f"<tr><td>{_esc(name)}</td>"
                        f"<td>{'ok' if ok else 'FAIL'}</td></tr>\n")
        rows.append("</table>\n")
    rows.append(f"<p><strong>Benchmark: {bench['passed']}/{bench['total']} labs pass.</strong></p>\n")

    from .glossary import glossary_html

    rows.append(glossary_html())
    rows.append("</body>\n</html>\n")
    _ensure_parent(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(rows))
    print(f"\nHTML report written to {path}")


def _strip_cvss(obj):
    """Remove CVSS from a report before it is written.

    CVSS is never displayed and never decides a priority (ranking is
    KEV/EPSS/connection only), so it must not appear in any report
    output — including the JSON data export. The scanner's raw value
    stays in the in-memory graph; only the written report is cleaned.
    """
    if isinstance(obj, dict):
        return {k: _strip_cvss(v) for k, v in obj.items() if k != "cvss"}
    if isinstance(obj, list):
        return [_strip_cvss(v) for v in obj]
    return obj


def write_json(report: dict, path: str) -> None:
    _ensure_parent(path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(_strip_cvss(report), f, indent=2)
    print(f"\nJSON report written to {path}")


_HTML_CSS = """
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
       max-width: 960px; margin: 2em auto; padding: 0 1em; color: #1a1a1a;
       background: #fff; line-height: 1.45; }
h1 { font-size: 1.6em; border-bottom: 3px solid #1a1a1a; padding-bottom: .3em; }
h2 { font-size: 1.25em; margin-top: 1.6em; border-bottom: 1px solid #ccc;
     padding-bottom: .2em; }
table { border-collapse: collapse; width: 100%; margin: .6em 0; }
th, td { border: 1px solid #ccc; padding: .35em .6em; text-align: left;
         font-size: .92em; }
th { background: #f0f0f0; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
code { background: #f0f0f0; padding: 0 .25em; border-radius: 3px; }
.badge { display: inline-block; padding: .1em .5em; border-radius: 3px;
         font-weight: bold; color: #fff; background: #2e7d32; }
.badge.open { background: #c62828; }
.muted { color: #555; font-size: .92em; }
.severed { color: #2e7d32; font-weight: bold; }
"""


def _esc(value) -> str:
    return html.escape("" if value is None else str(value))


def _fmt(value, places: int = 4) -> str:
    if value is None:
        return "n/a"
    return f"{value:.{places}f}"


def _fmt_steps(n) -> str:
    """A path length for display: "3 steps", or "no path" when None."""
    return f"{n} steps" if n is not None else "no path"


def write_html_report(report: dict, path: str) -> None:
    """Write a self-contained styled HTML report (no external assets).

    Same numbers as the terminal report and the JSON export — one
    analysis, three presentations. Everything user-derived is HTML
    escaped.
    """
    import datetime

    conn = report["connection"]
    reach = report["reachability"]
    stats = report["graph_stats"]
    ctx = report["context"]
    fix = conn["fixset"]
    gc = conn["greedy_connection"]
    rows = []

    rows.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
                f"<title>Attack-Path Optimiser { _esc(report['version']) } — analysis report</title>\n"
                f"<style>{_HTML_CSS}</style>\n</head>\n<body>\n")
    rows.append(f"<h1>Attack-Path Optimiser {_esc(report['version'])} — analysis report</h1>\n")
    rows.append(f"<p class=\"muted\">Generated "
                f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} "
                f"· starts: {', '.join(_esc(s) for s in report['starts'])} · "
                f"crown jewels: {', '.join(_esc(t) for t in report['targets'])}</p>\n")

    rows.append("<h2>Graph</h2>\n")
    rows.append(f"<p>Unified graph: <strong>{stats['nodes']}</strong> nodes, "
                f"<strong>{stats['edges']}</strong> edges "
                f"({stats['traversable_edges']} traversable). "
                f"Inputs: {ctx['findings']} Nessus findings, "
                f"{ctx['exploit_edges']} exploit edges, "
                f"{ctx['provenance_edges']} HAS_VULN provenance edges, "
                f"{ctx['ignored_findings']} findings ignored "
                f"(no CVE or unknown host). "
                f"KEV catalog: {ctx['kev_size']} entries; "
                f"Metasploit map: {ctx['msf_size']} CVEs.</p>\n")
    if ctx.get("k8s_stats"):
        ks = ctx["k8s_stats"]
        rows.append(f"<p>K8s/CI-CD: {ks['nodes']} nodes, "
                    f"{ks['traversable_edges']} traversable edges.</p>\n")

    rows.append("<h2>Connection</h2>\n")
    rows.append(f"<p>Connection score: <strong>{conn['score']:.4f}</strong> "
                f"({_esc(conn['unit'])}). ")
    if conn["shortest_path_only_omission_pct"] is None:
        rows.append("Shortest-path-only omission: not applicable (no AD "
                    "baseline — this lab has no owned users to start "
                    "from).</p>\n")
    else:
        rows.append(f"Shortest-path-only analysis omits "
                    f"{conn['shortest_path_only_omission_pct']:.1f}% of the "
                    f"unified path set (CSF 2025 reports up to 79.71% on "
                    f"real graphs).</p>\n")
    rows.append("<h3>Most-likely paths (probability, not fewest steps)</h3>\n"
                "<table><tr><th>#</th><th class=\"num\">probability</th><th class=\"num\">steps</th>"
                "<th>destination</th><th>KEV urgency</th></tr>\n")
    for i, item in enumerate(conn["most_likely_paths"], 1):
        urg = item["kev_urgency"]
        rows.append(f"<tr><td>{i}</td><td class=\"num\">{item['probability']:.6g}</td>"
                    f"<td class=\"num\">{item['steps']}</td>"
                    f"<td>{_esc(item['path'][-1]['dst'])}</td>"
                    f"<td>{_esc(urg['earliest_due']) if urg['earliest_due'] else '—'}"
                    + (f" (overdue: {_esc(', '.join(urg['overdue']))})"
                       if urg["overdue"] else "") + "</td></tr>\n")
    rows.append("</table>\n")
    if not conn["most_likely_complete"]:
        rows.append("<p class=\"muted\">Most-likely list is truncated: the "
                    "expansion budget bound.</p>\n")

    rows.append("<h3>Choke points by connection carried</h3>\n"
                "<table><tr><th>drop</th><th>cost</th><th>edge</th>"
                "<th>fix</th></tr>\n")
    for row in conn["choke_by_connection"][:8]:
        rows.append(f"<tr><td class=\"num\">{row['drop']:.3f}</td>"
                    f"<td class=\"num\">{_esc(row['cost'])}</td>"
                    f"<td>{_esc(row['src'])} --[{_esc(row['kind'])}]--&gt; "
                    f"{_esc(row['dst'])}</td>"
                    f"<td>{_esc(row['fix'])}</td></tr>\n")
    rows.append("</table>\n")

    rows.append("<h3>Cheapest fix set (exact min-cut, verified by flow)</h3>\n")
    if not fix.get("severable", True):
        rows.append(f"<p>No finite fix set: "
                    f"{_esc(fix.get('unseverable_reason'))} At least one "
                    f"attack path can only be severed by removing a "
                    f"structural (unfixable) edge — the connection cannot "
                    f"be cut by fixing anything.</p>\n")
    else:
        rows.append(f"<p>Total fix cost: <strong>{fix['cost']}</strong> · "
                    f"connection {fix['score_before']:.4f} → "
                    f"{fix['score_after']:.4f} · "
                    f"<span class=\"{'severed' if fix['severed'] else ''}\">"
                    f"{'SEVERED' if fix['severed'] else 'STILL CONNECTED'}</span> · "
                    f"cost per unit of connection severed: "
                    f"{_fmt(fix['cost_per_connection'], 2)}</p>\n")
    rows.append("<table><tr><th>edge</th><th>cost</th><th>fix</th></tr>\n")
    for edge in fix["edges"]:
        rows.append(f"<tr><td>[{_esc(edge['kind'])}] {_esc(edge['src'])} → "
                    f"{_esc(edge['dst'])}</td>"
                    f"<td class=\"num\">{_esc(edge['cost'])}</td>"
                    f"<td>{_esc(edge['fix'])}</td></tr>\n")
    rows.append("</table>\n")
    rows.append(f"<p class=\"muted\">Optimality: {_esc(fix['optimality'])}</p>\n")
    if not gc.get("severable", True):
        rows.append(f"<p>Greedy-by-connection baseline: no finite fix set — "
                    f"{_esc(gc.get('unseverable_reason'))}. "
                    f"{_esc(gc['optimality'])}</p>\n")
    else:
        rows.append(f"<p>Greedy-by-connection baseline: cost {gc['cost']} "
                    f"(optimal is {fix['cost']}; gap {_fmt(gc['gap_pct'], 0)}%). "
                    f"{_esc(gc['optimality'])}</p>\n")

    rows.append("<h2>Reachability — measured, not unknown</h2>\n")
    rows.append(f"<p class=\"muted\">{_esc(reach['method'])}</p>\n")
    rows.append("<table><tr><th>crown jewel</th>"
                "<th class=\"num\">connection (proxy)</th>"
                "<th class=\"num\">estimate</th><th class=\"num\">99% CI</th>"
                "<th class=\"num\">N</th><th class=\"num\">exact</th>"
                "<th class=\"num\">bounds</th><th class=\"num\">gap proxy−est</th>"
                "<th class=\"num\">error vs exact</th></tr>\n")
    for t in reach["per_target"]:
        rows.append(f"<tr><td>{_esc(t['target'])}</td>"
                    f"<td class=\"num\">{t['connection_score']:.4f}</td>"
                    f"<td class=\"num\">{t['estimate']:.4f}</td>"
                    f"<td class=\"num\">[{t['ci_low']:.4f}, {t['ci_high']:.4f}]</td>"
                    f"<td class=\"num\">{t['samples']}</td>"
                    f"<td class=\"num\">{_fmt(t['exact'])}</td>"
                    f"<td class=\"num\">[{t['lower_bound']:.4f}, {t['upper_bound']:.4f}]</td>"
                    f"<td class=\"num\">{t['gap_proxy_vs_estimate']:.4f}</td>"
                    f"<td class=\"num\">{_fmt(t['estimation_error_vs_exact'])}</td></tr>\n")
    rows.append("</table>\n")
    rows.append("<p class=\"muted\">The gap (proxy minus estimate) is a scale "
                "difference: the connection score is in route-capacity units, "
                "the estimate is a probability. The estimation error is the "
                "number that says how close the estimate is to the truth. "
                "Exact s-t reachability is #P-complete in general; the "
                "estimate + CI + bounds replace the unknown gap — they do "
                "not claim exactness where the math forbids it.</p>\n")

    if report.get("shared_cost"):
        sc = report["shared_cost"]
        rows.append("<h2>Shared-cost fix set (one fix, several edges)</h2>\n")
        if not sc.get("severable", True):
            rows.append(f"<p>No finite fix set: "
                        f"{_esc(sc.get('unseverable_reason'))}</p>\n")
        else:
            rows.append(f"<p>Solver: {_esc(sc['solver'])} · cost: "
                        f"<strong>{sc['cost']}</strong> · path constraints "
                        f"generated: {sc['generated_path_constraints']} · "
                        f"proven optimal: {sc['proven_optimal']} · "
                        f"severed: {sc['severed']} · "
                        f"lower bound: {_fmt(sc.get('lower_bound'), 2)} · "
                        f"optimality gap: {_fmt(sc.get('optimality_gap_pct'), 1)}% "
                        f"(measured, never unknown)</p>\n")
            rows.append("<table><tr><th>action</th><th>cost</th>"
                        "<th>description</th></tr>\n")
            for action in sc["actions"]:
                rows.append(f"<tr><td><code>{_esc(action['id'])}</code></td>"
                            f"<td class=\"num\">{_esc(action['cost'])}</td>"
                            f"<td>{_esc(action['description'])}</td></tr>\n")
            rows.append("</table>\n")
        rows.append(f"<p class=\"muted\">Optimality: {_esc(sc['optimality'])}</p>\n")

    b = report["baseline"]
    rows.append("<h2>BloodHound-only baseline (AD edges, owned user as start)</h2>\n")
    rows.append(f"<p>Paths found: {len(b['paths'])} (unified graph finds "
                f"{len(report['paths'])}). Shortest path: "
                f"{_fmt_steps(b['shortest_len'])} (unified shortest: "
                f"{_fmt_steps(report['shortest_len'])}). Baseline cheapest fix "
                f"cost: {b['min_cut']['cost'] if b['min_cut'].get('severable', True) else 'cannot be severed'}.</p>\n")
    rows.append(f"<p>After applying the BASELINE fix set to the UNIFIED "
                f"graph, <strong>{b['unified_paths_after_baseline_fix']}</strong> "
                f"of {len(report['paths'])} paths are still open — the "
                f"baseline fix leaves the estate exposed.</p>\n")

    rows.append("<h2>Limits (read before trusting it)</h2>\n")
    rows.append("<ul>"
                "<li>The connection score is a <strong>proxy</strong>, not "
                "the true s-t reachability probability. The estimate is "
                "not the truth — the exact value can sit outside any "
                "single 99% CI about 1% of the time by construction.</li>"
                "<li>Priors (Kerberoast 0.5, session 0.7, compromised "
                "action 0.6, …) are judgements, not measurements. EPSS "
                "is the only measured likelihood, and it is global, not "
                "environment-specific.</li>"
                "<li>The proof is only as good as the model: unknown "
                "vulns, ACLs and cloud permissions are not in the graph. "
                "\"0 connection\" means \"0 connection in the modelled "
                "graph\".</li>"
                "<li>No DCSync, delegation, GPO abuse, ADCS, or shadow "
                "credentials yet. Synthetic data only — no real AD or "
                "cloud account has been tested.</li>"
                "</ul>\n")

    # v0.5: the glossary lives inside the report, so anyone reading it
    # learns what every number means without leaving the tool.
    from .glossary import glossary_html

    rows.append(glossary_html())
    rows.append("</body>\n</html>\n")

    _ensure_parent(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(rows))
    print(f"\nHTML report written to {path}")
