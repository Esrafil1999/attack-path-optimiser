"""CLI: `apo` — one tool, seven commands (v0.5).

    apo --help                 # banner, all seven commands, glossary
    apo --version              # apo 0.5.0
    apo scan --help            # full help for scan (with glossary pointer)
    apo aggressive example.com # everything, one command, then the report link
    apo analyze --ad ... --cloud ... --nessus ... --data ... --config ...
    apo enrich --input findings.csv --format defectdojo
    apo audit --input scan.xml --client "Acme Corp"
    apo ssvc --input nessus.csv --format nessus
    apo benchmark

Every command automatically writes its HTML report AND its PDF
report into --out-dir (default: output/) and starts a tiny local
server on 127.0.0.1, printing the link (open it in your default
browser). --no-serve skips the server; --no-open skips the browser.
There is no `report` command: every scan produces its report.

v0.5 merges the attack-path optimiser (v0.4) with the three
KEV-engine modes (MSP audit, DefectDojo/OpenVAS enrichment, SSVC
compliance) from kev-prioritizer v0.3 into one `apo` CLI. The KEV
engine lives in apo/kev.py (vendored). CVSS is never shown and
never decides a priority anywhere in this tool — ranking is by
KEV/EPSS/connection/probability.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .connection import (
    connection_fixset,
    connection_score,
    edge_connection_drops,
    greedy_connection_fixset,
    sparsest_choke,
)
from .glossary import glossary_text
from .graph import Graph
from .ilp import greedy_connection_shared_cost, shared_cost_fixset
from .ingest import BASELINE_KINDS, build_unified_graph, load_epss_cache, load_kev, load_msf_modules
from .paths import bfs_shortest_path, edge_usage, enumerate_paths
from .fixset import greedy_fixset, min_cut_fixset, verify_fixset
from .probability import load_kev_records, most_likely_paths, path_kev_urgency
from .reachability import analyze_reachability
from .report import print_report, write_benchmark_html, write_html_report, write_json
from .serve import serve_and_wait
from .pdfreport import write_pdf_for_html
from . import kev as _kev

VERSION = "0.5.0"

BANNER = (
    "===============================================================\n"
    "  apo 0.5.0 — Attack-Path Optimiser\n"
    "  Connection-based choke points · measured reachability (99% CI)\n"
    "  Seven commands: scan, aggressive, analyze, enrich, audit, ssvc, benchmark\n"
    "==============================================================="
)

# Short help pointer used by every subcommand epilog.
GLOSSARY_POINTER = (
    "\nTERMS\n"
    "  Run `apo --help` for the glossary: plain-English meanings of\n"
    "  fix cost, connection score, probability, drop, choke point,\n"
    "  crown jewel, 99% CI, N (samples), KEV urgency, EPSS, SSVC."
)


def edge_to_dict(edge) -> dict:
    return {
        "src": edge.src,
        "dst": edge.dst,
        "kind": edge.kind,
        "cost": edge.cost,
        "fix": edge.fix,
        "label": edge.label,
        "meta": edge.meta,
    }


def path_to_dicts(path: list) -> list:
    return [edge_to_dict(e) for e in path]


def _baseline_graph(graph: Graph) -> Graph:
    """The BloodHound view: AD ACL/session/membership edges only."""
    sub = Graph()
    for node in graph.nodes.values():
        sub.add_node(node)
    for edge in graph.edges:
        if edge.kind in BASELINE_KINDS:
            sub.add_edge(edge)
    return sub


def analyze(ad_dir: str, cloud_path: str, nessus_path: str, data_dir: str,
            config_path: str, max_len: int = 12, limit: int = 2000,
            k8s_path: str | None = None, shared_cost: bool = False,
            mc_width: float = 0.02, mc_cap: int = 100000,
            mc_seed: int = 20261210) -> dict:
    with open(config_path, encoding="utf-8") as f:
        config = json.load(f)
    graph, context = build_unified_graph(ad_dir, cloud_path, nessus_path, data_dir, config,
                                         k8s_path=k8s_path)
    starts = context["starts"]
    targets = context["targets"]

    # Probability data for the v0.2 metric (loaded once, passed through).
    epss = load_epss_cache(f"{data_dir}/epss-cache.json")
    kev = load_kev(f"{data_dir}/kev.json")
    kev_records = load_kev_records(f"{data_dir}/kev.json")
    msf = load_msf_modules(f"{data_dir}/msf-modules.json")

    paths, truncated = enumerate_paths(graph, starts, targets, max_len=max_len, limit=limit)
    shortest = bfs_shortest_path(graph, starts, targets)
    usage = edge_usage(paths)
    edge_by_key = {e.key: e for e in graph.traversable_edges()}
    choke_points = [
        {
            "src": edge_by_key[k].src,
            "dst": edge_by_key[k].dst,
            "kind": edge_by_key[k].kind,
            "cost": edge_by_key[k].cost,
            "paths": c,
        }
        for k, c in sorted(usage.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    # A graph whose only paths use structural (unfixable) edges has no
    # finite fix set: the library functions raise ValueError for that
    # case (tested in tests/test_fixset.py). The analysis reports it
    # instead of crashing with a traceback.
    try:
        cut_cost, cut_edges = min_cut_fixset(graph, starts, targets)
        cut_verification = verify_fixset(graph, starts, targets, cut_edges)
        cut_severable = True
        cut_reason = None
    except ValueError as exc:
        cut_cost, cut_edges = None, []
        cut_verification = {"paths_remaining": len(paths), "severed": False,
                            "shortest_remaining": shortest}
        cut_severable = False
        cut_reason = str(exc)

    try:
        greedy_cost, greedy_edges = greedy_fixset(graph, starts, targets, max_len=max_len, limit=limit)
        greedy_severable = True
        greedy_reason = None
    except ValueError as exc:
        greedy_cost, greedy_edges = None, []
        greedy_severable = False
        greedy_reason = str(exc)
    gap_pct = (((greedy_cost - cut_cost) / cut_cost * 100)
               if cut_cost and greedy_cost is not None else None)

    # --- BloodHound-only baseline -------------------------------------
    baseline_graph = _baseline_graph(graph)
    baseline_starts = list(config.get("owned_users", []))
    ad_targets = [t for t in targets if t in {n.id for n in baseline_graph.nodes.values() if n.type == "group"}]
    baseline_paths, _ = enumerate_paths(baseline_graph, baseline_starts, ad_targets,
                                        max_len=max_len, limit=limit)
    baseline_shortest = bfs_shortest_path(baseline_graph, baseline_starts, ad_targets)
    try:
        b_cost, b_edges = min_cut_fixset(baseline_graph, baseline_starts, ad_targets)
        b_severable = True
        b_reason = None
    except ValueError as exc:
        # The AD-only baseline can also be unseverable (a path that only
        # a structural edge can cut); report it, do not crash.
        b_cost, b_edges = None, []
        b_severable = False
        b_reason = str(exc)
    fixed_by_baseline = graph.remove_edges(b_edges)
    remaining_after_baseline, _ = enumerate_paths(fixed_by_baseline, starts, targets,
                                                  max_len=max_len, limit=limit)

    cloud_kinds = {"ASSUME_ROLE", "INSTANCE_PROFILE", "CAN_READ",
                   "CONTAINS_NTDS_BACKUP", "LEAKED_CREDENTIAL"}
    # A path "crosses a boundary" when it uses a vulnerability step or a
    # cloud step. PHISHED_CREDS is deliberately excluded: it is the
    # assumed starting position, not a boundary crossing.
    non_ad_kinds = cloud_kinds | {"EXPLOITS", "KERBEROAST"}
    cross_boundary = sum(1 for p in paths if any(e.kind in non_ad_kinds for e in p))
    cloud_crossing = sum(1 for p in paths if any(e.kind in cloud_kinds for e in p))

    # --- v0.2: connection-based analysis (the headline result) ---------
    # No path enumeration anywhere in this section: the connection
    # score, the choke ranking and the verification are all max-flow.
    conn = connection_score(graph, starts, targets, epss=epss, kev=kev, msf=msf)
    drops = edge_connection_drops(graph, starts, targets, epss=epss, kev=kev, msf=msf)
    try:
        csf = connection_fixset(graph, starts, targets, epss=epss, kev=kev, msf=msf)
        csf_severable = True
        csf_reason = None
    except ValueError as exc:
        csf = {"cost": None, "edges": [],
               "score_before": conn["score"], "score_after": conn["score"],
               "severed": False, "cost_per_connection": None,
               "optimality": f"No finite fix set: {exc}"}
        csf_severable = False
        csf_reason = str(exc)
    try:
        greedy_conn = greedy_connection_fixset(graph, starts, targets, epss=epss, kev=kev, msf=msf)
        greedy_conn_severable = True
        greedy_conn_reason = None
    except ValueError as exc:
        greedy_conn = {"cost": None, "edges": [],
                       "optimality": f"No finite fix set: {exc}"}
        greedy_conn_severable = False
        greedy_conn_reason = str(exc)
    greedy_conn_gap = (((greedy_conn["cost"] - csf["cost"]) / csf["cost"] * 100)
                       if csf["cost"] and greedy_conn["cost"] is not None else None)
    likely, likely_complete = most_likely_paths(graph, starts, targets, k=5,
                                                epss=epss, kev=kev, msf=msf)
    likely_out = []
    for prob, path in likely:
        likely_out.append({
            "probability": prob,
            "steps": len(path),
            "path": path_to_dicts(path),
            "kev_urgency": path_kev_urgency(path, kev_records),
        })
    # Shortest-path-only omission: the share of the unified path set
    # that a shortest-path-only (BloodHound-style) analysis never sees.
    # On lab-01 this is 18/19 = 94.7% — the same phenomenon the CSF
    # paper reports at up to 79.71% on real graphs. When the lab has
    # no AD baseline at all (no owned users to start from), the metric
    # is undefined and reported as None rather than a misleading 100%.
    if baseline_starts:
        omission_pct = ((len(paths) - len(baseline_paths)) / len(paths) * 100) if paths else 0.0
    else:
        omission_pct = None

    shared_cost_out = None
    if shared_cost:
        try:
            shared_cost_out = shared_cost_fixset(graph, starts, targets)
        except ValueError as exc:
            # No action can cover a path that only a structural edge
            # can cut: the shared-cost set does not exist either.
            shared_cost_out = {
                "solver": "n/a (no finite fix set)",
                "cost": None, "actions": [],
                "generated_path_constraints": 0, "iterations": 0,
                "proven_optimal": False, "severed": False,
                "mip_gap": None, "lower_bound": None,
                "optimality_gap_pct": None,
                "optimality": f"No finite fix set: {exc}",
                "severable": False, "unseverable_reason": str(exc),
            }

    # --- v0.3: reachability (the gap is now a measured number) --------
    # Per crown jewel: connection score (proxy), Monte Carlo estimate
    # with 99% CI, exact value when computable, rigorous bounds, and
    # the measured gap between proxy and estimate.
    reach = analyze_reachability(
        graph, starts, targets, epss=epss, kev=kev, msf=msf,
        target_width=mc_width, sample_cap=mc_cap, seed=mc_seed,
    )

    return {
        "tool": "attack-path-optimiser",
        "version": "0.5.0",
        "starts": starts,
        "targets": targets,
        "context": context,
        "graph_stats": context["graph_stats"],
        "reachability": reach,
        "connection": {
            "score": conn["score"],
            "unit": conn["unit"],
            "most_likely_paths": likely_out,
            "most_likely_complete": likely_complete,
            "choke_by_connection": [
                {"src": d["src"], "dst": d["dst"], "kind": d["kind"], "cost": d["cost"],
                 "drop": d["drop"], "drop_per_cost": d["drop_per_cost"], "fix": d["fix"]}
                for d in drops
            ],
            "sparsest_choke": [
                {"src": d["src"], "dst": d["dst"], "kind": d["kind"], "cost": d["cost"],
                 "drop": d["drop"], "drop_per_cost": d["drop_per_cost"], "fix": d["fix"]}
                for d in sparsest_choke(drops)
            ],
            "fixset": {
                "cost": csf["cost"],
                "edges": [edge_to_dict(e) for e in csf["edges"]],
                "score_before": csf["score_before"],
                "score_after": csf["score_after"],
                "severed": csf["severed"],
                "severable": csf_severable,
                "unseverable_reason": csf_reason,
                "cost_per_connection": csf["cost_per_connection"],
                "optimality": csf["optimality"],
            },
            "greedy_connection": {
                "cost": greedy_conn["cost"],
                "edges": [edge_to_dict(e) for e in greedy_conn["edges"]],
                "gap_pct": greedy_conn_gap,
                "severable": greedy_conn_severable,
                "unseverable_reason": greedy_conn_reason,
                "optimality": greedy_conn["optimality"],
            },
            "shortest_path_only_omission_pct": omission_pct,
        },
        "shared_cost": shared_cost_out,
        "paths": [path_to_dicts(p) for p in paths],
        "paths_truncated": truncated,
        "shortest_len": len(shortest) if shortest else None,
        "choke_points": choke_points,
        "min_cut": {
            "cost": cut_cost,
            "edges": [edge_to_dict(e) for e in cut_edges],
            "verification": cut_verification,
            "severable": cut_severable,
            "unseverable_reason": cut_reason,
        },
        "greedy": {
            "cost": greedy_cost,
            "edges": [edge_to_dict(e) for e in greedy_edges],
            "gap_pct": gap_pct,
            "severable": greedy_severable,
            "unseverable_reason": greedy_reason,
        },
        "baseline": {
            "starts": baseline_starts,
            "targets": ad_targets,
            "paths": [path_to_dicts(p) for p in baseline_paths],
            "shortest_len": len(baseline_shortest) if baseline_shortest else None,
            "min_cut": {
                "cost": b_cost,
                "edges": [edge_to_dict(e) for e in b_edges],
                "severable": b_severable,
                "unseverable_reason": b_reason,
            },
            "unified_paths_after_baseline_fix": len(remaining_after_baseline),
        },
        "cross_boundary_count": cross_boundary,
        "cloud_crossing_count": cloud_crossing,
    }


LABS = [
    # (lab id, directory holding config.json + ground-truth.json)
    ("lab-01-corp", "lab"),
    ("lab-02-k8s-cicd", "lab/lab-02-k8s-cicd"),
    ("lab-03-decoy", "lab/lab-03-decoy"),
]


def run_benchmark(base_dir: str, shared_cost: bool = False,
                  mc_cap: int = 100000) -> dict:
    """Run every labelled lab and compare against its ground truth.

    Each lab directory holds config.json (the analysis config) and
    ground-truth.json (inputs + expected numbers). Returns a dict
    with per-lab results and a pass/fail summary. This is the seed of
    the public ground-truth benchmark: no such benchmark exists in
    the open, so the labs, the inputs and the expected numbers are all
    shipped in this repo for anyone to reproduce or beat.
    """
    results = []
    for lab_id, lab_dir in LABS:
        lab_path = os.path.join(base_dir, lab_dir)
        with open(os.path.join(lab_path, "ground-truth.json"), encoding="utf-8") as f:
            truth = json.load(f)
        inputs = truth["inputs"]
        report = analyze(
            os.path.join(base_dir, inputs["ad"]),
            os.path.join(base_dir, inputs["cloud"]),
            os.path.join(base_dir, inputs["nessus"]),
            os.path.join(base_dir, inputs["data"]),
            os.path.join(lab_path, "config.json"),
            k8s_path=(os.path.join(base_dir, inputs["k8s"]) if inputs.get("k8s") else None),
            shared_cost=shared_cost, mc_cap=mc_cap,
        )
        expected = truth["expected"]
        conn = report["connection"]
        reach = report["reachability"]
        checks = {
            "paths": len(report["paths"]) == expected["paths"],
            "connection_fix_cost": conn["fixset"]["cost"] == expected["connection_fix_cost"],
            "connection_severed": conn["fixset"]["severed"] is True,
            "most_likely_probability": (
                abs(conn["most_likely_paths"][0]["probability"] - expected["most_likely_probability"]) < 1e-6
                if conn["most_likely_paths"] else False
            ),
            "choke_top_edge": (
                (conn["choke_by_connection"][0]["src"] + "|" + conn["choke_by_connection"][0]["kind"]
                 + "|" + conn["choke_by_connection"][0]["dst"]) == expected["choke_top_edge"]
            ),
            # v0.3: the gap is measured, so the benchmark checks the
            # measurement itself — exact inside the 99% CI, bounds
            # containing the exact value, and the estimate close to
            # the exact value (within the 0.02 target width plus a
            # small allowance for the fixed-seed run).
            "reachability_exact_in_ci": all(
                t["exact_inside_ci"] for t in reach["per_target"]
            ),
            "reachability_bounds_contain_exact": all(
                t["bounds_contain_exact"] for t in reach["per_target"]
            ),
            "reachability_estimate_close_to_exact": all(
                (t["estimation_error_vs_exact"] is not None
                 and t["estimation_error_vs_exact"] <= 0.03)
                for t in reach["per_target"]
            ),
            "reachability_exact_matches_ground_truth": all(
                (t["exact"] is not None
                 and abs(t["exact"] - expected["reachability_exact"][t["target"]]) < 1e-9)
                for t in reach["per_target"]
            ),
        }
        if "shared_cost" in expected:
            checks["shared_cost"] = (
                report["shared_cost"] is not None
                and report["shared_cost"]["cost"] == expected["shared_cost"]
                and report["shared_cost"]["severed"] is True
            )
        results.append({
            "lab": lab_id,
            "nodes": report["graph_stats"]["nodes"],
            "traversable_edges": report["graph_stats"]["traversable_edges"],
            "paths_enumerated_v01": len(report["paths"]),
            "connection_score": conn["score"],
            "connection_fix_cost": conn["fixset"]["cost"],
            "most_likely_probability": (
                conn["most_likely_paths"][0]["probability"] if conn["most_likely_paths"] else None
            ),
            "most_likely_steps": (
                conn["most_likely_paths"][0]["steps"] if conn["most_likely_paths"] else None
            ),
            "shortest_len": report["shortest_len"],
            "baseline_paths": len(report["baseline"]["paths"]),
            "reachability": {
                t["target"]: {
                    "connection_score": t["connection_score"],
                    "estimate": t["estimate"],
                    "ci_low": t["ci_low"],
                    "ci_high": t["ci_high"],
                    "samples": t["samples"],
                    "exact": t["exact"],
                    "lower_bound": t["lower_bound"],
                    "upper_bound": t["upper_bound"],
                    "gap_proxy_vs_estimate": t["gap_proxy_vs_estimate"],
                    "estimation_error_vs_exact": t["estimation_error_vs_exact"],
                }
                for t in reach["per_target"]
            },
            "checks": checks,
            "passed": all(checks.values()),
        })
    return {
        "tool": "attack-path-optimiser",
        "version": "0.5.0",
        "labs": results,
        "passed": sum(1 for r in results if r["passed"]),
        "total": len(results),
    }


def print_benchmark(bench: dict) -> None:
    print("=" * 78)
    print("ATTACK-PATH OPTIMISER  v0.5  —  ground-truth benchmark")
    print("=" * 78)
    for r in bench["labs"]:
        status = "PASS" if r["passed"] else "FAIL"
        print(f"\n[{status}] {r['lab']}: {r['nodes']} nodes, {r['traversable_edges']} traversable edges")
        print(f"  v0.1 paths enumerated: {r['paths_enumerated_v01']} "
              f"(baseline shortest-path-only: {r['baseline_paths']})")
        print(f"  v0.2 connection score: {r['connection_score']:.4f}  "
              f"fix cost: {r['connection_fix_cost'] if r['connection_fix_cost'] is not None else 'cannot be severed'}")
        ml_prob = (f"{r['most_likely_probability']:.4f}"
                   if r['most_likely_probability'] is not None else "n/a")
        ml_steps = (f"{r['most_likely_steps']} steps"
                    if r['most_likely_steps'] is not None else "no path")
        shortest = (f"{r['shortest_len']} steps"
                    if r['shortest_len'] is not None else "no path")
        print(f"  Most-likely path: probability={ml_prob} "
              f"({ml_steps}; shortest path is {shortest})")
        print("  reachability (99% CI, gap measured):")
        for target, t in r["reachability"].items():
            print(f"    {target}: estimate {t['estimate']:.4f} "
                  f"CI [{t['ci_low']:.4f}, {t['ci_high']:.4f}] (N={t['samples']})  "
                  f"exact {t['exact']:.4f}  bounds [{t['lower_bound']:.4f}, {t['upper_bound']:.4f}]  "
                  f"gap proxy-vs-estimate {t['gap_proxy_vs_estimate']:.4f}  "
                  f"error {t['estimation_error_vs_exact']:.4f}")
        for name, ok in r["checks"].items():
            print(f"    {'ok ' if ok else 'FAIL'} {name}")
    print(f"\nBenchmark: {bench['passed']}/{bench['total']} labs pass.")
    print("=" * 78)


# ---------------------------------------------------------------------------
# v0.5: report handling, localhost serving, and the seven commands.
# ---------------------------------------------------------------------------

COMMANDS = ("scan", "aggressive", "analyze", "enrich", "audit", "ssvc", "benchmark")


def _project_root() -> Path:
    """Project root: the directory holding data/, samples/, lab/.

    The installed `apo` console script lives in site-packages, where
    there is no data/ — so when the package directory has no data/,
    use the current working directory (the documented workflow is to
    run `apo` from a checkout, or any folder holding data/ and
    samples/). When neither has data/, the package directory is
    returned and the command fails with a clear file-not-found error.
    """
    pkg_root = Path(__file__).resolve().parent.parent
    if (pkg_root / "data" / "kev.json").exists():
        return pkg_root
    cwd_root = Path.cwd()
    if (cwd_root / "data" / "kev.json").exists():
        return cwd_root
    return pkg_root


def _serve_flags(p: argparse.ArgumentParser) -> None:
    """Flags every command carries: where reports go, how they are served."""
    p.add_argument("--out-dir", default="output", metavar="DIR",
                   help="Directory for the HTML, PDF and JSON reports "
                        "(default: output)")
    p.add_argument("--no-serve", action="store_true",
                   help="Do not start the localhost server after the "
                        "command (just write the report files)")
    p.add_argument("--no-open", action="store_true",
                   help="Start the localhost server but do not open the "
                        "report in the default browser")
    p.add_argument("--serve-seconds", type=float, default=None, metavar="N",
                   help="Serve the reports for N seconds, then stop "
                        "(default: serve until Ctrl+C; scripted runs and "
                        "demos use this)")


def _finish(out_dir: str, stem: str, title: str, serve: bool,
            open_browser: bool, serve_seconds: float | None,
            html_path: str | None = None) -> str:
    """Write the PDF next to its HTML, print the links, serve them.

    The PDF is always built from the HTML file that was actually
    written (html_path when given, else <out_dir>/<stem>.html) and
    lands next to it — a custom --html path must not silently get
    the PDF of a different, stale HTML file.

    Returns the PDF link (or the PDF path when not serving).
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    html = Path(html_path) if html_path else out / f"{stem}.html"
    pdf_path = html.with_suffix(".pdf")
    if not html.exists():
        print(f"[!] No HTML report at {html} — nothing to serve.",
              file=sys.stderr)
        return ""
    write_pdf_for_html(str(html), str(pdf_path), title=title)
    if not serve:
        print(f"\nReport files: {html}  |  {pdf_path}")
        return str(pdf_path)
    return serve_and_wait(str(html.parent), pdf_path.name, html.name,
                          open_browser=open_browser,
                          serve_seconds=serve_seconds)


def _body_of(html_path: str) -> str:
    """The <body> contents of an HTML report file (for combining)."""
    text = Path(html_path).read_text(encoding="utf-8")
    m = re.search(r"<body[^>]*>(.*)</body>", text, re.S)
    return m.group(1) if m else text


def _combine_html(title: str, parts: list[tuple[str, str]], out_path: str) -> None:
    """Combine several HTML reports into one document.

    parts: [(section heading, html file path), ...]. Each part's body
    is kept verbatim under its heading, so the combined report shows
    every mode's full results.
    """
    rows = ["<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            f"<title>{title}</title>\n"
            "<style>body { font-family: system-ui, sans-serif; max-width: 960px; "
            "margin: 2em auto; padding: 0 1em; line-height: 1.45; } "
            "h1 { border-bottom: 3px solid #1a1a1a; padding-bottom: .3em; } "
            "h2 { margin-top: 1.6em; border-bottom: 1px solid #ccc; padding-bottom: .2em; } "
            "table { border-collapse: collapse; width: 100%; margin: .6em 0; } "
            "th, td { border: 1px solid #ccc; padding: .35em .6em; text-align: left; "
            "font-size: .92em; } th { background: #f0f0f0; }</style>\n"
            "</head>\n<body>\n",
            f"<h1>{title}</h1>\n"]
    for heading, path in parts:
        rows.append(f"<h2>{heading}</h2>\n")
        rows.append(_body_of(path))
    rows.append("</body>\n</html>\n")
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text("".join(rows), encoding="utf-8")
    print(f"Combined HTML report written to {out_path}")


def _run_nmap(target: str, out_xml: str) -> int:
    """Run Nmap on an explicit target (lab / written permission only).

    Returns 0 on success. The tool never scans without an explicit
    --target: reading scan files is the default; scanning is the
    exception, and only on systems the user owns or has written
    permission to test.
    """
    nmap = shutil.which("nmap")
    if not nmap:
        print("[!] Nmap is not installed, so --target cannot run a live "
              "scan. Install Nmap, or pass a scan file with --input instead.",
              file=sys.stderr)
        return 2
    print(f"[*] Running Nmap on {target} (you gave an explicit target; "
          f"only scan systems you own or have written permission to test) ...")
    try:
        proc = subprocess.run(
            [nmap, "-sV", "-oX", out_xml, target],
            timeout=600, capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        print("[!] Nmap timed out after 600 seconds.", file=sys.stderr)
        return 2
    if proc.returncode != 0:
        print(f"[!] Nmap failed (exit {proc.returncode}):\n{proc.stderr}",
              file=sys.stderr)
        return 2
    print(f"[+] Nmap finished: {out_xml}")
    return 0


def _kev_argv_base() -> list[str]:
    """Engine args for the KEV modes: point them at the merged data/."""
    root = _project_root()
    return ["--kev", str(root / "data" / "kev.json"),
            "--epss-cache", str(root / "data" / "epss-cache.json"),
            "--msf", str(root / "data" / "msf-modules.json")]


def _audit_with_clients(out_dir: str, stem: str, company: str,
                        client: str | None,
                        store_path: str | None = None) -> None:
    """Fold the multi-client report into the audit HTML (v0.5).

    The old kev `report` subcommand (multi-client MSP reports from
    the visit store) does not exist as a command any more — its
    output is appended to every audit report instead.
    """
    root = _project_root()
    html_path = Path(out_dir) / f"{stem}.html"
    if not html_path.exists():
        return
    store_path = Path(store_path) if store_path else root / "data" / "clients.json"
    try:
        store = _kev.load_clients_store(store_path)
    except Exception:
        return
    tmp = Path(tempfile.gettempdir()) / "apo-clients-report.html"
    try:
        _kev.write_clients_report_html(store, str(tmp), company, client=client)
    except Exception:
        return
    audit_html = html_path.read_text(encoding="utf-8")
    clients_body = _body_of(str(tmp))
    merged = audit_html.replace(
        "</body>", "<h2>All clients — visit history</h2>\n" + clients_body + "\n</body>", 1)
    html_path.write_text(merged, encoding="utf-8")


def cmd_scan(args) -> int:
    """scan: quick audit from an Nmap XML, or a live Nmap run on --target."""
    _kev.BASE_DIR = _project_root()
    out_dir = args.out_dir
    xml_path = args.input
    if args.target:
        if xml_path:
            print("[!] Give --input (a scan file) or --target (a live scan), "
                  "not both.", file=sys.stderr)
            return 2
        xml_path = str(Path(out_dir) / "scan-nmap.xml")
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        rc = _run_nmap(args.target, xml_path)
        if rc != 0:
            return rc
    if not xml_path:
        print("[!] scan needs --input (an Nmap XML file) or --target (a host "
              "to scan in your own lab, with permission).", file=sys.stderr)
        return 2
    html_path = str(Path(out_dir) / "scan.html")
    json_path = str(Path(out_dir) / "scan.json")
    rc = _kev.cmd_audit([
        "--input", xml_path,
        "--client", args.client,
        "--company", args.company,
        "--html", html_path,
        "--json", json_path,
        "--clients", args.clients or str(_project_root() / "data" / "clients.json"),
        "--risks", args.risks or str(_project_root() / "data" / "service-risks.json"),
        *_kev_argv_base(),
    ])
    if rc != 0:
        return rc
    _audit_with_clients(out_dir, "scan", args.company, args.client,
                        args.clients or None)
    _finish(out_dir, "scan", "apo 0.5.0 — scan report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds)
    return 0


def cmd_aggressive(args) -> int:
    """aggressive: ONE command that runs everything, skipping nothing.

    scan + audit + enrich + ssvc + analyze + benchmark, in order,
    then one combined HTML+PDF report and the localhost link. Any
    step that fails is reported and the run continues — the exit
    code is 1 if any step failed, 0 if all passed.
    """
    _kev.BASE_DIR = _project_root()
    root = _project_root()
    out_dir = args.out_dir
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    print(BANNER)
    print("\nAGGRESSIVE MODE — running everything, skipping nothing:")
    failures: list[str] = []

    # 1. scan + audit: Nmap XML (sample, or a live run on --target).
    print("\n[1/5] scan + audit ...")
    xml_path = str(root / "samples" / "kev" / "nmap-sample.xml")
    if args.target:
        xml_path = str(Path(out_dir) / "aggressive-nmap.xml")
        rc = _run_nmap(args.target, xml_path)
        if rc != 0:
            failures.append("scan (nmap)")
            xml_path = str(root / "samples" / "kev" / "nmap-sample.xml")
            print("[!] Live scan failed — continuing with the lab sample.")
    rc = _kev.cmd_audit([
        "--input", xml_path,
        "--client", "aggressive-lab",
        "--company", "Synvora IT",
        "--html", str(Path(out_dir) / "aggressive-scan.html"),
        "--json", str(Path(out_dir) / "aggressive-scan.json"),
        "--clients", str(root / "data" / "clients.json"),
        "--risks", str(root / "data" / "service-risks.json"),
        *_kev_argv_base(),
    ])
    if rc != 0:
        failures.append("audit")
    else:
        _audit_with_clients(out_dir, "aggressive-scan", "Synvora IT", "aggressive-lab")

    # 2. enrich: DefectDojo sample findings.
    print("\n[2/5] enrich ...")
    rc = _kev.cmd_enrich([
        "--input", str(root / "samples" / "kev" / "defectdojo-sample.csv"),
        "--format", "defectdojo",
        "--out", str(Path(out_dir) / "aggressive-enriched.csv"),
        "--json", str(Path(out_dir) / "aggressive-enriched.json"),
        "--html", str(Path(out_dir) / "aggressive-enrich.html"),
        *_kev_argv_base(),
    ])
    if rc != 0:
        failures.append("enrich")

    # 3. ssvc: Nessus sample findings.
    print("\n[3/5] ssvc ...")
    rc = _kev.cmd_ssvc([
        "--input", str(root / "samples" / "kev" / "nessus-sample.csv"),
        "--format", "nessus",
        "--out", str(Path(out_dir) / "aggressive-ssvc-trail.json"),
        "--html", str(Path(out_dir) / "aggressive-ssvc.html"),
        "--json", str(Path(out_dir) / "aggressive-ssvc.json"),
        *_kev_argv_base(),
    ])
    if rc != 0:
        failures.append("ssvc")

    # 4. analyze: lab-01 with the shared-cost fix set.
    print("\n[4/5] analyze (lab-01, shared-cost) ...")
    try:
        report = analyze(
            str(root / "samples" / "bloodhound"),
            str(root / "samples" / "cloud" / "aws-iam.json"),
            str(root / "samples" / "lab-nessus.csv"),
            str(root / "data"),
            str(root / "lab" / "config.json"),
            shared_cost=True, mc_cap=args.mc_cap)
        print_report(report)
        write_json(report, str(Path(out_dir) / "aggressive-analyze.json"))
        write_html_report(report, str(Path(out_dir) / "aggressive-analyze.html"))
    except Exception as exc:
        print(f"[!] analyze failed: {exc}", file=sys.stderr)
        failures.append("analyze")

    # 5. benchmark: all three labs.
    print("\n[5/5] benchmark ...")
    try:
        bench = run_benchmark(str(root), shared_cost=True, mc_cap=args.mc_cap)
        print_benchmark(bench)
        write_json(bench, str(Path(out_dir) / "aggressive-benchmark.json"))
        write_benchmark_html(bench, str(Path(out_dir) / "aggressive-benchmark.html"))
        if bench["passed"] != bench["total"]:
            failures.append("benchmark")
    except Exception as exc:
        print(f"[!] benchmark failed: {exc}", file=sys.stderr)
        failures.append("benchmark")

    # Combined report: every mode's full HTML under its heading.
    parts = []
    for heading, fname in (
            ("Scan + audit", "aggressive-scan.html"),
            ("Enrich — DefectDojo / OpenVAS", "aggressive-enrich.html"),
            ("SSVC compliance", "aggressive-ssvc.html"),
            ("Attack-path analysis (lab-01)", "aggressive-analyze.html"),
            ("Ground-truth benchmark", "aggressive-benchmark.html")):
        path = Path(out_dir) / fname
        if path.exists():
            parts.append((heading, str(path)))
    _combine_html("apo 0.5.0 — aggressive report (everything, one run)",
                  parts, str(Path(out_dir) / "aggressive.html"))

    print("\n" + "=" * 78)
    if failures:
        print(f"AGGRESSIVE finished with failures in: {', '.join(failures)}")
    else:
        print("AGGRESSIVE finished: all five modes ran, nothing skipped.")
    print("=" * 78)
    _finish(out_dir, "aggressive", "apo 0.5.0 — aggressive report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds)
    return 1 if failures else 0


def cmd_analyze(args) -> int:
    Path(args.out_dir).mkdir(parents=True, exist_ok=True)
    report = analyze(args.ad, args.cloud, args.nessus, args.data, args.config,
                     max_len=args.max_len, limit=args.limit,
                     k8s_path=(args.k8s or None), shared_cost=args.shared_cost,
                     mc_width=args.mc_width, mc_cap=args.mc_cap, mc_seed=args.mc_seed)
    print_report(report)
    json_path = args.json or str(Path(args.out_dir) / "analyze.json")
    html_path = args.html or str(Path(args.out_dir) / "analyze.html")
    write_json(report, json_path)
    write_html_report(report, html_path)
    _finish(args.out_dir, "analyze", "apo 0.5.0 — analysis report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds, html_path=html_path)
    return 0


def cmd_enrich(args) -> int:
    _kev.BASE_DIR = _project_root()
    html_path = str(Path(args.out_dir) / "enrich.html")
    rc = _kev.cmd_enrich([
        "--input", args.input,
        "--format", args.format,
        "--out", args.out or str(Path(args.out_dir) / "enrich.csv"),
        "--json", args.json or str(Path(args.out_dir) / "enrich.json"),
        "--html", html_path,
        *_kev_argv_base(),
    ])
    if rc != 0:
        return rc
    _finish(args.out_dir, "enrich", "apo 0.5.0 — enrich report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds)
    return 0


def cmd_audit(args) -> int:
    _kev.BASE_DIR = _project_root()
    html_path = str(Path(args.out_dir) / "audit.html")
    json_path = str(Path(args.out_dir) / "audit.json")
    rc = _kev.cmd_audit([
        "--input", args.input,
        "--client", args.client,
        "--company", args.company,
        "--html", html_path,
        "--json", json_path,
        "--clients", args.clients or str(_project_root() / "data" / "clients.json"),
        "--risks", args.risks or str(_project_root() / "data" / "service-risks.json"),
        *_kev_argv_base(),
    ])
    if rc != 0:
        return rc
    _audit_with_clients(args.out_dir, "audit", args.company, args.client,
                        args.clients or None)
    _finish(args.out_dir, "audit", "apo 0.5.0 — audit report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds)
    return 0


def cmd_ssvc(args) -> int:
    _kev.BASE_DIR = _project_root()
    if args.verify:
        # --verify only checks a trail: no report is produced.
        return _kev.cmd_ssvc(["--verify", args.verify])
    html_path = str(Path(args.out_dir) / "ssvc.html")
    argv = [
        "--input", args.input,
        "--mission", args.mission,
        "--out", args.out or str(Path(args.out_dir) / "ssvc-trail.json"),
        "--html", html_path,
        "--json", args.json or str(Path(args.out_dir) / "ssvc.json"),
        *_kev_argv_base(),
    ]
    if args.format:
        argv += ["--format", args.format]
    if args.mission_file:
        argv += ["--mission-file", args.mission_file]
    if args.decisions:
        argv += ["--decisions", args.decisions]
    rc = _kev.cmd_ssvc(argv)
    if rc != 0:
        return rc
    _finish(args.out_dir, "ssvc", "apo 0.5.0 — SSVC report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds)
    return 0


def cmd_benchmark(args) -> int:
    Path(args.out_dir).mkdir(parents=True, exist_ok=True)
    bench = run_benchmark(args.base, shared_cost=args.shared_cost,
                          mc_cap=args.mc_cap)
    print_benchmark(bench)
    json_path = args.json or str(Path(args.out_dir) / "benchmark.json")
    html_path = str(Path(args.out_dir) / "benchmark.html")
    write_json(bench, json_path)
    write_benchmark_html(bench, html_path)
    _finish(args.out_dir, "benchmark", "apo 0.5.0 — benchmark report",
            serve=not args.no_serve, open_browser=not args.no_open,
            serve_seconds=args.serve_seconds, html_path=html_path)
    return 0 if bench["passed"] == bench["total"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apo",
        description=BANNER + "\n\n"
                    "The tool puts AD + vulnerabilities + cloud + Kubernetes "
                    "+ CI/CD into one typed graph and answers: how connected "
                    "is the attacker to the crown jewels, and what fixes "
                    "sever that connection cheapest? It never scans real "
                    "targets by default — it analyses scanner and collector "
                    "output files (Nessus CSV, BloodHound JSON, cloud IAM "
                    "JSON, K8s/CI-CD JSON, Nmap XML) on synthetic or lab "
                    "data you provide. `apo scan --target` is the one "
                    "exception: it runs Nmap, and only on a target you "
                    "name explicitly, in your own lab or with written "
                    "permission.\n\n"
                    "Every command writes an HTML report AND a PDF report "
                    "into --out-dir, then starts a tiny local server on "
                    "127.0.0.1 and prints the link. Click it: the report "
                    "opens in your default browser. There is no `report` "
                    "command — every scan produces its report.",
        epilog="COMMANDS (exactly seven)\n"
               "  scan        quick audit from an Nmap XML (or a live Nmap run on --target)\n"
               "  aggressive  ONE command that runs everything, skipping nothing\n"
               "  analyze     attack-path analysis on one lab's inputs\n"
               "  enrich      enrich DefectDojo/OpenVAS findings with KEV + EPSS + Metasploit\n"
               "  audit       MSP / small-network audit with white-label client report\n"
               "  ssvc        CISA SSVC v2.0 decision tree with audit trail + --verify\n"
               "  benchmark   ground-truth benchmark labs\n"
               "\n"
               "EXAMPLES\n"
               "  apo scan --input samples/kev/nmap-sample.xml --client \"Acme Corp\"\n"
               "  apo aggressive example.com\n"
               "  apo analyze --ad samples/bloodhound --cloud samples/cloud/aws-iam.json \\\n"
               "      --nessus samples/lab-nessus.csv --data data --config lab/config.json\n"
               "  apo enrich --input samples/kev/defectdojo-sample.csv --format defectdojo\n"
               "  apo audit --input samples/kev/nmap-sample.xml --client \"Acme Corp\"\n"
               "  apo ssvc --input samples/kev/nessus-sample.csv --format nessus\n"
               "  apo benchmark\n"
               "\n"
               "INSTALL\n"
               "  pip install .        # from the project root; then the command is `apo`\n"
               "  python3 main.py ...  # fallback without installing\n"
               "\n"
               + glossary_text(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version",
                        version=f"%(prog)s {VERSION}")
    parser.add_argument("-A", "--aggressive", nargs="?", const="__lab__",
                        default=None, metavar="TARGET",
                        help="Shorthand for the aggressive command: run "
                             "everything on TARGET (or on the lab samples "
                             "when no target is given)")
    # The -A shorthand takes its serve/output flags here (the top level
    # has no subcommand to carry them): `apo -A --no-serve --mc-cap 8000`
    # used to die with "unrecognized arguments". These defaults match
    # the aggressive subcommand's, so -A and `aggressive` behave alike.
    parser.add_argument("--out-dir", default="output", metavar="DIR",
                        help="Directory for the HTML, PDF and JSON reports "
                             "(default: output; also used by -A)")
    parser.add_argument("--no-serve", action="store_true",
                        help="Do not start the localhost server after the "
                             "command (just write the report files; also "
                             "used by -A)")
    parser.add_argument("--no-open", action="store_true",
                        help="Start the localhost server but do not open "
                             "the report in the default browser (also used "
                             "by -A)")
    parser.add_argument("--serve-seconds", type=float, default=None, metavar="N",
                        help="Serve the reports for N seconds, then stop "
                             "(default: serve until Ctrl+C; also used by -A)")
    parser.add_argument("--mc-cap", type=int, default=100000, metavar="N",
                        help="Monte Carlo sample cap (default: 100000; "
                             "also used by -A)")
    sub = parser.add_subparsers(dest="command", metavar="command")

    s = sub.add_parser(
        "scan",
        help="Quick audit from an Nmap XML (or a live Nmap run on --target).",
        description="Quick audit from an Nmap XML file: exposed services, "
                    "outdated service versions and default-credential "
                    "exposure flags, in plain English, with a white-label "
                    "client report and a comparison with the previous "
                    "visit. With --target, runs Nmap on that host first "
                    "(only on systems you own or have written permission "
                    "to test). The audit reads files; it never tries a "
                    "password.",
        epilog="EXAMPLE\n"
               "  apo scan --input samples/kev/nmap-sample.xml --client \"Acme Corp\"\n"
               "  apo scan --target 192.168.1.10 --client \"Acme Corp\"\n"
               "\n"
               "EXPECTED OUTPUT (sample, abbreviated)\n"
               "  Hosts checked, exposed/outdated/default-credential counts,\n"
               "  then: Report files: output/scan.html | output/scan.pdf\n"
               "  and the localhost link to the PDF.\n"
               "\n"
               "EXIT STATUS\n"
               "  0  audit completed; 2  bad input (no file, no target, or Nmap missing)."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    s.add_argument("-i", "--input", default="", metavar="FILE",
                   help="Nmap XML output file (-oX, -sV with version detection)")
    s.add_argument("--target", default="", metavar="HOST",
                   help="Run Nmap on this host first (lab / written "
                        "permission only); use --input instead to audit an "
                        "existing XML file")
    s.add_argument("--client", default="scan-target",
                   help="Client name for the report and visit tracking")
    s.add_argument("--company", default="Synvora IT",
                   help="Your company name for the white-label report")
    s.add_argument("--clients", default="",
                   help="Visit store JSON (default: data/clients.json)")
    s.add_argument("--risks", default="",
                   help="Service-risk knowledge base JSON "
                        "(default: data/service-risks.json)")
    _serve_flags(s)

    a = sub.add_parser(
        "aggressive",
        help="ONE command that runs everything, skipping nothing.",
        description="Aggressive mode: one command that runs everything "
                    "the tool can do — scan + audit + enrich + SSVC + "
                    "analyze + benchmark — skipping nothing, then prints "
                    "the terminal summary and the localhost link to the "
                    "combined PDF report. With --target, the scan step "
                    "runs Nmap on that host (lab / written permission "
                    "only); without it, the lab samples are used. This is "
                    "the main flow for a full run.",
        epilog="EXAMPLE\n"
               "  apo aggressive\n"
               "  apo aggressive example.com\n"
               "\n"
               "EXPECTED OUTPUT (abbreviated)\n"
               "  [1/5] scan + audit ...\n"
               "  [2/5] enrich ...\n"
               "  [3/5] ssvc ...\n"
               "  [4/5] analyze (lab-01, shared-cost) ...\n"
               "  [5/5] benchmark ...\n"
               "  AGGRESSIVE finished: all five modes ran, nothing skipped.\n"
               "  Report files: output/aggressive.html | output/aggressive.pdf\n"
               "\n"
               "EXIT STATUS\n"
               "  0  every mode ran; 1  one or more modes failed (the run "
               "still completes the other modes)."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    a.add_argument("target", nargs="?", default="",
                   help="Target host for the scan step (lab / written "
                        "permission only); omit to use the lab samples")
    a.add_argument("--mc-cap", type=int, default=100000, metavar="N",
                   help="Maximum Monte Carlo samples per crown jewel in "
                        "the analyze step (default 100000)")
    _serve_flags(a)

    p = sub.add_parser(
        "analyze",
        help="Analyse one lab's inputs and print the full report.",
        description="Analyse one lab's inputs: build the unified graph "
                    "(AD + vulnerabilities + cloud + optional K8s/CI-CD), "
                    "score the connection, rank choke points, compute the "
                    "cheapest fix set, measure reachability (Monte Carlo "
                    "estimate with 99% CI + exact value on small graphs + "
                    "rigorous bounds), and compare against the "
                    "BloodHound-only baseline. Prints a terminal report; "
                    "writes JSON, HTML and PDF automatically.",
        epilog="EXAMPLE\n"
               "  apo analyze --ad samples/bloodhound \\\n"
               "      --cloud samples/cloud/aws-iam.json \\\n"
               "      --nessus samples/lab-nessus.csv --data data \\\n"
               "      --config lab/config.json --json output/report.json \\\n"
               "      --html output/report.html\n"
               "\n"
               "EXPECTED OUTPUT (lab-01, abbreviated)\n"
               "  Unified graph: 27 nodes, 38 edges (34 traversable)\n"
               "  Connection score: 2.5000  (route-capacity units)\n"
               "  Cheapest fix set: cost 4 — connection 2.5000 -> 0.0000 "
               "(SEVERED)\n"
               "  Domain Admins: estimate 1.0000  99% CI [0.9925, 1.0000]  "
               "(N=64000)  exact 1.0000\n"
               "\n"
               "EXIT STATUS\n"
               "  0  analysis completed (the report itself states whether "
               "the fix set severs the connection)."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--ad", required=True, metavar="DIR",
                   help="BloodHound collection directory (users.json, "
                        "computers.json, groups.json, domains.json)")
    p.add_argument("--cloud", required=True, metavar="FILE",
                   help="Cloud IAM JSON file (PMapper/Cartography-style)")
    p.add_argument("--nessus", required=True, metavar="FILE",
                   help="Nessus CSV export (Plugin ID, CVE, Host, ...)")
    p.add_argument("--data", required=True, metavar="DIR",
                   help="Data directory holding kev.json, msf-modules.json "
                        "and epss-cache.json")
    p.add_argument("--config", required=True, metavar="FILE",
                   help="Lab config JSON (starts, targets, owned users)")
    p.add_argument("--k8s", default="", metavar="FILE",
                   help="Kubernetes + CI/CD JSON file (optional): service "
                        "accounts, RBAC, IRSA, GitOps, compromised GitHub "
                        "Actions")
    p.add_argument("--shared-cost", action="store_true",
                   help="Also compute the shared-cost fix set: one patch "
                        "removing the same CVE from several hosts, one "
                        "disabled account removing several edges (ILP via "
                        "SciPy/HiGHS when available; greedy fallback with "
                        "a measured optimality gap otherwise)")
    p.add_argument("--json", default="", metavar="FILE",
                   help="Write the full report as JSON to this file "
                        "(default: <out-dir>/analyze.json)")
    p.add_argument("--html", default="", metavar="FILE",
                   help="Write the full report as a styled HTML page to "
                        "this file (default: <out-dir>/analyze.html)")
    p.add_argument("--max-len", type=int, default=12, metavar="N",
                   help="Maximum path length enumerated (v0.1 baseline "
                        "only; default 12)")
    p.add_argument("--limit", type=int, default=2000, metavar="N",
                   help="Maximum paths enumerated (v0.1 baseline only; "
                        "default 2000)")
    p.add_argument("--mc-width", type=float, default=0.02, metavar="W",
                   help="Target full width of the 99%% CI for the "
                        "reachability estimate (default 0.02; 99%% "
                        "needs about 64,000 samples to reach it)")
    p.add_argument("--mc-cap", type=int, default=100000, metavar="N",
                   help="Maximum Monte Carlo samples per crown jewel "
                        "(default 100000)")
    p.add_argument("--mc-seed", type=int, default=20261210, metavar="N",
                   help="Fixed seed for the Monte Carlo estimator: same "
                        "seed, same numbers (default 20261210)")
    _serve_flags(p)

    e = sub.add_parser(
        "enrich",
        help="Enrich DefectDojo/OpenVAS findings with KEV + EPSS + Metasploit.",
        description="Enrich DefectDojo CE / OpenVAS CE findings with KEV "
                    "+ EPSS + Metasploit data and export in "
                    "DefectDojo-compatible import format (CSV / JSON). "
                    "DefectDojo CE does not look KEV/EPSS up (Pro-only); "
                    "Greenbone puts EPSS in the Enterprise feed only — "
                    "this mode fills exactly that gap. The enriched "
                    "findings are ranked KEV-first, then by EPSS. CVSS "
                    "is never shown and never decides a priority.",
        epilog="EXAMPLE\n"
               "  apo enrich --input samples/kev/defectdojo-sample.csv --format defectdojo\n"
               "\n"
               "EXPECTED OUTPUT (abbreviated)\n"
               "  Enriched findings written as a DefectDojo generic-import CSV\n"
               "  and API-style JSON, plus the HTML and PDF reports.\n"
               "\n"
               "EXIT STATUS\n"
               "  0  enrichment completed; 2  bad input."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    e.add_argument("-i", "--input", required=True, metavar="FILE",
                   help="Findings file to enrich")
    e.add_argument("--format", required=True,
                   choices=["nessus", "openvas", "defectdojo"],
                   help="Input format: nessus (CSV), openvas (CSV), "
                        "defectdojo (generic findings CSV)")
    e.add_argument("-o", "--out", default="", metavar="FILE",
                   help="Write enriched findings as a DefectDojo "
                        "generic-import CSV (default: <out-dir>/enrich.csv)")
    e.add_argument("--json", default="", metavar="FILE",
                   help="Write enriched findings as DefectDojo API-style "
                        "JSON (default: <out-dir>/enrich.json)")
    _serve_flags(e)

    u = sub.add_parser(
        "audit",
        help="MSP / small-network audit with white-label client report.",
        description="Small-network / MSP audit from an Nmap XML (-oX, "
                    "-sV): exposed services, outdated service versions "
                    "and default-credential exposure flags, in plain "
                    "English, with multi-client visit tracking. The "
                    "report is white-label (your company name on it) "
                    "and includes the all-clients visit history — the "
                    "old `report` subcommand's output, folded in. The "
                    "audit reads the XML you provide — it never scans "
                    "anything itself and never tries a password.",
        epilog="EXAMPLE\n"
               "  apo audit --input samples/kev/nmap-sample.xml --client \"Acme Corp\"\n"
               "\n"
               "EXPECTED OUTPUT (abbreviated)\n"
               "  Hosts checked, exposed/outdated/default-credential counts,\n"
               "  then: Report files: output/audit.html | output/audit.pdf\n"
               "  and the localhost link to the PDF.\n"
               "\n"
               "EXIT STATUS\n"
               "  0  audit completed; 2  bad input."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    u.add_argument("-i", "--input", required=True, metavar="FILE",
                   help="Nmap XML output (-oX, -sV with version detection)")
    u.add_argument("--client", required=True,
                   help="Client name (for tracking)")
    u.add_argument("--company", default="Synvora IT",
                   help="Your company name for the white-label report "
                        "(default: Synvora IT)")
    u.add_argument("--clients", default="",
                   help="Visit store JSON (default: data/clients.json)")
    u.add_argument("--risks", default="",
                   help="Service-risk knowledge base JSON "
                        "(default: data/service-risks.json)")
    _serve_flags(u)

    v = sub.add_parser(
        "ssvc",
        help="CISA SSVC v2.0 decision tree with audit trail + --verify.",
        description="CISA SSVC v2.0 prioritisation with a hashed, "
                    "reproducible snapshot and an audit trail (DORA / "
                    "PCI / BOD 19-02 evidence). Four decision points — "
                    "exploitation, automatable, technical impact, mission "
                    "prevalence — become Act / Attend / Track* / Track. "
                    "The decision points are heuristics unless overridden "
                    "(--decisions); overrides are recorded in the trail. "
                    "--verify checks a previously written trail and exits.",
        epilog="EXAMPLE\n"
               "  apo ssvc --input samples/kev/nessus-sample.csv --format nessus\n"
               "  apo ssvc --verify output/ssvc-trail.json\n"
               "\n"
               "EXPECTED OUTPUT (abbreviated)\n"
               "  Decisions: Act / Attend / Track* / Track counts, then:\n"
               "  Report files: output/ssvc.html | output/ssvc.pdf\n"
               "  and the localhost link to the PDF.\n"
               "\n"
               "EXIT STATUS\n"
               "  0  prioritisation completed (or the trail verifies); "
               "1  the trail fails verification; 2  bad input."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    v.add_argument("-i", "--input", default="", metavar="FILE",
                   help="Scanner output file (nessus/openvas CSV, nmap XML)")
    v.add_argument("--format", default=None, choices=["nessus", "openvas", "nmap"],
                   help="Input format: nessus (CSV), openvas (CSV), nmap (XML)")
    v.add_argument("--mission", default="Support",
                   choices=["Minimal", "Support", "Essential"],
                   help="Mission prevalence for all hosts (default: Support)")
    v.add_argument("--mission-file", default=None, metavar="FILE",
                   help="JSON {host: mission-level} for per-asset prevalence")
    v.add_argument("--decisions", default=None, metavar="FILE",
                   help="JSON {CVE: {exploitation/automatable/tech_impact/mission}} "
                        "analyst overrides (recorded in the trail)")
    v.add_argument("-o", "--out", default="", metavar="FILE",
                   help="Write the audit trail JSON (with snapshot hash) "
                        "to this path (default: <out-dir>/ssvc-trail.json)")
    v.add_argument("--json", default="", metavar="FILE",
                   help="Write SSVC decisions as JSON to this path "
                        "(default: <out-dir>/ssvc.json)")
    v.add_argument("--verify", default="", metavar="FILE",
                   help="Verify a previously written audit trail file and exit")
    _serve_flags(v)

    b = sub.add_parser(
        "benchmark",
        help="Run all labelled benchmark labs and check ground truth.",
        description="Run every labelled benchmark lab (lab-01-corp, "
                    "lab-02-k8s-cicd, lab-03-decoy) and compare the "
                    "results against the pinned ground truth in each "
                    "lab's ground-truth.json: path counts, connection "
                    "fix cost, most-likely probability, top choke edge, "
                    "and the reachability measurement (exact inside the "
                    "99% CI, bounds containing the exact value, estimate "
                    "close to the exact value). This is the seed of the "
                    "public ground-truth benchmark: no such benchmark "
                    "exists in the open, so the labs, the inputs and the "
                    "expected numbers are all shipped in this repo for "
                    "anyone to reproduce or beat.",
        epilog="EXAMPLE\n"
               "  apo benchmark --shared-cost --json output/benchmark.json\n"
               "\n"
               "EXPECTED OUTPUT (abbreviated)\n"
               "  [PASS] lab-01-corp: 27 nodes, 34 traversable edges\n"
               "  [PASS] lab-02-k8s-cicd: 35 nodes, 46 traversable edges\n"
               "  [PASS] lab-03-decoy: 9 nodes, 9 traversable edges\n"
               "  Benchmark: 3/3 labs pass.\n"
               "\n"
               "EXIT STATUS\n"
               "  0  all labs pass; 1  one or more labs fail."
               + GLOSSARY_POINTER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    b.add_argument("--base", default=".", metavar="DIR",
                   help="Project root directory (default: current "
                        "directory)")
    b.add_argument("--shared-cost", action="store_true",
                   help="Also run the shared-cost ILP on each lab")
    b.add_argument("--mc-cap", type=int, default=100000, metavar="N",
                   help="Monte Carlo sample cap per lab (default: 100000; "
                        "smaller is faster and the 99%% CI gets wider)")
    b.add_argument("--json", default="", metavar="FILE",
                   help="Write the benchmark report as JSON to this file "
                        "(default: <out-dir>/benchmark.json)")
    _serve_flags(b)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # -A / --aggressive shorthand: no subcommand needed. The serve and
    # output flags come from the top-level parser (see build_parser),
    # so `apo -A --no-serve` works; they are NOT reset here.
    if getattr(args, "aggressive", None) is not None and not args.command:
        args.target = "" if args.aggressive == "__lab__" else args.aggressive
        print(BANNER)
        return cmd_aggressive(args)
    if not args.command:
        parser.error("a command is required (see `apo --help`)")
    print(BANNER)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "aggressive":
        return cmd_aggressive(args)
    if args.command == "analyze":
        return cmd_analyze(args)
    if args.command == "enrich":
        return cmd_enrich(args)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "ssvc":
        return cmd_ssvc(args)
    if args.command == "benchmark":
        return cmd_benchmark(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
