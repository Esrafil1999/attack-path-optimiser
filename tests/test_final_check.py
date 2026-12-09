#!/usr/bin/env python3
"""Final-check tests (v0.5-final audit, 2026-12-10): the bugs found in
the last code audit, each pinned by a regression test.

- KEV overdue comparison uses today's date, not a hard-coded one.
- A graph whose only paths use structural (unfixable) edges is
  reported as "cannot be severed", not a traceback (analyze +
  print_report + write_html_report all run).
- An already-disconnected graph (connection 0, cost per connection
  undefined) renders without crashing.
- `apo -A` accepts the serve flags (--no-serve, --no-open, --out-dir,
  --serve-seconds, --mc-cap) instead of dying with "unrecognized
  arguments".
- No "kevprioritizer" branding survives in apo/*.py; the internal
  `report` subcommand is gone from apo/kev.py.
- Duplicate Nessus rows (same CVE + host) create one EXPLOITS edge,
  not twins.
- Benchmark printing tolerates labs with no most-likely path
  (most_likely_probability / shortest_len None).

Run from the repo root:
    python3 -m unittest tests.test_final_check -v
"""
import contextlib
import datetime
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from apo import kev as kp  # noqa: E402
from apo.cli import analyze, main  # noqa: E402
from apo.graph import Edge  # noqa: E402
from apo.ingest import build_unified_graph  # noqa: E402
from apo.probability import path_kev_urgency  # noqa: E402
from apo.report import (  # noqa: E402
    print_report, write_benchmark_html, write_html_report)
from apo.cli import print_benchmark  # noqa: E402


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def _minimal_lab(td: Path, structural_edges):
    """A tiny lab in a temp dir: empty AD/cloud/Nessus inputs plus the
    given structural edges. Returns (ad_dir, cloud, nessus, config)."""
    ad_dir = td / "ad"
    ad_dir.mkdir()
    for name in ("users", "computers", "groups", "domains"):
        _write_json(ad_dir / f"{name}.json", {"data": []})
    cloud = td / "cloud.json"
    _write_json(cloud, {"principals": [], "resources": [], "access": [],
                        "assume_role": [], "leaked_credentials": []})
    nessus = td / "nessus.csv"
    nessus.write_text(
        "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name,Synopsis,"
        "Solution,Plugin Output\n", encoding="utf-8")
    config = td / "config.json"
    _write_json(config, {
        "attacker_node": "attacker",
        "crown_jewels": ["Domain Admins"],
        "domain": "TEST.LOCAL",
        "owned_users": [],
        "structural_edges": structural_edges,
    })
    return str(ad_dir), str(cloud), str(nessus), str(config)


class TestKevUrgencyUsesToday(unittest.TestCase):
    def test_overdue_is_relative_to_today(self):
        yesterday = (datetime.date.today()
                     - datetime.timedelta(days=1)).isoformat()
        tomorrow = (datetime.date.today()
                    + datetime.timedelta(days=1)).isoformat()
        kev_records = {
            "CVE-2021-44228": {"due": yesterday, "ransomware": True},
            "CVE-2020-1234": {"due": tomorrow, "ransomware": False},
        }
        path = [Edge("attacker", "WEB01", "EXPLOITS", cost=2,
                     meta={"cve": "CVE-2021-44228"}),
                Edge("WEB01", "DC01", "ADMIN_TO", cost=2,
                     meta={"cve": "CVE-2020-1234"})]
        urg = path_kev_urgency(path, kev_records)
        self.assertEqual(urg["earliest_due"], yesterday)
        self.assertEqual(urg["overdue"], ["CVE-2021-44228"])
        self.assertEqual(urg["ransomware"], ["CVE-2021-44228"])
        # A due date in the future is never overdue — this is what a
        # hard-coded analysis date got wrong the day after it was set.
        self.assertNotIn("CVE-2020-1234", urg["overdue"])


class TestUnseverableGraph(unittest.TestCase):
    def test_analyze_reports_cannot_be_severed(self):
        with tempfile.TemporaryDirectory() as td:
            ad, cloud, nessus, config = _minimal_lab(
                Path(td), [{"src": "attacker", "dst": "Domain Admins",
                            "kind": "IS_DC_FOR",
                            "fix": "Structural: the domain controller is the domain.",
                            "label": "attacker is DC for TEST.LOCAL"}])
            report = analyze(ad, cloud, nessus, str(REPO / "data"), config,
                             shared_cost=True, mc_cap=8000)
            # One path, and it can only be cut by a structural edge.
            self.assertEqual(len(report["paths"]), 1)
            self.assertFalse(report["min_cut"]["severable"])
            self.assertFalse(report["connection"]["fixset"]["severable"])
            self.assertFalse(report["connection"]["greedy_connection"]["severable"])
            self.assertIsNone(report["connection"]["fixset"]["cost"])
            self.assertIsNone(report["shared_cost"]["cost"])
            self.assertFalse(report["shared_cost"]["severed"])
            # The reports render instead of crashing.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                print_report(report)
            self.assertIn("No finite fix set", out.getvalue())
            html_path = Path(td) / "report.html"
            write_html_report(report, str(html_path))
            self.assertIn("No finite fix set",
                          html_path.read_text(encoding="utf-8"))

    def test_disconnected_graph_renders(self):
        with tempfile.TemporaryDirectory() as td:
            # No structural edges, no paths at all: connection 0, so
            # cost per unit of connection is undefined (None).
            ad, cloud, nessus, config = _minimal_lab(Path(td), [])
            report = analyze(ad, cloud, nessus, str(REPO / "data"), config,
                             mc_cap=8000)
            self.assertEqual(report["connection"]["score"], 0.0)
            self.assertIsNone(
                report["connection"]["fixset"]["cost_per_connection"])
            self.assertIsNone(report["shortest_len"])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                print_report(report)
            self.assertNotIn("None steps", out.getvalue())
            html_path = Path(td) / "report.html"
            write_html_report(report, str(html_path))
            self.assertIn("no path",
                          html_path.read_text(encoding="utf-8"))


class TestAggressiveShorthandFlags(unittest.TestCase):
    def test_dash_A_accepts_serve_flags(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "aggr"
            code = main(["-A", "--no-serve", "--no-open",
                         "--out-dir", str(out), "--mc-cap", "8000"])
            self.assertEqual(code, 0)
            self.assertTrue((out / "aggressive.pdf").exists())


class TestNoKevprioritizerBranding(unittest.TestCase):
    def test_no_stale_tool_name_in_sources(self):
        for path in sorted((REPO / "apo").glob("*.py")):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("kevprioritizer", text, path.name)
            self.assertNotIn("kevprioritizer/0.1", text, path.name)
            self.assertNotIn("KEV Prioritizer enrichment", text, path.name)
        # The User-Agent sent on KEV/EPSS refresh is the tool's own name.
        kev_src = (REPO / "apo" / "kev.py").read_text(encoding="utf-8")
        self.assertIn('"apo/0.5.0"', kev_src)
        self.assertIn('"tool": "apo"', kev_src)

    def test_no_report_subcommand_in_kev(self):
        self.assertNotIn("report", kp.SUBCOMMANDS)
        self.assertNotIn("report", kp._COMMANDS)
        self.assertFalse(hasattr(kp, "cmd_report"))


class TestIngestDedupe(unittest.TestCase):
    def test_duplicate_nessus_rows_make_one_exploit_edge(self):
        with tempfile.TemporaryDirectory() as td:
            dup = Path(td) / "dup.csv"
            src = (REPO / "samples" / "lab-nessus.csv").read_text(
                encoding="utf-8")
            lines = src.splitlines()
            # The Log4Shell row twice: same CVE on the same host.
            dup.write_text("\n".join(lines + [lines[1]]) + "\n",
                           encoding="utf-8")
            graph, _ctx = build_unified_graph(
                str(REPO / "samples" / "bloodhound"),
                str(REPO / "samples" / "cloud" / "aws-iam.json"),
                str(dup), str(REPO / "data"),
                json.loads((REPO / "lab" / "config.json").read_text(
                    encoding="utf-8")))
            exploits = [e for e in graph.traversable_edges()
                        if e.kind == "EXPLOITS"
                        and e.meta.get("cve") == "CVE-2021-44228"]
            self.assertEqual(len(exploits), 1)
            prov = [e for e in graph.edges
                    if e.kind == "HAS_VULN"
                    and e.dst == "CVE-2021-44228"]
            self.assertEqual(len(prov), 1)


class TestBenchmarkNoneFormatting(unittest.TestCase):
    def test_benchmark_with_no_paths_renders(self):
        bench = {"tool": "attack-path-optimiser", "version": "0.5.0",
                 "passed": 0, "total": 1,
                 "labs": [{"lab": "lab-empty", "nodes": 1,
                           "traversable_edges": 0,
                           "paths_enumerated_v01": 0,
                           "connection_score": 0.0,
                           "connection_fix_cost": None,
                           "most_likely_probability": None,
                           "most_likely_steps": None,
                           "shortest_len": None,
                           "baseline_paths": 0,
                           "reachability": {},
                           "checks": {"paths": False},
                           "passed": False}]}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            print_benchmark(bench)
        self.assertIn("n/a", out.getvalue())
        self.assertNotIn("None", out.getvalue())
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "bench.html"
            with contextlib.redirect_stdout(io.StringIO()):
                write_benchmark_html(bench, str(html_path))
            doc = html_path.read_text(encoding="utf-8")
            self.assertIn("n/a", doc)
            self.assertNotIn("None", doc)


if __name__ == "__main__":
    unittest.main()
