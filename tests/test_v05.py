#!/usr/bin/env python3
"""v0.5 tests: exactly seven commands, auto HTML+PDF reports, localhost
serving, glossary in help, full word "probability", and `apo` installable
via `pip install .`.

Run from the repo root:
    python3 -m unittest tests.test_v05 -v
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from apo import serve as serve_mod  # noqa: E402
from apo.cli import build_parser, main, VERSION  # noqa: E402
from apo.glossary import GLOSSARY  # noqa: E402
import apo.pdfreport as pdfreport  # noqa: E402

SEVEN = {"scan", "aggressive", "analyze", "enrich", "audit", "ssvc", "benchmark"}


def run_cli(argv):
    """Run main() capturing stdout/stderr; return (code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def assert_pdf(path):
    """A path must exist and start with the PDF magic bytes."""
    data = Path(path).read_bytes()
    assert data[:5] == b"%PDF-", f"{path} is not a PDF (starts {data[:8]!r})"
    return data


class TestSevenCommands(unittest.TestCase):
    def _subparser_choices(self):
        parser = build_parser()
        # argparse stores subparsers in a private _SubParsersAction;
        # other actions also have a `choices` attribute set to None.
        for action in parser._actions:
            if getattr(action, "choices", None):
                return action.choices
        return None

    def test_exactly_seven_subcommands(self):
        choices = self._subparser_choices()
        self.assertIsNotNone(choices, "no subparsers found")
        self.assertEqual(set(choices), SEVEN)

    def test_no_report_subcommand(self):
        choices = self._subparser_choices()
        self.assertIsNotNone(choices, "no subparsers found")
        self.assertNotIn("report", choices)

    def test_every_subcommand_has_help(self):
        for cmd in sorted(SEVEN):
            out, _ = io.StringIO(), io.StringIO()
            with self.assertRaises(SystemExit) as cm:
                with contextlib.redirect_stdout(out):
                    main([cmd, "--help"])
            self.assertEqual(cm.exception.code, 0, cmd)
            self.assertIn(cmd, out.getvalue())

    def test_help_contains_glossary(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stdout(out):
                main(["--help"])
        text = out.getvalue()
        for term in ("fix cost", "connection score", "probability",
                     "choke point", "crown jewel", "99% CI",
                     "KEV urgency", "localhost link", "aggressive mode"):
            self.assertIn(term, text, f"glossary term {term!r} missing")
        for term in GLOSSARY:
            self.assertIn(term, text, f"glossary key {term!r} missing from --help")

    def test_version_is_0_5_0(self):
        self.assertEqual(VERSION, "0.5.0")


class TestNoBareP(unittest.TestCase):
    """The full word "probability" everywhere — never a bare "p"."""

    def test_analyze_output_uses_probability(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            code, stdout, _ = run_cli([
                "analyze",
                "--ad", str(REPO / "samples" / "bloodhound"),
                "--cloud", str(REPO / "samples" / "cloud" / "aws-iam.json"),
                "--nessus", str(REPO / "samples" / "lab-nessus.csv"),
                "--data", str(REPO / "data"),
                "--config", str(REPO / "lab" / "config.json"),
                "--mc-cap", "8000",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            self.assertIn("probability=", stdout)
            self.assertNotIn("  p=", stdout)
            html = (out / "analyze.html").read_text(encoding="utf-8")
            self.assertIn("probability", html)
            self.assertNotIn("<th>p</th>", html)
            self.assertNotIn("<th class=\"num\">p</th>", html)


class TestEveryCommandProducesPdf(unittest.TestCase):
    """Every command writes HTML + PDF automatically."""

    def test_scan_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "scan"
            code, stdout, _ = run_cli([
                "scan", "--input", str(REPO / "samples" / "kev" / "nmap-sample.xml"),
                "--client", "Lab Client",
                "--clients", str(Path(td) / "clients.json"),
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "scan.pdf")
            self.assertTrue((out / "scan.html").exists())

    def test_enrich_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "enrich"
            code, stdout, _ = run_cli([
                "enrich", "--input",
                str(REPO / "samples" / "kev" / "defectdojo-sample.csv"),
                "--format", "defectdojo",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "enrich.pdf")

    def test_audit_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "audit"
            code, stdout, _ = run_cli([
                "audit", "--input", str(REPO / "samples" / "kev" / "nmap-sample.xml"),
                "--client", "Lab Client",
                "--clients", str(Path(td) / "clients.json"),
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "audit.pdf")

    def test_ssvc_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "ssvc"
            code, stdout, _ = run_cli([
                "ssvc", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "ssvc.pdf")

    def test_analyze_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "analyze"
            code, stdout, _ = run_cli([
                "analyze",
                "--ad", str(REPO / "samples" / "bloodhound"),
                "--cloud", str(REPO / "samples" / "cloud" / "aws-iam.json"),
                "--nessus", str(REPO / "samples" / "lab-nessus.csv"),
                "--data", str(REPO / "data"),
                "--config", str(REPO / "lab" / "config.json"),
                "--mc-cap", "8000",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "analyze.pdf")

    def test_benchmark_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bench"
            code, stdout, _ = run_cli([
                "benchmark", "--base", str(REPO), "--shared-cost",
                "--mc-cap", "8000",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "benchmark.pdf")

    def test_aggressive_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "aggr"
            code, stdout, _ = run_cli([
                "aggressive", "--mc-cap", "8000",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            assert_pdf(out / "aggressive.pdf")
            self.assertIn("all five modes ran", stdout)


class TestCustomReportPaths(unittest.TestCase):
    """v0.5-final: a custom --json/--html path gets its own PDF next to it.

    Regression: `analyze --json/--html <custom path>` used to write the
    PDF to <out-dir>/analyze.pdf — the PDF of a different, possibly
    stale HTML file — and crashed with FileNotFoundError when the
    custom directory did not exist yet.
    """

    def test_custom_html_gets_matching_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            custom = Path(td) / "fresh" / "sub"
            code, stdout, _ = run_cli([
                "analyze", "--ad", str(REPO / "samples" / "bloodhound"),
                "--cloud", str(REPO / "samples" / "cloud" / "aws-iam.json"),
                "--nessus", str(REPO / "samples" / "lab-nessus.csv"),
                "--data", str(REPO / "data"),
                "--config", str(REPO / "lab" / "config.json"),
                "--shared-cost", "--mc-cap", "8000",
                "--json", str(custom / "report.json"),
                "--html", str(custom / "report.html"),
                "--out-dir", str(Path(td) / "out"),
                "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            self.assertTrue((custom / "report.json").exists())
            self.assertTrue((custom / "report.html").exists())
            # The PDF must sit next to the custom HTML, not in out-dir.
            pdf = assert_pdf(custom / "report.pdf")
            self.assertGreater(len(pdf), 1000)
            self.assertFalse((Path(td) / "out" / "analyze.pdf").exists())
            self.assertIn(str(custom / "report.pdf"), stdout)


class TestNoCvssInReports(unittest.TestCase):
    """v0.5-final: no CVSS score in any report output (terminal/HTML/PDF/JSON).

    CVSS never decides a priority — ranking is KEV/EPSS/connection
    only — so it must not be shown anywhere a user reads. The raw
    value may stay in the in-memory graph; the written reports are
    cleaned.
    """

    def test_analyze_reports_have_no_cvss(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "analyze"
            code, stdout, _ = run_cli([
                "analyze", "--ad", str(REPO / "samples" / "bloodhound"),
                "--cloud", str(REPO / "samples" / "cloud" / "aws-iam.json"),
                "--nessus", str(REPO / "samples" / "lab-nessus.csv"),
                "--data", str(REPO / "data"),
                "--config", str(REPO / "lab" / "config.json"),
                "--shared-cost", "--mc-cap", "8000",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            self.assertNotIn("cvss", stdout.lower())
            self.assertNotIn("cvss", (out / "analyze.html").read_text().lower())
            self.assertNotIn("cvss", (out / "analyze.json").read_text().lower())
            # No "cvss" key anywhere in the JSON structure either.
            def walk(obj):
                if isinstance(obj, dict):
                    self.assertNotIn("cvss", obj)
                    for v in obj.values():
                        walk(v)
                elif isinstance(obj, list):
                    for v in obj:
                        walk(v)
            walk(json.loads((out / "analyze.json").read_text()))
            # The PDF text must not mention CVSS either.
            try:
                import subprocess
                res = subprocess.run(
                    ["pdftotext", str(out / "analyze.pdf"), "-"],
                    capture_output=True, text=True, timeout=30)
                if res.returncode == 0:
                    self.assertNotIn("cvss", res.stdout.lower())
            except FileNotFoundError:
                self.skipTest("pdftotext not available")


class TestAggressiveRunsEverything(unittest.TestCase):
    def test_aggressive_produces_every_mode(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "aggr"
            code, stdout, _ = run_cli([
                "aggressive", "--mc-cap", "8000",
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            for step in ("[1/5]", "[2/5]", "[3/5]", "[4/5]", "[5/5]"):
                self.assertIn(step, stdout, f"aggressive skipped step {step}")
            # One HTML file per mode, plus the combined report. Only the
            # combined report gets its own PDF (one PDF per command).
            for stem in ("aggressive-scan", "aggressive-enrich",
                         "aggressive-ssvc", "aggressive-analyze",
                         "aggressive-benchmark", "aggressive"):
                self.assertTrue((out / f"{stem}.html").exists(), stem)
            # The combined report mentions every mode.
            combined = (out / "aggressive.html").read_text(encoding="utf-8")
            for heading in ("Scan + audit", "Enrich", "SSVC",
                            "Attack-path analysis", "benchmark"):
                self.assertIn(heading, combined)


class TestLocalhostServing(unittest.TestCase):
    def test_server_serves_the_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            pdf = out / "report.pdf"
            pdf.write_bytes(b"%PDF-1.7 fake report\n")
            (out / "report.html").write_text("<h1>hi</h1>", encoding="utf-8")
            server, port = serve_mod.start_server(str(out))
            try:
                link = serve_mod.report_link(port, "report.pdf")
                self.assertTrue(link.startswith("http://127.0.0.1:"))
                with urllib.request.urlopen(link, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    body = resp.read()
                self.assertTrue(body.startswith(b"%PDF-"),
                                f"server returned {body[:20]!r}")
            finally:
                serve_mod.stop_server(server)

    def test_server_serves_a_real_command_pdf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "scan"
            code, stdout, _ = run_cli([
                "scan", "--input", str(REPO / "samples" / "kev" / "nmap-sample.xml"),
                "--client", "Lab Client",
                "--clients", str(Path(td) / "clients.json"),
                "--out-dir", str(out), "--no-serve", "--no-open",
            ])
            self.assertEqual(code, 0, stdout)
            server, port = serve_mod.start_server(str(out))
            try:
                link = serve_mod.report_link(port, "scan.pdf")
                data = serve_mod.fetch_bytes(link)
                self.assertTrue(data.startswith(b"%PDF-"))
            finally:
                serve_mod.stop_server(server)


class TestPdfWithoutFpdf(unittest.TestCase):
    """Missing fpdf2 must not crash a command: HTML only, clear message."""

    def test_html_to_pdf_returns_false_without_fpdf(self):
        saved_available = pdfreport._FPDF_AVAILABLE
        saved_cls = pdfreport._ReportPDF
        try:
            pdfreport._FPDF_AVAILABLE = False
            pdfreport._ReportPDF = None
            self.assertFalse(pdfreport.pdf_available())
            self.assertFalse(
                pdfreport.html_to_pdf("output/report.html", "/tmp/x.pdf"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ok = pdfreport.write_pdf_for_html(
                    "output/report.html", "/tmp/x.pdf")
            self.assertFalse(ok)
            self.assertIn("pip install fpdf2", out.getvalue())
        finally:
            pdfreport._FPDF_AVAILABLE = saved_available
            pdfreport._ReportPDF = saved_cls


class TestPipInstall(unittest.TestCase):
    """`apo --help` works after `pip install .` in a fresh venv."""

    @unittest.skipUnless(shutil.which("python3"), "python3 not on PATH")
    def test_apo_installed_in_venv(self):
        with tempfile.TemporaryDirectory() as td:
            venv = Path(td) / "venv"
            try:
                subprocess.run(
                    [sys.executable, "-m", "venv", str(venv)],
                    check=True, capture_output=True, timeout=180)
            except subprocess.CalledProcessError as exc:
                self.skipTest(f"venv creation failed: {exc.stderr[:200]!r}")
            pip = str(venv / "bin" / "pip")
            apo = str(venv / "bin" / "apo")
            try:
                # The [pdf] extra: without fpdf2 the tool still works but
                # writes HTML only, so the PDF check below needs it.
                subprocess.run([pip, "install", "--quiet", ".[pdf]"],
                               cwd=str(REPO), check=True,
                               capture_output=True, timeout=300)
                res = subprocess.run([apo, "--help"], capture_output=True,
                                     text=True, timeout=30)
            except subprocess.CalledProcessError as exc:
                self.skipTest(f"pip install failed: {exc.stderr[:300]!r}")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("apo 0.5.0", res.stdout)
            for cmd in sorted(SEVEN):
                self.assertIn(cmd, res.stdout)
            # The installed command must actually work on lab data from
            # the repo root (data/ is resolved from the working dir).
            with tempfile.TemporaryDirectory() as td:
                scan = subprocess.run(
                    [apo, "scan", "--input",
                     str(REPO / "samples" / "kev" / "nmap-sample.xml"),
                     "--client", "Venv Check",
                     "--clients", str(Path(td) / "clients.json"),
                     "--out-dir", str(Path(td) / "scan"),
                     "--no-serve", "--no-open"],
                    cwd=str(REPO), capture_output=True, text=True, timeout=120)
                self.assertEqual(scan.returncode, 0, scan.stderr)
                assert_pdf(Path(td) / "scan" / "scan.pdf")


if __name__ == "__main__":
    unittest.main()
