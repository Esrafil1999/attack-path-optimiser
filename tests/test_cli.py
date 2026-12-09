"""Tests for the CLI help system (v0.5): every command and flag must
be discoverable from --help alone.

argparse exits via SystemExit(0) on --help/--version, so the tests
capture stdout and check the text. The expected-output examples in
the help text are checked against the real tool output in the
integration tests (test_lab / test_benchmark), not here.
"""

import contextlib
import io
import unittest

from apo.cli import VERSION, main


def _run_help(argv):
    """Run main() with argv, capturing stdout; returns the text.

    --help and --version exit with SystemExit(0); argparse errors
    exit with SystemExit(2) — the tests only call valid help
    invocations, so a non-zero exit is a failure.
    """
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            main(argv)
    except SystemExit as exc:
        assert exc.code == 0, f"main({argv}) exited with {exc.code}"
    return buf.getvalue()


class TestTopLevelHelp(unittest.TestCase):
    def test_help_lists_all_seven_subcommands(self):
        text = _run_help(["--help"])
        for cmd in ("scan", "aggressive", "analyze", "enrich", "audit",
                    "ssvc", "benchmark"):
            self.assertIn(cmd, text, f"{cmd} missing from --help")
        self.assertIn("Attack-Path Optimiser", text)
        self.assertIn(VERSION, text)

    def test_help_has_no_report_subcommand(self):
        # v0.5 removed the `report` command: every command writes its
        # own report. The word "report" still appears in prose, so
        # check the subcommand list specifically.
        text = _run_help(["--help"])
        self.assertNotIn("  report ", text)
        self.assertNotIn("\n  report\n", text)

    def test_version_flag(self):
        text = _run_help(["--version"])
        self.assertIn(VERSION, text)
        self.assertIn("apo", text)

    def test_help_shows_examples(self):
        text = _run_help(["--help"])
        self.assertIn("apo analyze", text)
        self.assertIn("apo benchmark", text)
        self.assertIn("apo aggressive", text)
        self.assertIn("pip install .", text)
        scan_help = _run_help(["scan", "--help"])
        self.assertIn("apo --help", scan_help)

    def test_help_contains_glossary(self):
        text = _run_help(["--help"])
        for term in ("fix cost", "connection score", "probability",
                     "choke point", "crown jewel", "99% CI",
                     "KEV urgency", "localhost link"):
            self.assertIn(term, text, f"glossary term {term!r} missing")


class TestAnalyzeHelp(unittest.TestCase):
    def test_every_flag_documented(self):
        text = _run_help(["analyze", "--help"])
        for flag in ("--ad", "--cloud", "--nessus", "--data", "--config",
                     "--k8s", "--shared-cost", "--json", "--html",
                     "--max-len", "--limit", "--mc-width", "--mc-cap",
                     "--mc-seed"):
            self.assertIn(flag, text, f"{flag} missing from analyze --help")

    def test_help_states_99_percent_ci(self):
        text = _run_help(["analyze", "--help"])
        self.assertIn("99%", text)
        self.assertNotIn("95%", text)

    def test_help_has_example_and_expected_output(self):
        text = _run_help(["analyze", "--help"])
        self.assertIn("EXAMPLE", text)
        self.assertIn("EXPECTED OUTPUT", text)
        self.assertIn("Connection score", text)
        self.assertIn("99% CI", text)


class TestBenchmarkHelp(unittest.TestCase):
    def test_benchmark_flags_documented(self):
        text = _run_help(["benchmark", "--help"])
        for flag in ("--base", "--shared-cost", "--json"):
            self.assertIn(flag, text, f"{flag} missing from benchmark --help")

    def test_benchmark_help_has_example_and_exit_status(self):
        text = _run_help(["benchmark", "--help"])
        self.assertIn("EXAMPLE", text)
        self.assertIn("EXIT STATUS", text)
        self.assertIn("3/3 labs pass", text)


class TestVersionConsistent(unittest.TestCase):
    def test_version_is_0_5_0(self):
        self.assertEqual(VERSION, "0.5.0")


if __name__ == "__main__":
    unittest.main()
