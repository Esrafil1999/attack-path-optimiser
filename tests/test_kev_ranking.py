#!/usr/bin/env python3
"""Tests for the vendored KEV engine (apo/kev.py; ex kevprioritizer v0.2).

Run from the repo root:
    python3 -m unittest discover -s tests -v

The exact-order tests use the REAL bundled data files (data/kev.json,
data/epss-cache.json, data/msf-modules.json) and the synthetic samples.
They are regression tests: the ranked order was verified by hand against
the live CISA KEV catalog and the FIRST EPSS API on 2026-12-09 and is
recorded in REPORT.md. If a data refresh changes an EPSS value or a KEV
due date, these tests will fail on purpose — re-verify the order against
the live feeds before updating the expectations.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))


from apo import kev as kp  # noqa: E402

# Point the vendored KEV engine at the merged project data/.
kp.BASE_DIR = REPO


def run_main(argv):
    """Run main() capturing stdout/stderr; return (code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = kp.main(argv)
    return code, out.getvalue(), err.getvalue()


def ranked_json(tmpdir, sample, fmt):
    """Run the tool offline on a sample and return the parsed JSON output."""
    out = Path(tmpdir) / f"{sample}.ranked.json"
    code, stdout, _ = run_main([
        "--input", str(REPO / "samples" / "kev" / sample),
        "--format", fmt, "--offline", "--json", str(out),
    ])
    assert code == 0, f"main() failed ({code}): {stdout}"
    return json.loads(out.read_text(encoding="utf-8"))


class TestExactOrder(unittest.TestCase):
    """Regression: the exact ranked order for every sample input."""

    def test_nessus_exact_order(self):
        with tempfile.TemporaryDirectory() as td:
            rows = ranked_json(td, "nessus-sample.csv", "nessus")
        got = [(r["cve"], r["priority"]) for r in rows]
        self.assertEqual(got, [
            ("CVE-2021-44228", "P1 FIX NOW"),   # Log4Shell, KEV due 2021-12-24
            ("CVE-2019-0708", "P1 FIX NOW"),    # BlueKeep, KEV due 2022-05-03
            ("CVE-2017-0144", "P1 FIX NOW"),    # EternalBlue, KEV due 2022-08-10
            ("CVE-2023-23397", "P1 FIX NOW"),   # Outlook, KEV due 2023-04-04
            ("CVE-2024-21893", "P1 FIX NOW"),   # Ivanti, KEV due 2024-02-02
            ("CVE-2023-48795", "P2 FIX SOON"),  # Terrapin, EPSS 0.944, CVSS 5.9
            ("CVE-2023-25194", "P2 FIX SOON"),  # Kafka, EPSS 0.932
            ("CVE-2024-3094", "P2 FIX SOON"),   # xz backdoor, EPSS 0.909
            ("CVE-2021-31805", "P2 FIX SOON"),  # Struts2, EPSS 0.854
            ("CVE-2022-24713", "P3 FIX NEXT"),  # moment.js, EPSS 0.145
            ("CVE-2021-33503", "P4 TRACK"),     # urllib3, EPSS 0.029
            (None, "P4 TRACK"),                 # TLS 1.0, no CVE
        ])
        tiers = [r["priority"] for r in rows]
        self.assertEqual(tiers.count("P1 FIX NOW"), 5)
        self.assertEqual(tiers.count("P2 FIX SOON"), 4)
        self.assertEqual(tiers.count("P3 FIX NEXT"), 1)
        self.assertEqual(tiers.count("P4 TRACK"), 2)

    def test_nmap_exact_order(self):
        with tempfile.TemporaryDirectory() as td:
            rows = ranked_json(td, "nmap-sample.xml", "nmap")
        got = [(r["cve"], r["priority"]) for r in rows]
        self.assertEqual(got, [
            ("CVE-2021-44228", "P1 FIX NOW"),   # Log4Shell
            ("CVE-2019-0708", "P1 FIX NOW"),    # BlueKeep
            ("CVE-2020-1472", "P1 FIX NOW"),    # Zerologon (KEV alone -> P1)
            ("CVE-2017-0144", "P1 FIX NOW"),    # EternalBlue
            ("CVE-2023-48795", "P2 FIX SOON"),  # Terrapin
            ("CVE-2021-31805", "P2 FIX SOON"),  # Struts2
        ])
        # The port-80 host with no vulners output produces no findings.
        self.assertEqual(len(rows), 6)

    def test_openvas_exact_order(self):
        with tempfile.TemporaryDirectory() as td:
            rows = ranked_json(td, "openvas-sample.csv", "openvas")
        got = [(r["cve"], r["priority"]) for r in rows]
        self.assertEqual(got, [
            ("CVE-2021-44228", "P1 FIX NOW"),
            ("CVE-2023-23397", "P1 FIX NOW"),
            ("CVE-2023-48795", "P2 FIX SOON"),
            ("CVE-2022-24713", "P3 FIX NEXT"),
            ("CVE-2021-33503", "P4 TRACK"),
            (None, "P4 TRACK"),                 # no-CVE row last
        ])

    def test_nessus_metasploit_module_shown(self):
        # The data-driven MSF map must name a real module for Log4Shell.
        with tempfile.TemporaryDirectory() as td:
            rows = ranked_json(td, "nessus-sample.csv", "nessus")
        log4shell = rows[0]
        self.assertEqual(log4shell["cve"], "CVE-2021-44228")
        self.assertTrue(log4shell["metasploit_module"].startswith("exploit/"),
                        log4shell["metasploit_module"])
        # Outlook has no Metasploit module in the framework: never invented.
        outlook = [r for r in rows if r["cve"] == "CVE-2023-23397"][0]
        self.assertIsNone(outlook["metasploit_module"])


class TestRankRules(unittest.TestCase):
    """Unit tests for rank() — thresholds and ordering, no data files."""

    def mk(self, cve="CVE-2024-0001", cvss=0.0, epss=0.0, kev=None):
        f = kp.Finding(cve=cve, title="t", host="10.0.0.1", cvss=cvss)
        f.kev = kev or {}
        f.epss = epss
        f.epss_known = True
        return f

    def test_kev_is_p1(self):
        f = self.mk(kev={"dueDate": "2024-01-01", "cveID": "CVE-2024-0001"})
        self.assertEqual(kp.rank([f])[0].tier, "P1")

    def test_epss_boundary_p2(self):
        self.assertEqual(kp.rank([self.mk(epss=0.50)])[0].tier, "P2")
        # v0.5: 0.49 is P3 now (EPSS >= 0.10, no CVSS condition); 0.09 is P4.
        self.assertEqual(kp.rank([self.mk(epss=0.49)])[0].tier, "P3")
        self.assertEqual(kp.rank([self.mk(epss=0.09)])[0].tier, "P4")

    def test_p3_boundaries(self):
        # v0.5: P3 is EPSS >= 0.10 only — CVSS never decides a tier.
        self.assertEqual(kp.rank([self.mk(cvss=7.0, epss=0.10)])[0].tier, "P3")
        self.assertEqual(kp.rank([self.mk(cvss=0.0, epss=0.10)])[0].tier, "P3")
        self.assertEqual(kp.rank([self.mk(cvss=9.0, epss=0.09)])[0].tier, "P4")
        self.assertEqual(kp.rank([self.mk(cvss=6.9, epss=0.10)])[0].tier, "P3")

    def test_unknown_epss_never_inflates_tier(self):
        # CVSS 9.0 with no EPSS value and no KEV is P4, not P3
        # (v0.5: CVSS never decides a tier at all).
        f = self.mk(cvss=9.0, epss=0.0)
        f.epss_known = False
        self.assertEqual(kp.rank([f])[0].tier, "P4")

    def test_no_cve_without_epss_is_p4(self):
        f = kp.Finding(cve="", title="TLS 1.0", host="10.0.0.1", cvss=6.5)
        f.epss_known = False
        self.assertEqual(kp.rank([f])[0].tier, "P4")

    def test_p1_due_date_order(self):
        early = self.mk(cve="CVE-2024-0001",
                        kev={"dueDate": "2024-01-01", "cveID": "CVE-2024-0001"})
        late = self.mk(cve="CVE-2024-0002",
                       kev={"dueDate": "2024-06-01", "cveID": "CVE-2024-0002"})
        self.assertEqual([f.cve for f in kp.rank([late, early])],
                         ["CVE-2024-0001", "CVE-2024-0002"])

    def test_p2_epss_order(self):
        low = self.mk(cve="CVE-2024-0001", epss=0.60)
        high = self.mk(cve="CVE-2024-0002", epss=0.95)
        self.assertEqual([f.cve for f in kp.rank([low, high])],
                         ["CVE-2024-0002", "CVE-2024-0001"])

    def test_table_rows_fit_terminal_width(self):
        # v0.1 printed 134-char rows that wrapped on a 120-column screen.
        f = self.mk(cve="CVE-2021-44228", cvss=10.0, epss=1.0,
                    kev={"dueDate": "2021-12-24", "cveID": "CVE-2021-44228"})
        f.title = "A" * 200
        f.msf_module = "exploit/multi/http/log4shell_header_injection"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kp.print_table(kp.rank([f]), "2026.12.08", "2026-12-08")
        for line in out.getvalue().splitlines():
            self.assertLessEqual(len(line), 120, line)

    def test_score_formula(self):
        f = self.mk(cvss=8.0, epss=0.5,
                    kev={"dueDate": "2024-01-01", "cveID": "CVE-2024-0001"})
        kp.rank([f])
        # v0.5: score = 100 if KEV + EPSS*10 — CVSS is never in the score.
        self.assertAlmostEqual(f.score, 100.0 + 5.0)


class TestMsfLookup(unittest.TestCase):
    def test_data_file_loads(self):
        msf = kp.load_msf_modules(REPO / "data" / "msf-modules.json")
        self.assertGreater(len(msf), 3000)  # 3,234 CVEs at generation time
        self.assertTrue(msf["CVE-2021-44228"].startswith("exploit/"))
        self.assertEqual(msf["CVE-2020-1472"],
                         "auxiliary/admin/dcerpc/cve_2020_1472_zerologon")
        self.assertNotIn("CVE-2023-23397", msf)  # no module: honest gap
        self.assertNotIn("CVE-2023-48795", msf)  # Terrapin: no module

    def test_missing_file_returns_empty(self):
        self.assertEqual(kp.load_msf_modules(REPO / "data" / "nope.json"), {})

    def test_corrupt_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            self.assertEqual(kp.load_msf_modules(bad), {})

    def test_fallback_map_has_famous_cves(self):
        self.assertEqual(len(kp.MSF_FALLBACK), 8)
        self.assertIn("CVE-2021-44228", kp.MSF_FALLBACK)


class TestParsersEdgeCases(unittest.TestCase):
    def write(self, td, name, text):
        p = Path(td) / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_empty_csv_header_only(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "empty.csv",
                           "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n")
            self.assertEqual(kp.parse_nessus_csv(p), [])

    def test_empty_file_csv(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "zero.csv", "")
            self.assertEqual(kp.parse_nessus_csv(p), [])

    def test_blank_rows_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "blanks.csv",
                           "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n"
                           "1,CVE-2021-44228,10.0,Critical,10.0.0.1,tcp,80,X\n"
                           ",,,,,,,\n"
                           "2,,5.0,Low,10.0.0.2,tcp,443,Y\n")
            rows = kp.parse_nessus_csv(p)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0].cve, "CVE-2021-44228")
            self.assertEqual(rows[1].cve, "")

    def test_bad_cvss_becomes_zero(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "bad.csv",
                           "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n"
                           "1,CVE-2021-44228,not-a-number,Critical,10.0.0.1,tcp,80,X\n")
            self.assertEqual(kp.parse_nessus_csv(p)[0].cvss, 0.0)

    def test_missing_cve_column(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "nocve.csv",
                           "Plugin ID,CVSS,Risk,Host,Protocol,Port,Name\n"
                           "1,7.5,High,10.0.0.1,tcp,80,X\n")
            rows = kp.parse_nessus_csv(p)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].cve, "")

    def test_multiple_cves_one_row(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "multi.csv",
                           'Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n'
                           '1,"CVE-2021-44228, CVE-2019-0708",9.8,Critical,'
                           '10.0.0.1,tcp,80,X\n')
            rows = kp.parse_nessus_csv(p)
            self.assertEqual(sorted(r.cve for r in rows),
                             ["CVE-2019-0708", "CVE-2021-44228"])

    def test_lowercase_cve_normalized(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "lower.csv",
                           "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n"
                           "1,cve-2021-44228,10.0,Critical,10.0.0.1,tcp,80,X\n")
            self.assertEqual(kp.parse_nessus_csv(p)[0].cve, "CVE-2021-44228")

    def test_malformed_xml_raises(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "bad.xml", "<nmaprun><host><unclosed>")
            with self.assertRaises(ET.ParseError):
                kp.parse_nmap_xml(p)

    def test_empty_xml_raises(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "zero.xml", "")
            with self.assertRaises(ET.ParseError):
                kp.parse_nmap_xml(p)

    def test_nmap_host_without_ports(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(td, "noports.xml",
                           '<?xml version="1.0"?><nmaprun>'
                           '<host><address addr="10.0.0.9" addrtype="ipv4"/>'
                           '</host></nmaprun>')
            self.assertEqual(kp.parse_nmap_xml(p), [])


class TestDataLoading(unittest.TestCase):
    def test_kev_skips_entries_without_cveid(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "kev.json"
            p.write_text(json.dumps({"catalogVersion": "x", "vulnerabilities": [
                {"cveID": "CVE-2021-44228", "dueDate": "2021-12-24"},
                {"vulnerabilityName": "no cve id here"},
                "not-a-dict",
            ]}), encoding="utf-8")
            kev, _, _ = kp.load_kev(p)
            self.assertEqual(list(kev), ["CVE-2021-44228"])

    def test_epss_cache_non_dict_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "epss.json"
            p.write_text('["a", "list"]', encoding="utf-8")
            self.assertEqual(kp.load_epss_cache(p), {})
            p.write_text('{broken', encoding="utf-8")
            self.assertEqual(kp.load_epss_cache(p), {})
            self.assertEqual(kp.load_epss_cache(Path(td) / "missing.json"), {})

    def test_broken_epss_value_is_unknown_not_zero(self):
        # A cached entry without a valid number must read as "unknown".
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "epss.json"
            cache.write_text(json.dumps({
                "CVE-2021-44228": {"epss": "not-a-number", "date": "2026-12-09"},
            }), encoding="utf-8")
            out = Path(td) / "out.json"
            code, stdout, _ = run_main([
                "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline",
                "--epss-cache", str(cache), "--json", str(out),
            ])
            self.assertEqual(code, 0)
            rows = json.loads(out.read_text(encoding="utf-8"))
            log4 = [r for r in rows if r["cve"] == "CVE-2021-44228"][0]
            self.assertIsNone(log4["epss"])
            self.assertFalse(log4["epss_known"])
            self.assertEqual(log4["priority"], "P1 FIX NOW")  # KEV still wins


class TestMainErrors(unittest.TestCase):
    def test_missing_input_file(self):
        code, _, err = run_main([
            "--input", "does-not-exist.csv", "--format", "nessus"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_refresh_and_offline_conflict(self):
        code, _, err = run_main([
            "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
            "--format", "nessus", "--refresh", "--offline"])
        self.assertEqual(code, 2)
        self.assertIn("contradict", err)

    def test_no_findings_is_error(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "empty.csv"
            p.write_text("Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n",
                         encoding="utf-8")
            code, _, err = run_main([
                "--input", str(p), "--format", "nessus"])
            self.assertEqual(code, 2)
            self.assertIn("No findings", err)

    def test_offline_run_mentions_next_action(self):
        code, stdout, _ = run_main([
            "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
            "--format", "nessus", "--offline"])
        self.assertEqual(code, 0)
        self.assertIn("CVE-2021-44228", stdout)
        self.assertIn("Next action: fix CVE-2021-44228 first", stdout)

    def test_html_output_creates_parent_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            html = Path(td) / "deep" / "nested" / "report.html"
            code, stdout, _ = run_main([
                "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline", "--html", str(html)])
            self.assertEqual(code, 0)
            self.assertTrue(html.exists())
            self.assertIn("KEV-first prioritized fix list",
                          html.read_text(encoding="utf-8"))

    def test_msf_fallback_warning_when_data_missing(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.json"
            code, _, err = run_main([
                "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline",
                "--msf", str(Path(td) / "missing.json"),
                "--json", str(out)])
            self.assertEqual(code, 0)
            self.assertIn("fallback map", err)
            rows = json.loads(out.read_text(encoding="utf-8"))
            log4 = [r for r in rows if r["cve"] == "CVE-2021-44228"][0]
            self.assertEqual(log4["metasploit_module"],
                             "exploit/multi/http/log4shell_header_injection")


if __name__ == "__main__":
    unittest.main(verbosity=2)
