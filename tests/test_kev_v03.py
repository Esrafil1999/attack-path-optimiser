#!/usr/bin/env python3
"""Tests for the vendored KEV engine v0.3 (apo/kev.py) — SSVC, enrich,
audit modes, and the multi-client report writer (the old `report`
subcommand was removed in v0.5; its writer is folded into audit).

Run from the repo root:
    python3 -m unittest discover -s tests -v

The v0.2 regression tests (tests/test_ranking.py) still cover the
prioritize path and its exact ranked order; this file only tests the
new v0.3 modes. All tests use the bundled data files and synthetic
samples — no network, no real targets.
"""
import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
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


class TestSsvcTree(unittest.TestCase):
    """The CISA SSVC v2.0 decision tree — every branch, no data files."""

    def test_active_is_always_act(self):
        for auto in ("No", "Yes"):
            for impact in ("Partial", "Total"):
                for mission in ("Minimal", "Support", "Essential"):
                    self.assertEqual(
                        kp.ssvc_outcome("Active", auto, impact, mission), "Act")

    def test_poc_branches(self):
        self.assertEqual(kp.ssvc_outcome("PoC", "Yes", "Total", "Minimal"), "Act")
        self.assertEqual(kp.ssvc_outcome("PoC", "Yes", "Partial", "Minimal"), "Attend")
        self.assertEqual(kp.ssvc_outcome("PoC", "No", "Total", "Minimal"), "Attend")
        self.assertEqual(kp.ssvc_outcome("PoC", "No", "Partial", "Minimal"), "Track*")

    def test_none_branches(self):
        self.assertEqual(kp.ssvc_outcome("None", "Yes", "Total", "Minimal"), "Attend")
        self.assertEqual(kp.ssvc_outcome("None", "Yes", "Partial", "Minimal"), "Track*")
        self.assertEqual(kp.ssvc_outcome("None", "No", "Partial", "Essential"), "Attend")
        self.assertEqual(kp.ssvc_outcome("None", "No", "Partial", "Support"), "Track*")
        self.assertEqual(kp.ssvc_outcome("None", "No", "Partial", "Minimal"), "Track")
        self.assertEqual(kp.ssvc_outcome("None", "No", "Total", "Essential"), "Attend")
        self.assertEqual(kp.ssvc_outcome("None", "No", "Total", "Minimal"), "Track")


class TestSsvcMapping(unittest.TestCase):
    def mk(self, cve="CVE-2024-0001", cvss=0.0, epss=0.0, epss_known=True,
           kev=None, msf=""):
        f = kp.Finding(cve=cve, title="t", host="10.0.0.1", cvss=cvss)
        f.kev = kev or {}
        f.epss = epss
        f.epss_known = epss_known
        f.msf_module = msf
        return f

    def test_kev_means_active(self):
        f = self.mk(kev={"dueDate": "2024-01-01", "cveID": "CVE-2024-0001"})
        pts = kp.ssvc_decision_points(f)
        self.assertEqual(pts["exploitation"], "Active")

    def test_msf_module_means_poc(self):
        f = self.mk(msf="exploit/windows/smb/ms17_010_eternalblue")
        pts = kp.ssvc_decision_points(f)
        self.assertEqual(pts["exploitation"], "PoC")
        self.assertEqual(pts["automatable"], "Yes")

    def test_high_epss_means_automatable(self):
        f = self.mk(epss=0.60)
        self.assertEqual(kp.ssvc_decision_points(f)["automatable"], "Yes")
        f2 = self.mk(epss=0.10)
        self.assertEqual(kp.ssvc_decision_points(f2)["automatable"], "No")

    def test_kev_or_high_epss_means_total_impact(self):
        # v0.5: technical impact comes from KEV / EPSS, never CVSS.
        self.assertEqual(
            kp.ssvc_decision_points(self.mk(cvss=9.0))["tech_impact"], "Partial")
        self.assertEqual(
            kp.ssvc_decision_points(self.mk(cvss=0.0, epss=0.60))["tech_impact"], "Total")
        self.assertEqual(
            kp.ssvc_decision_points(self.mk(
                cvss=0.0, kev={"dueDate": "2024-01-01", "cveID": "CVE-2024-0001"}))["tech_impact"],
            "Total")
        self.assertEqual(
            kp.ssvc_decision_points(self.mk(cvss=0.0, epss=0.10))["tech_impact"], "Partial")

    def test_nothing_known_is_track(self):
        f = self.mk(cvss=5.0, epss=0.0, epss_known=False)
        pts = kp.ssvc_decision_points(f, mission="Minimal")
        self.assertEqual(kp.ssvc_outcome(**pts), "Track")

    def test_assess_orders_act_first(self):
        act = self.mk(cve="CVE-2024-0001", cvss=10.0,
                      kev={"dueDate": "2024-01-01", "cveID": "CVE-2024-0001"})
        track = self.mk(cve="CVE-2024-0002", cvss=5.0)
        kp.rank([act, track])
        res = kp.ssvc_assess([track, act])
        self.assertEqual(res[0]["cve"], "CVE-2024-0001")
        self.assertEqual(res[0]["ssvc"], "Act")
        self.assertEqual(res[1]["ssvc"], "Track*")  # None/No/Partial/Support

    def test_override_changes_outcome_and_is_recorded(self):
        f = self.mk(cve="CVE-2024-0001", cvss=5.0)
        kp.rank([f])
        res = kp.ssvc_assess([f], overrides={
            "CVE-2024-0001": {"exploitation": "Active"}})
        self.assertEqual(res[0]["ssvc"], "Act")
        self.assertTrue(res[0]["overridden"])
        # An invalid override value is ignored, not applied.
        res2 = kp.ssvc_assess([f], overrides={
            "CVE-2024-0001": {"exploitation": "Maybe"}})
        self.assertEqual(res2[0]["ssvc"], "Track*")  # None/No/Partial/Support
        self.assertEqual(res2[0]["exploitation"], "None")
        self.assertFalse(res2[0]["overridden"])


class TestSsvcCommand(unittest.TestCase):
    def test_ssvc_on_nessus_sample(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "trail.json"
            code, stdout, _ = run_main([
                "ssvc", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline", "--out", str(out)])
            self.assertEqual(code, 0, stdout)
            self.assertIn("Act 6", stdout)
            trail = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(trail["mode"], "ssvc")
            self.assertEqual(trail["method"], "CISA SSVC decision tree v2.0")
            self.assertEqual(len(trail["decisions"]), 12)
            self.assertTrue(trail["snapshot_hash"])
            ok, _ = kp.verify_audit_trail(trail)
            self.assertTrue(ok)

    def test_verify_detects_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "trail.json"
            run_main(["ssvc", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                      "--format", "nessus", "--offline", "--out", str(out)])
            trail = json.loads(out.read_text(encoding="utf-8"))
            trail["decisions"][0]["ssvc"] = "Track"  # tamper
            code, stdout, _ = run_main(["ssvc", "--verify", str(out)])
            # The file on disk is still intact, so verify passes; now
            # write the tampered copy and verify it fails.
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps(trail), encoding="utf-8")
            code, stdout, _ = run_main(["ssvc", "--verify", str(bad)])
        self.assertEqual(code, 1)
        self.assertIn("MISMATCH", stdout)

    def test_verify_standalone_needs_no_input(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "trail.json"
            run_main(["ssvc", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                      "--format", "nessus", "--offline", "--out", str(out)])
            code, stdout, _ = run_main(["ssvc", "--verify", str(out)])
        self.assertEqual(code, 0)
        self.assertIn("[OK]", stdout)

    def test_ssvc_html_renders(self):
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "ssvc.html"
            code, _, _ = run_main([
                "ssvc", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline", "--html", str(html_path)])
            self.assertEqual(code, 0)
            self.assertIn("SSVC prioritisation", html_path.read_text(encoding="utf-8"))

    def test_ssvc_table_rows_fit_terminal_width(self):
        # The first v0.3 build used 76 fixed chars and printed 123-char
        # rows that wrapped on a 120-column screen (caught on video).
        f = kp.Finding(cve="CVE-2021-44228", title="A" * 200,
                       host="10.10.10.10", cvss=10.0)
        f.kev = {"dueDate": "2021-12-24", "cveID": "CVE-2021-44228"}
        f.epss = 1.0
        f.epss_known = True
        f.msf_module = "exploit/multi/http/log4shell_header_injection"
        kp.rank([f])
        res = kp.ssvc_assess([f])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kp.print_ssvc_table(res, "2026.12.08", "2026-12-08")
        for line in out.getvalue().splitlines():
            self.assertLessEqual(len(line), 120, line)

    def test_ssvc_mission_minimal_changes_outcome(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.json"
            run_main(["ssvc", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                      "--format", "nessus", "--offline", "--mission", "Minimal",
                      "--json", str(out)])
            rows = json.loads(out.read_text(encoding="utf-8"))
            tls = [r for r in rows if r["cve"] is None][0]
            self.assertEqual(tls["ssvc"], "Track")  # None/No/Partial/Minimal
            self.assertEqual(tls["mission"], "Minimal")


class TestEnrich(unittest.TestCase):
    def test_defectdojo_parse(self):
        rows = kp.parse_defectdojo_csv(REPO / "samples" / "kev" / "defectdojo-sample.csv")
        self.assertEqual(len(rows), 4)
        self.assertEqual([r.cve for r in rows],
                         ["CVE-2021-44228", "CVE-2019-0708", "CVE-2023-48795", ""])
        self.assertEqual(rows[0].source, "defectdojo")

    def test_enrich_remaps_severity(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "dd.csv"
            code, stdout, _ = run_main([
                "enrich", "--input", str(REPO / "samples" / "kev" / "defectdojo-sample.csv"),
                "--format", "defectdojo", "--offline", "--out", str(out)])
            self.assertEqual(code, 0, stdout)
            with open(out, newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(list(rows[0].keys()), kp.DEFECTDOJO_COLUMNS)
            sev = {r["Title"].split("—")[0].strip(): r["Severity"] for r in rows}
            self.assertEqual(sev["Apache Log4j Remote Code Execution (Log4Shell)"], "Critical")
            self.assertEqual(sev["SSH Terrapin Prefix Truncation"], "High")
            self.assertEqual(sev["TLS Version 1.0 Protocol Detection"], "Low")
            # Enrichment text is present; original description is kept.
            self.assertIn("CISA KEV: YES", rows[0]["Description"])
            self.assertIn("JNDI lookups", rows[0]["Description"])
            self.assertIn("cisa.gov", rows[0]["References"])

    def test_enrich_json_api_fields(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "dd.json"
            code, _, _ = run_main([
                "enrich", "--input", str(REPO / "samples" / "kev" / "defectdojo-sample.csv"),
                "--format", "defectdojo", "--offline", "--json", str(out)])
            self.assertEqual(code, 0)
            rows = json.loads(out.read_text(encoding="utf-8"))
            first = rows[0]
            # v0.5: no numerical_severity (it was the CVSS score).
            for key in ("title", "severity", "cve", "description", "references",
                        "active", "verified"):
                self.assertIn(key, first)
            self.assertTrue(first["active"])
            self.assertTrue(first["verified"])
            self.assertEqual(first["cve"], "CVE-2021-44228")

    def test_enrich_needs_output(self):
        code, _, err = run_main([
            "enrich", "--input", str(REPO / "samples" / "kev" / "defectdojo-sample.csv"),
            "--format", "defectdojo", "--offline"])
        self.assertEqual(code, 2)
        self.assertIn("--out", err)

    def test_enrich_openvas_input(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "ov.csv"
            code, _, _ = run_main([
                "enrich", "--input", str(REPO / "samples" / "kev" / "openvas-sample.csv"),
                "--format", "openvas", "--offline", "--out", str(out)])
            self.assertEqual(code, 0)
            with open(out, newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 6)


class TestAudit(unittest.TestCase):
    def test_version_compare(self):
        self.assertTrue(kp.version_is_below("7.2p2", "8.0"))
        self.assertTrue(kp.version_is_below("2.4.29", "2.4.49"))
        self.assertTrue(kp.version_is_below("1.18.0", "1.20.0"))
        self.assertFalse(kp.version_is_below("8.9p1", "8.0"))
        self.assertFalse(kp.version_is_below("1.25.0", "1.20.0"))
        self.assertFalse(kp.version_is_below("", "8.0"))
        self.assertFalse(kp.version_is_below("2.3.4", "2.3.4"))

    def test_audit_sample_findings(self):
        risks = kp.load_service_risks(REPO / "data" / "service-risks.json")
        hosts = kp.parse_nmap_services(REPO / "samples" / "kev" / "audit-sample.xml")
        self.assertEqual(len(hosts), 3)
        self.assertEqual(sum(len(h["ports"]) for h in hosts), 12)
        found = kp.audit_services(hosts, risks)
        cats = {}
        for a in found:
            cats.setdefault(a["category"], []).append(a)
        self.assertEqual(len(cats["exposed-service"]), 7)
        self.assertEqual(len(cats["outdated-service"]), 4)
        self.assertEqual(len(cats["default-credential-risk"]), 6)
        titles = [a["title"] for a in found]
        self.assertTrue(any("vsftpd" in t for t in titles))
        self.assertTrue(any("Telnet" in t for t in titles))
        self.assertTrue(any("MongoDB" in t for t in titles))
        # The audit never claims a credential was tried.
        self.assertTrue(all("does NOT try" in a["plain"]
                            for a in cats["default-credential-risk"]))

    def test_audit_command_records_visit(self):
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "clients.json"
            code, stdout, _ = run_main([
                "audit", "--input", str(REPO / "samples" / "kev" / "audit-sample.xml"),
                "--client", "Acme Dental", "--clients", str(store),
                "--offline"])
            self.assertEqual(code, 0, stdout)
            self.assertIn("Hosts checked: 3", stdout)
            data = json.loads(store.read_text(encoding="utf-8"))
            visit = data["clients"]["Acme Dental"]["visits"][0]
            self.assertEqual(visit["hosts"], 3)
            self.assertEqual(visit["exposed"], 7)
            self.assertEqual(visit["outdated"], 4)
            self.assertEqual(visit["p1"], 3)
            # A second identical visit records a zero delta.
            run_main(["audit", "--input", str(REPO / "samples" / "kev" / "audit-sample.xml"),
                      "--client", "Acme Dental", "--clients", str(store),
                      "--offline"])
            data = json.loads(store.read_text(encoding="utf-8"))
            visits = data["clients"]["Acme Dental"]["visits"]
            self.assertEqual(len(visits), 2)
            self.assertEqual(kp.visit_delta(visits[1], visits[0]),
                             {"p1": 0, "p2": 0, "p3": 0, "p4": 0,
                              "exposed": 0, "outdated": 0, "hosts": 0,
                              "open_ports": 0})

    def test_audit_html_white_label(self):
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "clients.json"
            html_path = Path(td) / "audit.html"
            code, _, _ = run_main([
                "audit", "--input", str(REPO / "samples" / "kev" / "audit-sample.xml"),
                "--client", "Acme Dental", "--clients", str(store),
                "--company", "Synvora IT", "--offline", "--html", str(html_path)])
            self.assertEqual(code, 0)
            doc = html_path.read_text(encoding="utf-8")
            self.assertIn("Synvora IT", doc)
            self.assertIn("Network security audit", doc)
            self.assertIn("plain English", doc)

    def test_clients_report_writer(self):
        """The old `report` subcommand is gone (v0.5): its writer,
        write_clients_report_html, is folded into every audit report
        instead (apo/cli.py _audit_with_clients). The writer itself
        must still produce the multi-client visit history."""
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "clients.json"
            run_main(["audit", "--input", str(REPO / "samples" / "kev" / "audit-sample.xml"),
                      "--client", "Acme Dental", "--clients", str(store),
                      "--offline"])
            data = json.loads(store.read_text(encoding="utf-8"))
            out = Path(td) / "report.html"
            kp.write_clients_report_html(data, str(out), "Synvora IT")
            doc = out.read_text(encoding="utf-8")
            self.assertIn("Acme Dental", doc)
            self.assertIn("Client security overview", doc)
            # Unknown client: an empty visit table, not a crash.
            out2 = Path(td) / "report2.html"
            kp.write_clients_report_html(data, str(out2), "Synvora IT",
                                         client="Nobody")
            self.assertIn("No visits recorded yet.",
                          out2.read_text(encoding="utf-8"))
            # The removed subcommand really is gone from the dispatcher.
            self.assertNotIn("report", kp.SUBCOMMANDS)


class TestDispatcher(unittest.TestCase):
    def test_prioritize_subcommand_matches_legacy(self):
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "a.json"
            out2 = Path(td) / "b.json"
            c1, _, _ = run_main([
                "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline", "--json", str(out1)])
            c2, _, _ = run_main([
                "prioritize", "--input", str(REPO / "samples" / "kev" / "nessus-sample.csv"),
                "--format", "nessus", "--offline", "--json", str(out2)])
            self.assertEqual(c1, 0)
            self.assertEqual(c2, 0)
            self.assertEqual(json.loads(out1.read_text(encoding="utf-8")),
                             json.loads(out2.read_text(encoding="utf-8")))

    def test_version_is_050(self):
        self.assertEqual(kp.VERSION, "0.5.0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
