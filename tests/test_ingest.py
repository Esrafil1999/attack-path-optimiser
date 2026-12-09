"""Tests for apo.ingest: the three parsers and the exploit rule."""

import os
import unittest

from apo.ingest import (
    is_exploitable,
    load_epss_cache,
    load_kev,
    load_msf_modules,
    parse_bloodhound,
    parse_cloud_iam,
    parse_nessus_csv,
)

BASE = os.path.join(os.path.dirname(__file__), "..")
DATA = os.path.join(BASE, "data")
SAMPLES = os.path.join(BASE, "samples")


class TestNessusParser(unittest.TestCase):
    def test_lab_sample(self):
        findings = parse_nessus_csv(os.path.join(SAMPLES, "lab-nessus.csv"))
        self.assertEqual(len(findings), 5)
        cves = {f.cve for f in findings}
        self.assertIn("CVE-2017-0144", cves)
        self.assertIn("CVE-2021-44228", cves)
        self.assertIn("", cves)  # the TLS 1.0 row has no CVE
        by_host = {f.host: f for f in findings if f.cve}
        self.assertEqual(by_host["10.10.10.12"].cve, "CVE-2017-0144")
        self.assertEqual(by_host["10.10.10.14"].cvss, 10.0)


class TestExploitRule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kev = load_kev(os.path.join(DATA, "kev.json"))
        cls.msf = load_msf_modules(os.path.join(DATA, "msf-modules.json"))

    def test_kev_cves_are_exploitable(self):
        self.assertEqual(len(self.kev), 1815)
        ok, _ = is_exploitable("CVE-2017-0144", self.kev, self.msf)
        self.assertTrue(ok)
        ok, _ = is_exploitable("CVE-2021-44228", self.kev, self.msf)
        self.assertTrue(ok)

    def test_noise_cves_are_not_exploitable(self):
        # ReDoS library bugs: not in KEV, no Metasploit exploit module.
        ok, reason = is_exploitable("CVE-2022-24713", self.kev, self.msf)
        self.assertFalse(ok)
        ok, _ = is_exploitable("CVE-2021-33503", self.kev, self.msf)
        self.assertFalse(ok)

    def test_msf_map_has_exploit_modules(self):
        self.assertEqual(len(self.msf), 3234)
        self.assertEqual(self.msf["CVE-2017-0144"]["type"], "exploit")


class TestBloodhoundParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph, cls.info = parse_bloodhound(
            os.path.join(SAMPLES, "bloodhound"), owned_users=["j.doe"])

    def test_nodes(self):
        types = {n.id: n.type for n in self.graph.nodes.values()}
        self.assertEqual(types["j.doe"], "user")
        self.assertEqual(types["DC01"], "computer")
        self.assertEqual(types["Domain Admins"], "group")
        self.assertEqual(types["Workstation Policy"], "gpo")
        self.assertEqual(len(self.graph.nodes), 5 + 5 + 6 + 1)  # users, computers, groups, GPO

    def test_membership_edges(self):
        kinds = {(e.src, e.dst, e.kind) for e in self.graph.edges}
        self.assertIn(("a.smith", "Domain Admins", "MEMBER_OF"), kinds)
        self.assertIn(("m.lee", "Helpdesk", "MEMBER_OF"), kinds)
        self.assertIn(("svc_sql", "Server Admins", "MEMBER_OF"), kinds)

    def test_session_and_admin_edges(self):
        kinds = {(e.src, e.dst, e.kind) for e in self.graph.edges}
        self.assertIn(("WS01", "m.lee", "HAS_SESSION"), kinds)
        self.assertIn(("SRV01", "a.smith", "HAS_SESSION"), kinds)
        self.assertIn(("IT-Admins", "SRV01", "ADMIN_TO"), kinds)
        self.assertIn(("Server Admins", "SRV01", "ADMIN_TO"), kinds)

    def test_generic_all_edges(self):
        kinds = {(e.src, e.dst, e.kind) for e in self.graph.edges}
        self.assertIn(("j.doe", "m.lee", "GENERIC_ALL"), kinds)
        self.assertIn(("Helpdesk", "IT-Admins", "GENERIC_ALL"), kinds)

    def test_kerberoast_edge_only_from_owned_user(self):
        kinds = {(e.src, e.dst, e.kind) for e in self.graph.edges}
        self.assertIn(("j.doe", "svc_sql", "KERBEROAST"), kinds)
        self.assertNotIn(("m.lee", "svc_sql", "KERBEROAST"), kinds)
        self.assertEqual(self.info["kerberoastable"], ["svc_sql"])

    def test_ip_map(self):
        self.assertEqual(self.info["ip_to_id"]["10.10.10.12"], "WS01")
        self.assertEqual(self.info["ip_to_id"]["10.10.10.14"], "WEB01")


class TestCloudParser(unittest.TestCase):
    def test_principals_and_crown_jewel(self):
        graph, crowns = parse_cloud_iam(os.path.join(SAMPLES, "cloud", "aws-iam.json"))
        self.assertEqual(crowns, ["cloud-admin"])
        self.assertEqual(graph.node("dev-backup").type, "iam_user")
        self.assertEqual(graph.node("corp-backups").type, "s3_bucket")

    def test_cloud_edges(self):
        graph, _ = parse_cloud_iam(os.path.join(SAMPLES, "cloud", "aws-iam.json"))
        kinds = {(e.src, e.dst, e.kind) for e in graph.edges}
        self.assertIn(("dev-backup", "deploy-role", "ASSUME_ROLE"), kinds)
        self.assertIn(("deploy-role", "cloud-admin", "ASSUME_ROLE"), kinds)
        self.assertIn(("WEB01", "dev-backup", "INSTANCE_PROFILE"), kinds)
        self.assertIn(("dev-backup", "corp-backups", "CAN_READ"), kinds)
        self.assertIn(("corp-backups", "DC01", "CONTAINS_NTDS_BACKUP"), kinds)
        self.assertIn(("SRV01", "dev-backup", "LEAKED_CREDENTIAL"), kinds)


if __name__ == "__main__":
    unittest.main()
