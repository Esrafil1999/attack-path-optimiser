"""End-to-end tests on the synthetic GOAD-style lab.

Ground truth, verified by hand against the tool output (see lab/LAB.md):
the analyst's hand-designed lab had 6 paths, but the tool found 19 —
the extra 13 are real paths the analyst missed (IT-Admins is a local
admin on WEB01/WS02, and a.smith is a member of IT-Admins, which the
hand analysis never traced through). Every one of the 19 was checked
by hand and is a real attack path in the lab model.

- 19 attack paths in the unified graph; 1 in the BloodHound baseline.
- Exact minimum fix set costs 4: {remove m.lee from Helpdesk,
  remove svc_sql from Server Admins, patch Log4Shell on WEB01}.
- Greedy fix set also costs 4 on this lab — it ties the optimum here.
  (The greedy gap is demonstrated on the small unit graph in
  test_fixset.py, where greedy costs 4 vs the exact 3.)
- The baseline fix set (cost 1) leaves 14 of 19 paths open.
"""

import json
import os
import unittest

from apo.cli import analyze

BASE = os.path.join(os.path.dirname(__file__), "..")

AD = os.path.join(BASE, "samples", "bloodhound")
CLOUD = os.path.join(BASE, "samples", "cloud", "aws-iam.json")
NESSUS = os.path.join(BASE, "samples", "lab-nessus.csv")
DATA = os.path.join(BASE, "data")
CONFIG = os.path.join(BASE, "lab", "config.json")

# The 19 paths, as (src|kind|dst) tuples, in the order the tool finds them.
EXPECTED_PATHS = {
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|GENERIC_ALL|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|SRV01", "SRV01|HAS_SESSION|a.smith",
     "a.smith|MEMBER_OF|Domain Admins"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|GENERIC_ALL|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|SRV01", "SRV01|LEAKED_CREDENTIAL|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|GENERIC_ALL|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|SRV01", "SRV01|LEAKED_CREDENTIAL|dev-backup",
     "dev-backup|CAN_READ|corp-backups", "corp-backups|CONTAINS_NTDS_BACKUP|DC01",
     "DC01|IS_DC_FOR|Domain Admins"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|GENERIC_ALL|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|GENERIC_ALL|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|CAN_READ|corp-backups", "corp-backups|CONTAINS_NTDS_BACKUP|DC01",
     "DC01|IS_DC_FOR|Domain Admins"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|KERBEROAST|svc_sql",
     "svc_sql|MEMBER_OF|Server Admins", "Server Admins|ADMIN_TO|SRV01",
     "SRV01|HAS_SESSION|a.smith", "a.smith|MEMBER_OF|Domain Admins"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|KERBEROAST|svc_sql",
     "svc_sql|MEMBER_OF|Server Admins", "Server Admins|ADMIN_TO|SRV01",
     "SRV01|HAS_SESSION|a.smith", "a.smith|MEMBER_OF|IT-Admins",
     "IT-Admins|ADMIN_TO|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|KERBEROAST|svc_sql",
     "svc_sql|MEMBER_OF|Server Admins", "Server Admins|ADMIN_TO|SRV01",
     "SRV01|HAS_SESSION|a.smith", "a.smith|MEMBER_OF|IT-Admins",
     "IT-Admins|ADMIN_TO|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|CAN_READ|corp-backups", "corp-backups|CONTAINS_NTDS_BACKUP|DC01",
     "DC01|IS_DC_FOR|Domain Admins"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|KERBEROAST|svc_sql",
     "svc_sql|MEMBER_OF|Server Admins", "Server Admins|ADMIN_TO|SRV01",
     "SRV01|LEAKED_CREDENTIAL|dev-backup", "dev-backup|ASSUME_ROLE|deploy-role",
     "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|PHISHED_CREDS|j.doe", "j.doe|KERBEROAST|svc_sql",
     "svc_sql|MEMBER_OF|Server Admins", "Server Admins|ADMIN_TO|SRV01",
     "SRV01|LEAKED_CREDENTIAL|dev-backup", "dev-backup|CAN_READ|corp-backups",
     "corp-backups|CONTAINS_NTDS_BACKUP|DC01", "DC01|IS_DC_FOR|Domain Admins"),
    ("attacker|EXPLOITS|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|EXPLOITS|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|CAN_READ|corp-backups", "corp-backups|CONTAINS_NTDS_BACKUP|DC01",
     "DC01|IS_DC_FOR|Domain Admins"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|SRV01", "SRV01|HAS_SESSION|a.smith",
     "a.smith|MEMBER_OF|Domain Admins"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|SRV01", "SRV01|LEAKED_CREDENTIAL|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|SRV01", "SRV01|LEAKED_CREDENTIAL|dev-backup",
     "dev-backup|CAN_READ|corp-backups", "corp-backups|CONTAINS_NTDS_BACKUP|DC01",
     "DC01|IS_DC_FOR|Domain Admins"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|WS02", "WS02|HAS_SESSION|j.doe",
     "j.doe|KERBEROAST|svc_sql", "svc_sql|MEMBER_OF|Server Admins",
     "Server Admins|ADMIN_TO|SRV01", "SRV01|HAS_SESSION|a.smith",
     "a.smith|MEMBER_OF|Domain Admins"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|WS02", "WS02|HAS_SESSION|j.doe",
     "j.doe|KERBEROAST|svc_sql", "svc_sql|MEMBER_OF|Server Admins",
     "Server Admins|ADMIN_TO|SRV01", "SRV01|LEAKED_CREDENTIAL|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|ASSUME_ROLE|deploy-role", "deploy-role|ASSUME_ROLE|cloud-admin"),
    ("attacker|EXPLOITS|WS01", "WS01|HAS_SESSION|m.lee",
     "m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins",
     "IT-Admins|ADMIN_TO|WEB01", "WEB01|INSTANCE_PROFILE|dev-backup",
     "dev-backup|CAN_READ|corp-backups", "corp-backups|CONTAINS_NTDS_BACKUP|DC01",
     "DC01|IS_DC_FOR|Domain Admins"),
}


def _path_keys(path):
    return tuple(f"{s['src']}|{s['kind']}|{s['dst']}" for s in path)


class TestLabEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze(AD, CLOUD, NESSUS, DATA, CONFIG)

    def test_nineteen_paths_exactly(self):
        found = {_path_keys(p) for p in self.report["paths"]}
        self.assertEqual(found, EXPECTED_PATHS)

    def test_shortest_path_is_the_cloud_path(self):
        # Log4Shell -> WEB01 instance profile -> deploy-role -> cloud-admin: 4 steps.
        self.assertEqual(self.report["shortest_len"], 4)

    def test_exact_min_cut(self):
        self.assertEqual(self.report["min_cut"]["cost"], 4)
        self.assertEqual(
            {e["src"] + "|" + e["kind"] + "|" + e["dst"] for e in self.report["min_cut"]["edges"]},
            {"m.lee|MEMBER_OF|Helpdesk", "svc_sql|MEMBER_OF|Server Admins",
             "attacker|EXPLOITS|WEB01"},
        )
        self.assertTrue(self.report["min_cut"]["verification"]["severed"])
        self.assertEqual(self.report["min_cut"]["verification"]["paths_remaining"], 0)

    def test_greedy_ties_optimal_on_this_lab(self):
        # On this lab the greedy baseline happens to find the optimum too.
        # The greedy gap is demonstrated on the unit graph in test_fixset.
        self.assertEqual(self.report["greedy"]["cost"], 4)
        self.assertAlmostEqual(self.report["greedy"]["gap_pct"], 0.0)

    def test_choke_points(self):
        # Two edges sit on 12 of the 19 paths each.
        top = self.report["choke_points"][0]
        self.assertEqual(top["paths"], 12)
        self.assertEqual(
            {c["src"] + "|" + c["kind"] + "|" + c["dst"] for c in self.report["choke_points"] if c["paths"] == 12},
            {"m.lee|MEMBER_OF|Helpdesk", "Helpdesk|GENERIC_ALL|IT-Admins"},
        )

    def test_baseline_sees_one_path(self):
        b = self.report["baseline"]
        self.assertEqual(len(b["paths"]), 1)
        self.assertEqual(b["shortest_len"], 6)
        self.assertEqual(
            _path_keys(b["paths"][0]),
            ("j.doe|GENERIC_ALL|m.lee", "m.lee|MEMBER_OF|Helpdesk",
             "Helpdesk|GENERIC_ALL|IT-Admins", "IT-Admins|ADMIN_TO|SRV01",
             "SRV01|HAS_SESSION|a.smith", "a.smith|MEMBER_OF|Domain Admins"),
        )

    def test_baseline_fix_leaves_fourteen_paths_open(self):
        b = self.report["baseline"]
        self.assertEqual(b["min_cut"]["cost"], 1)
        self.assertEqual(
            {e["src"] + "|" + e["kind"] + "|" + e["dst"] for e in b["min_cut"]["edges"]},
            {"j.doe|GENERIC_ALL|m.lee"},
        )
        self.assertEqual(b["unified_paths_after_baseline_fix"], 14)

    def test_boundary_crossings(self):
        # Only the pure-AD path (P1) uses no vuln or cloud edge.
        self.assertEqual(self.report["cross_boundary_count"], 18)
        self.assertEqual(self.report["cloud_crossing_count"], 15)

    def test_no_truncation(self):
        self.assertFalse(self.report["paths_truncated"])

    def test_graph_stats(self):
        stats = self.report["graph_stats"]
        self.assertEqual(stats["nodes"], 27)
        self.assertEqual(stats["traversable_edges"], 34)


if __name__ == "__main__":
    unittest.main()
