"""Tests for apo.probability: priors, EPSS/KEV rules, most-likely paths.

Hand-checked numbers:
- EPSS is used verbatim when present.
- KEV without EPSS -> 0.5; Metasploit module without EPSS/KEV -> 0.1.
- Deterministic AD steps are 1.0 once the source node is controlled.
- Shortest path != most-likely path: a 1-step exploit with EPSS 0.01
  is less likely than a 2-step deterministic AD chain (p = 1.0).
- Ties in probability are broken by fewer steps (documented tie-break).
"""

import unittest

from apo.graph import Edge, Graph
from apo.probability import (
    edge_probability,
    most_likely_paths,
    path_kev_urgency,
    path_probability,
)


def _exploit_edge(cve, epss=None):
    return Edge("attacker", "HOST", "EXPLOITS", cost=2,
                meta={"cve": cve, "epss": epss})


class TestEdgeProbability(unittest.TestCase):
    def test_epss_used_verbatim(self):
        e = _exploit_edge("CVE-2021-44228", epss=0.99999)
        p, reason = edge_probability(e)
        self.assertAlmostEqual(p, 0.99999)
        self.assertIn("EPSS", reason)

    def test_kev_without_epss_is_half(self):
        e = _exploit_edge("CVE-2021-44228", epss=None)
        p, _ = edge_probability(e, kev={"CVE-2021-44228"})
        self.assertEqual(p, 0.5)

    def test_msf_without_epss_or_kev(self):
        e = _exploit_edge("CVE-2020-1234", epss=None)
        p, _ = edge_probability(
            e, kev=set(),
            msf={"CVE-2020-1234": {"type": "exploit", "module": "exploit/x", "rank": 600}})
        self.assertEqual(p, 0.1)

    def test_deterministic_ad_steps_are_one(self):
        for kind in ("MEMBER_OF", "ADMIN_TO", "ASSUME_ROLE", "GENERIC_ALL", "CAN_READ"):
            e = Edge("a", "b", kind)
            p, _ = edge_probability(e)
            self.assertEqual(p, 1.0, kind)

    def test_documented_priors(self):
        cases = {"KERBEROAST": 0.5, "HAS_SESSION": 0.7, "LEAKED_CREDENTIAL": 0.8,
                 "GHA_RUN": 0.6, "K8S_PRIV_ESC": 0.5}
        for kind, expected in cases.items():
            e = Edge("a", "b", kind)
            p, reason = edge_probability(e)
            self.assertEqual(p, expected, kind)
            self.assertTrue(reason)

    def test_path_probability_is_a_product(self):
        path = [Edge("s", "a", "MEMBER_OF"),
                Edge("a", "b", "KERBEROAST"),
                Edge("b", "t", "HAS_SESSION")]
        self.assertAlmostEqual(path_probability(path), 1.0 * 0.5 * 0.7)


class TestMostLikelyPaths(unittest.TestCase):
    def _graph(self):
        # s -> t directly via a low-EPSS exploit (1 step, p = 0.01);
        # s -> a -> t via deterministic AD steps (2 steps, p = 1.0).
        g = Graph()
        g.add_edge(Edge("s", "t", "EXPLOITS", cost=2,
                        meta={"cve": "CVE-2025-48633", "epss": 0.01}))
        g.add_edge(Edge("s", "a", "MEMBER_OF"))
        g.add_edge(Edge("a", "t", "ADMIN_TO"))
        return g

    def test_most_likely_is_not_the_shortest(self):
        g = self._graph()
        results, complete = most_likely_paths(g, ["s"], ["t"], k=2)
        self.assertTrue(complete)
        self.assertEqual(len(results), 2)
        # First: the 2-step deterministic path (p = 1.0), not the 1-step exploit.
        self.assertAlmostEqual(results[0][0], 1.0)
        self.assertEqual(len(results[0][1]), 2)
        self.assertAlmostEqual(results[1][0], 0.01)
        self.assertEqual(len(results[1][1]), 1)

    def test_tie_broken_by_fewer_steps(self):
        g = Graph()
        g.add_edge(Edge("s", "a", "MEMBER_OF"))
        g.add_edge(Edge("a", "t", "ADMIN_TO"))
        g.add_edge(Edge("s", "b", "MEMBER_OF"))
        g.add_edge(Edge("b", "c", "MEMBER_OF"))
        g.add_edge(Edge("c", "t", "ADMIN_TO"))
        results, _ = most_likely_paths(g, ["s"], ["t"], k=2)
        self.assertEqual(len(results[0][1]), 2)  # shorter of the two p=1.0 paths
        self.assertEqual(len(results[1][1]), 3)

    def test_no_path(self):
        g = Graph()
        g.add_edge(Edge("s", "a", "MEMBER_OF"))
        results, complete = most_likely_paths(g, ["s"], ["t"], k=3)
        self.assertEqual(results, [])
        self.assertTrue(complete)


class TestKevUrgency(unittest.TestCase):
    def test_overdue_and_ransomware_flags(self):
        records = {
            "CVE-2017-0144": {"due": "2022-08-10", "ransomware": True},
            "CVE-2021-44228": {"due": "2021-12-24", "ransomware": True},
        }
        path = [Edge("attacker", "WS01", "EXPLOITS", meta={"cve": "CVE-2017-0144"}),
                Edge("WS01", "DB01", "ADMIN_TO")]
        out = path_kev_urgency(path, records)
        self.assertEqual(out["earliest_due"], "2022-08-10")
        self.assertEqual(out["overdue"], ["CVE-2017-0144"])
        self.assertEqual(out["ransomware"], ["CVE-2017-0144"])


if __name__ == "__main__":
    unittest.main()
