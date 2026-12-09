"""Tests for apo.ilp: shared-cost fix sets.

Hand-checked cases:
1. One patch, two hosts: attacker -> h1 and attacker -> h2 both exploit
   CVE-2017-0144 (cost 2 each as edges), h1/h2 -> t via ADMIN_TO (cost 8
   each). Edge-cost min-cut = 4 (both exploit edges). Shared-cost optimum
   = 2 (one patch action removes both). The ILP must find 2 and prove it.
2. Edge-actions-only graph: the shared-cost ILP must equal the v0.1
   min-cut (cost 3 on the test_fixset hand graph).
3. Greedy fallback (SciPy hidden): feasible, but labelled NOT PROVEN
   OPTIMAL — the honesty requirement, tested explicitly. v0.4: the
   gap is MEASURED against the packing lower bound, never "unknown".
"""

import sys
import unittest

from apo.graph import Edge, Graph
from apo.ilp import (
    _packing_lower_bound,
    build_fix_actions,
    greedy_connection_shared_cost,
    shared_cost_fixset,
)

try:
    import scipy  # noqa: F401
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False


def _shared_cve_graph():
    g = Graph()
    for host in ("h1", "h2"):
        g.add_edge(Edge("attacker", host, "EXPLOITS", cost=2,
                        meta={"cve": "CVE-2017-0144"}))
        g.add_edge(Edge(host, "t", "ADMIN_TO", cost=8))
    return g


def _hand_graph():
    g = Graph()
    for src, dst, cost in [
        ("s", "a", 3),
        ("s", "b", 1),
        ("a", "t", 1),
        ("b", "t", 3),
        ("a", "b", 1),
    ]:
        g.add_edge(Edge(src, dst, "MEMBER_OF", cost=cost))
    return g


class TestBuildFixActions(unittest.TestCase):
    def test_patch_action_groups_hosts(self):
        g = _shared_cve_graph()
        actions = build_fix_actions(g)
        patch = [a for a in actions if a.id == "patch:CVE-2017-0144"]
        self.assertEqual(len(patch), 1)
        self.assertEqual(patch[0].cost, 2)
        self.assertEqual(len(patch[0].edge_keys), 2)


@unittest.skipUnless(HAS_SCIPY, "SciPy (HiGHS) not installed")
class TestSharedCostILP(unittest.TestCase):
    def test_one_patch_beats_two_edge_fixes(self):
        g = _shared_cve_graph()
        result = shared_cost_fixset(g, ["attacker"], ["t"])
        self.assertIn("milp", result["solver"])
        self.assertEqual(result["cost"], 2)
        self.assertTrue(result["proven_optimal"])
        self.assertTrue(result["severed"])
        self.assertAlmostEqual(result["mip_gap"], 0.0)
        self.assertEqual(
            {a["id"] for a in result["actions"]}, {"patch:CVE-2017-0144"})

    def test_edge_actions_only_equals_min_cut(self):
        g = _hand_graph()
        result = shared_cost_fixset(g, ["s"], ["t"])
        self.assertEqual(result["cost"], 3)
        self.assertTrue(result["proven_optimal"])
        self.assertTrue(result["severed"])


class TestGreedyFallback(unittest.TestCase):
    def _without_scipy(self):
        saved = sys.modules.get("scipy")
        sys.modules["scipy"] = None
        return saved

    def _restore_scipy(self, saved):
        if saved is None:
            sys.modules.pop("scipy", None)
        else:
            sys.modules["scipy"] = saved

    def test_fallback_is_feasible_but_not_proven_optimal(self):
        g = _shared_cve_graph()
        saved = self._without_scipy()
        try:
            result = shared_cost_fixset(g, ["attacker"], ["t"])
        finally:
            self._restore_scipy(saved)
        self.assertIn("greedy fallback", result["solver"])
        self.assertTrue(result["severed"])
        self.assertFalse(result["proven_optimal"])
        self.assertIn("NOT PROVEN OPTIMAL", result["optimality"])
        # v0.4: the gap is a MEASURED number, never "unknown".
        self.assertIsInstance(result["lower_bound"], float)
        self.assertIsInstance(result["optimality_gap_pct"], float)
        self.assertLessEqual(result["lower_bound"], result["cost"])
        self.assertGreaterEqual(result["optimality_gap_pct"], 0.0)
        self.assertIn("measured", result["optimality"].lower())

    def test_fallback_gap_is_a_number_via_force_greedy(self):
        # Same check through the deterministic force_greedy switch
        # (no sys.modules surgery).
        g = _shared_cve_graph()
        result = shared_cost_fixset(g, ["attacker"], ["t"], force_greedy=True)
        self.assertIn("greedy fallback", result["solver"])
        self.assertTrue(result["severed"])
        self.assertFalse(result["proven_optimal"])
        self.assertIsInstance(result["lower_bound"], float)
        self.assertIsInstance(result["optimality_gap_pct"], float)
        self.assertLessEqual(result["lower_bound"], result["cost"])
        self.assertGreaterEqual(result["optimality_gap_pct"], 0.0)

    def test_connection_greedy_fallback(self):
        g = _shared_cve_graph()
        result = greedy_connection_shared_cost(g, ["attacker"], ["t"])
        self.assertEqual(result["cost"], 2)
        # The gap is a measured number now, not "unknown".
        self.assertIsInstance(result["optimality_gap_pct"], float)
        self.assertIsInstance(result["lower_bound"], float)
        self.assertLessEqual(result["lower_bound"], result["cost"])
        self.assertGreaterEqual(result["optimality_gap_pct"], 0.0)


class TestPackingLowerBound(unittest.TestCase):
    """The packing bound is a proven lower bound: it must never
    exceed the true optimum, on any graph where the optimum is
    known exactly (ILP, when SciPy is available)."""

    def test_bound_below_optimum_shared_cve(self):
        # Optimum is 2 (one patch). Hand-computed bound is 2 as well:
        # witness path attacker->h1->t (cheapest covering action 2),
        # then the second path is blocked because the patch action
        # also covers the first witness path.
        g = _shared_cve_graph()
        bound = _packing_lower_bound(g, ["attacker"], ["t"],
                                     build_fix_actions(g))
        self.assertEqual(bound["lower_bound"], 2)
        self.assertEqual(bound["witness_paths"], 1)

    def test_bound_below_optimum_hand_graph(self):
        # Optimum is 3 (edge-cost min-cut on this graph). The bound
        # finds two witnesses (s->a->t cheapest 1, s->b->t cheapest
        # 1) for a bound of 2 — weaker than the optimum, but valid:
        # it must never exceed it.
        g = _hand_graph()
        bound = _packing_lower_bound(g, ["s"], ["t"],
                                     build_fix_actions(g))
        self.assertEqual(bound["lower_bound"], 2)
        self.assertLessEqual(bound["lower_bound"], 3)

    @unittest.skipUnless(HAS_SCIPY, "SciPy (HiGHS) not installed")
    def test_bound_never_exceeds_ilp_optimum(self):
        for graph, starts, targets in [
            (_shared_cve_graph(), ["attacker"], ["t"]),
            (_hand_graph(), ["s"], ["t"]),
        ]:
            actions = build_fix_actions(graph)
            bound = _packing_lower_bound(graph, starts, targets, actions)
            optimum = shared_cost_fixset(graph, starts, targets)["cost"]
            self.assertLessEqual(bound["lower_bound"], optimum,
                                 f"packing bound {bound['lower_bound']} "
                                 f"exceeds ILP optimum {optimum}")

    def test_ilp_path_reports_zero_gap(self):
        # The exact path reports a gap too — 0.0, a number.
        g = _shared_cve_graph()
        result = shared_cost_fixset(g, ["attacker"], ["t"])
        self.assertIsInstance(result["optimality_gap_pct"], float)
        self.assertAlmostEqual(result["optimality_gap_pct"], 0.0)
        self.assertEqual(result["lower_bound"], result["cost"])


if __name__ == "__main__":
    unittest.main()
