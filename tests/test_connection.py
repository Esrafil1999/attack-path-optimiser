"""Tests for apo.connection: the CSF connection-based metric.

Hand-built graph (same as test_fixset):
    s -> a (3), s -> b (1), a -> t (1), b -> t (3), a -> b (1)
All edges are deterministic (prob 1.0), so the connection score is
the plain max-flow: 2.0 (two disjoint routes, s-a and s-b).

Hand-checked connection drops (C(G) - C(G - e)):
* s->a, s->b, a->t, b->t: drop 1.0 each (each carries one unit of flow).
* a->b: drop 0.0 (it is a detour; removing it leaves both routes).
Sparsest choke (drop / cost): a->t and s->b tie at 1.0 per cost.

The v0.2 fix set is the same exact min-cut as v0.1 (cost 3) — the cut
was already right; what was wrong was the metric and the verification.
Verification is by flow == 0, with no path enumeration.
"""

import unittest

from apo.connection import (
    connection_fixset,
    connection_score,
    edge_connection_drops,
    greedy_connection_fixset,
    sparsest_choke,
    verify_severed_by_flow,
)
from apo.graph import Edge, Graph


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


class TestConnectionScore(unittest.TestCase):
    def test_score_is_max_flow(self):
        g = _hand_graph()
        result = connection_score(g, ["s"], ["t"])
        self.assertAlmostEqual(result["score"], 2.0)
        self.assertIn("proxy", result["unit"])

    def test_score_zero_when_disconnected(self):
        g = Graph()
        g.add_edge(Edge("s", "a", "MEMBER_OF"))
        result = connection_score(g, ["s"], ["t"])
        self.assertAlmostEqual(result["score"], 0.0)


class TestEdgeDrops(unittest.TestCase):
    def test_drops(self):
        g = _hand_graph()
        drops = {d["key"]: d["drop"] for d in edge_connection_drops(g, ["s"], ["t"])}
        self.assertAlmostEqual(drops["s|MEMBER_OF|a"], 1.0)
        self.assertAlmostEqual(drops["s|MEMBER_OF|b"], 1.0)
        self.assertAlmostEqual(drops["a|MEMBER_OF|t"], 1.0)
        self.assertAlmostEqual(drops["b|MEMBER_OF|t"], 1.0)
        self.assertAlmostEqual(drops["a|MEMBER_OF|b"], 0.0)

    def test_sparsest_choke(self):
        g = _hand_graph()
        ranked = sparsest_choke(edge_connection_drops(g, ["s"], ["t"]))
        top = {r["key"] for r in ranked[:2]}
        self.assertEqual(top, {"a|MEMBER_OF|t", "s|MEMBER_OF|b"})
        self.assertAlmostEqual(ranked[0]["drop_per_cost"], 1.0)
        # The detour edge carries no connection: it is never a choke point.
        self.assertNotIn("a|MEMBER_OF|b", {r["key"] for r in ranked if r["drop"] > 0})


class TestConnectionFixset(unittest.TestCase):
    def test_fixset_matches_v01_min_cut(self):
        g = _hand_graph()
        result = connection_fixset(g, ["s"], ["t"])
        self.assertEqual(result["cost"], 3)
        self.assertEqual(
            {e.key for e in result["edges"]},
            {"s|MEMBER_OF|b", "a|MEMBER_OF|b", "a|MEMBER_OF|t"},
        )
        self.assertAlmostEqual(result["score_before"], 2.0)
        self.assertAlmostEqual(result["score_after"], 0.0)
        self.assertTrue(result["severed"])
        self.assertAlmostEqual(result["cost_per_connection"], 1.5)
        self.assertIn("EXACT", result["optimality"])

    def test_verify_by_flow(self):
        g = _hand_graph()
        result = connection_fixset(g, ["s"], ["t"])
        self.assertTrue(verify_severed_by_flow(g, ["s"], ["t"], result["edges"])["severed"])
        self.assertFalse(verify_severed_by_flow(g, ["s"], ["t"], [])["severed"])

    def test_greedy_connection_gap(self):
        g = _hand_graph()
        result = greedy_connection_fixset(g, ["s"], ["t"])
        # Greedy-by-connection also wastes budget here: 4 vs the exact 3.
        self.assertEqual(result["cost"], 4)
        self.assertIn("No proven approximation bound", result["optimality"])


if __name__ == "__main__":
    unittest.main()
