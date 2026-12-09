"""Tests for apo.fixset: exact min-cut, greedy baseline, verification.

The small hand-built graph used here is:
    s -> a (3), s -> b (1), a -> t (1), b -> t (3), a -> b (1)
The exact minimum s-t cut costs 3 ({s->b, a->b, a->t}); the greedy
baseline costs 4 ({b->t, a->t}) — a 33% waste, verified by hand.
"""

import unittest

from apo.graph import Edge, Graph
from apo.fixset import apply_fixset, greedy_fixset, min_cut_fixset, verify_fixset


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


class TestMinCut(unittest.TestCase):
    def test_exact_min_cut_value_and_edges(self):
        g = _hand_graph()
        cost, cut = min_cut_fixset(g, ["s"], ["t"])
        self.assertEqual(cost, 3)
        self.assertEqual(
            {e.key for e in cut},
            {"s|MEMBER_OF|b", "a|MEMBER_OF|b", "a|MEMBER_OF|t"},
        )

    def test_min_cut_severs_everything(self):
        g = _hand_graph()
        _, cut = min_cut_fixset(g, ["s"], ["t"])
        self.assertTrue(verify_fixset(g, ["s"], ["t"], cut)["severed"])

    def test_greedy_is_suboptimal(self):
        g = _hand_graph()
        cost, chosen = greedy_fixset(g, ["s"], ["t"])
        self.assertEqual(cost, 4)  # 33% more than the exact 3
        self.assertTrue(verify_fixset(g, ["s"], ["t"], chosen)["severed"])

    def test_single_path_cut_is_cheapest_edge(self):
        g = Graph()
        for src, dst, cost in [("s", "a", 5), ("a", "t", 2)]:
            g.add_edge(Edge(src, dst, "MEMBER_OF", cost=cost))
        cost, cut = min_cut_fixset(g, ["s"], ["t"])
        self.assertEqual(cost, 2)
        self.assertEqual([e.key for e in cut], ["a|MEMBER_OF|t"])

    def test_unfixable_edge_is_never_cut(self):
        # The only path runs entirely over a structural edge, so no
        # finite fix set exists.
        g = Graph()
        g.add_edge(Edge("s", "t", "IS_DC_FOR", cost=None))
        with self.assertRaises(ValueError):
            min_cut_fixset(g, ["s"], ["t"])
        # Greedy must refuse too, not silently "fix" the structural edge.
        with self.assertRaises(ValueError):
            greedy_fixset(g, ["s"], ["t"])

    def test_parallel_edges_are_exact(self):
        # Two parallel edges s->t with costs 2 and 5: the cut must take
        # both (cost 7), not just one — the middle-node trick handles this.
        g = Graph()
        g.add_edge(Edge("s", "t", "MEMBER_OF", cost=2, label="first"))
        g.add_edge(Edge("s", "t", "GENERIC_ALL", cost=5, label="second"))
        cost, cut = min_cut_fixset(g, ["s"], ["t"])
        self.assertEqual(cost, 7)
        self.assertEqual(len(cut), 2)

    def test_apply_fixset_keeps_other_edges(self):
        g = _hand_graph()
        _, cut = min_cut_fixset(g, ["s"], ["t"])
        fixed = apply_fixset(g, cut)
        self.assertEqual(len(fixed.edges), len(g.edges) - len(cut))
        self.assertEqual(len(g.edges), 5)  # original untouched


if __name__ == "__main__":
    unittest.main()
