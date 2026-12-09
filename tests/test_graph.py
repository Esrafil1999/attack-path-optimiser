"""Tests for apo.graph."""

import unittest

from apo.graph import Edge, Graph, Node


class TestGraph(unittest.TestCase):
    def test_add_and_lookup(self):
        g = Graph()
        g.add_node(Node("a.smith", "user", "Alan Smith"))
        g.add_edge(Edge("a.smith", "Domain Admins", "MEMBER_OF"))
        self.assertEqual(g.node("a.smith").type, "user")
        self.assertEqual(len(g.edges), 1)
        # add_edge auto-creates missing nodes
        self.assertEqual(g.node("Domain Admins").type, "unknown")

    def test_successors_traversable_only(self):
        g = Graph()
        g.add_edge(Edge("h", "CVE-1", "HAS_VULN", traversable=False))
        g.add_edge(Edge("h", "u", "HAS_SESSION"))
        self.assertEqual([e.dst for e in g.successors("h")], ["u"])
        self.assertEqual(len(g.successors("h", traversable_only=False)), 2)

    def test_copy_and_remove(self):
        g = Graph()
        e1 = Edge("a", "b", "MEMBER_OF")
        e2 = Edge("b", "c", "ADMIN_TO")
        g.add_edge(e1)
        g.add_edge(e2)
        g2 = g.remove_edges([e1])
        self.assertEqual(len(g2.edges), 1)
        self.assertEqual(len(g.edges), 2)  # original untouched

    def test_default_costs(self):
        self.assertEqual(Edge("a", "b", "MEMBER_OF").cost, 1)
        self.assertEqual(Edge("a", "b", "HAS_SESSION").cost, 3)
        self.assertIsNone(Edge("a", "b", "IS_DC_FOR").cost)

    def test_stats(self):
        g = Graph()
        g.add_edge(Edge("a", "b", "MEMBER_OF"))
        g.add_edge(Edge("b", "c", "EXPLOITS"))
        stats = g.stats()
        self.assertEqual(stats["nodes"], 3)
        self.assertEqual(stats["edges"], 2)
        self.assertEqual(stats["edge_kinds"]["MEMBER_OF"], 1)


if __name__ == "__main__":
    unittest.main()
