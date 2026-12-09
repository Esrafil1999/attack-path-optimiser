"""Tests for apo.paths: BFS shortest path and simple-path enumeration."""

import unittest

from apo.graph import Edge, Graph
from apo.paths import bfs_shortest_path, edge_usage, enumerate_paths, reachable


def _line_graph():
    g = Graph()
    for src, dst, kind in [
        ("s", "a", "MEMBER_OF"),
        ("a", "t", "ADMIN_TO"),
        ("s", "b", "MEMBER_OF"),
        ("b", "t", "ADMIN_TO"),
        ("a", "b", "GENERIC_ALL"),
    ]:
        g.add_edge(Edge(src, dst, kind))
    return g


class TestPaths(unittest.TestCase):
    def test_shortest_path(self):
        g = _line_graph()
        path = bfs_shortest_path(g, ["s"], ["t"])
        self.assertIsNotNone(path)
        self.assertEqual(len(path), 2)
        self.assertEqual(path[-1].dst, "t")

    def test_no_path(self):
        g = _line_graph()
        self.assertIsNone(bfs_shortest_path(g, ["t"], ["s"]))
        self.assertFalse(reachable(g, ["t"], ["s"]))

    def test_enumerate_all_simple_paths(self):
        g = _line_graph()
        paths, truncated = enumerate_paths(g, ["s"], ["t"])
        self.assertFalse(truncated)
        # s-a-t, s-b-t, s-a-b-t
        self.assertEqual(len(paths), 3)
        self.assertEqual(sorted(len(p) for p in paths), [2, 2, 3])

    def test_enumeration_cuts_cycles(self):
        g = Graph()
        for src, dst in [("s", "a"), ("a", "b"), ("b", "a"), ("b", "t")]:
            g.add_edge(Edge(src, dst, "MEMBER_OF"))
        paths, _ = enumerate_paths(g, ["s"], ["t"])
        # Only s-a-b-t: the cycle a<->b must not be walked twice.
        self.assertEqual(len(paths), 1)
        self.assertEqual([e.dst for e in paths[0]], ["a", "b", "t"])

    def test_edge_usage(self):
        g = _line_graph()
        paths, _ = enumerate_paths(g, ["s"], ["t"])
        usage = edge_usage(paths)
        self.assertEqual(usage["s|MEMBER_OF|a"], 2)
        self.assertEqual(usage["a|ADMIN_TO|t"], 1)

    def test_max_len_bound(self):
        g = _line_graph()
        paths, _ = enumerate_paths(g, ["s"], ["t"], max_len=2)
        self.assertEqual(len(paths), 2)  # the 3-step path is cut off


if __name__ == "__main__":
    unittest.main()
