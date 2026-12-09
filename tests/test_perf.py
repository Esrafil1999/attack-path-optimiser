"""Tests for apo.perf (v0.4): the large-graph generator and the
timing harness, at small scale so the tests stay fast.

The 10,000-node run itself is scripts/bench_large.py (too slow for
a unit test); its measured numbers live in output/perf-10k.json and
REPORT.md.
"""

import unittest

from apo.perf import generate_large_graph, measure_large_graph


class TestGenerateLargeGraph(unittest.TestCase):
    def test_small_graph_shape(self):
        bundle = generate_large_graph(
            n_users=100, n_computers=20, n_groups=10, n_servers=2,
            n_cloud_roles=2, n_service_accounts=2)
        stats = bundle["stats"]
        self.assertEqual(stats["nodes"], 100 + 20 + 10 + 2 + 2 + 2 + 2)
        self.assertGreater(stats["edges"], 200)
        self.assertEqual(bundle["starts"], ["u00000", "u00001", "u00002",
                                            "u00003", "u00004"])
        self.assertEqual(bundle["targets"], ["Domain Admins", "cloud-admin"])

    def test_deterministic_same_seed(self):
        a = generate_large_graph(n_users=50, n_computers=10, n_groups=5,
                                 n_servers=2, n_cloud_roles=2,
                                 n_service_accounts=2)
        b = generate_large_graph(n_users=50, n_computers=10, n_groups=5,
                                 n_servers=2, n_cloud_roles=2,
                                 n_service_accounts=2)
        self.assertEqual(a["graph"].stats(), b["graph"].stats())
        self.assertEqual([(e.src, e.kind, e.dst) for e in a["graph"].edges],
                         [(e.src, e.kind, e.dst) for e in b["graph"].edges])

    def test_starts_reach_targets(self):
        from apo.paths import bfs_shortest_path

        bundle = generate_large_graph(
            n_users=100, n_computers=20, n_groups=10, n_servers=2,
            n_cloud_roles=2, n_service_accounts=2)
        path = bfs_shortest_path(bundle["graph"], bundle["starts"],
                                 bundle["targets"])
        self.assertIsNotNone(path)


class TestMeasureLargeGraph(unittest.TestCase):
    def test_harness_runs_on_small_graph(self):
        bundle = generate_large_graph(
            n_users=100, n_computers=20, n_groups=10, n_servers=2,
            n_cloud_roles=2, n_service_accounts=2)
        result = measure_large_graph(bundle, step_timeout=60.0)
        self.assertEqual(set(result["steps"]), {
            "connection_score", "choke_ranking",
            "monte_carlo_99pct_one_target", "shared_cost_ilp",
            "exact_reachability"})
        self.assertTrue(result["steps"]["connection_score"]["completed"])
        self.assertGreater(
            result["steps"]["connection_score"]["score"], 0.0)
        mc = result["steps"]["monte_carlo_99pct_one_target"]
        self.assertTrue(mc["completed"])
        self.assertLessEqual(mc["ci_width"], 0.02 + 1e-9)
        self.assertFalse(result["steps"]["exact_reachability"]["computable"])


if __name__ == "__main__":
    unittest.main()
