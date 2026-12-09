"""End-to-end tests for the v0.2 ground-truth benchmark.

Runs all three labelled labs and asserts the pinned ground truths
(see lab/*/ground-truth.json). The benchmark is the seed of the public
benchmark: the labs, the inputs and the expected numbers are all
shipped in this repo so anyone can reproduce or beat them.
"""

import os
import unittest

from apo.cli import run_benchmark

BASE = os.path.join(os.path.dirname(__file__), "..")


class TestBenchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bench = run_benchmark(BASE, shared_cost=True)

    def test_all_three_labs_pass(self):
        self.assertEqual(self.bench["passed"], 3)
        self.assertEqual(self.bench["total"], 3)
        for lab in self.bench["labs"]:
            self.assertTrue(lab["passed"], lab["lab"])
            self.assertTrue(all(lab["checks"].values()), lab["lab"])

    def test_lab01_numbers(self):
        lab = self.bench["labs"][0]
        self.assertEqual(lab["lab"], "lab-01-corp")
        self.assertEqual(lab["paths_enumerated_v01"], 19)
        self.assertEqual(lab["connection_fix_cost"], 4)
        self.assertAlmostEqual(lab["most_likely_probability"], 1.0)
        self.assertEqual(lab["baseline_paths"], 1)

    def test_lab02_k8s_adds_paths(self):
        lab = self.bench["labs"][1]
        self.assertEqual(lab["lab"], "lab-02-k8s-cicd")
        self.assertEqual(lab["paths_enumerated_v01"], 40)
        self.assertEqual(lab["connection_fix_cost"], 6)
        # Shortest path is the 3-step CI/CD path; most-likely is 7 steps.
        self.assertEqual(lab["shortest_len"], 3)
        self.assertEqual(lab["most_likely_steps"], 7)

    def test_lab03_shortest_is_not_most_likely(self):
        lab = self.bench["labs"][2]
        self.assertEqual(lab["lab"], "lab-03-decoy")
        self.assertEqual(lab["paths_enumerated_v01"], 3)
        self.assertEqual(lab["connection_fix_cost"], 6)
        self.assertAlmostEqual(lab["most_likely_probability"], 0.69461, places=5)
        # Shortest path is 1 step; most-likely path is 3 steps.
        self.assertEqual(lab["shortest_len"], 1)
        self.assertEqual(lab["most_likely_steps"], 3)


if __name__ == "__main__":
    unittest.main()
