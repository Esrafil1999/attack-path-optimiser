"""Tests for apo.reachability (v0.3): the measured gap.

Every exact value below is hand-computed (independently of the code),
so the exact enumerator is tested against arithmetic, not against
itself:

* single edge p=0.5                    -> 0.5
* two parallel edges 0.5, 0.5          -> 1 - 0.5*0.5 = 0.75
* two series edges 0.5, 0.5            -> 0.5*0.5 = 0.25
* diamond (0.5 on all four edges)      -> 1 - (1-0.25)^2 = 0.4375
* deterministic path (1.0, 1.0)        -> 1.0
* disconnected                         -> 0.0
* mixed: s->a 0.5, a->t 1.0, s->t 0.25  -> 1 - (1-0.5)(1-0.25) = 0.625
* irrelevant edge off the s-t route    -> does not change the answer

The Monte Carlo estimator is tested against the exact value on
these graphs, the 99% CI is tested for coverage over 200 seeded
runs (a real statistical check, not a single lucky draw), and the
bounds are tested to always contain the exact value.
"""

import unittest

from apo.graph import Edge, Graph
from apo.reachability import (
    analyze_reachability,
    edge_probabilities,
    exact_reachability,
    monte_carlo_fixed,
    monte_carlo_reachability,
    reachability_bounds,
)


def _graph(edge_specs):
    """Hand graph from (src, dst, prob) triples; prob is carried in
    an explicit prob_list (edge_probability would call MEMBER_OF
    deterministic, so the tests hand the probabilities in)."""
    g = Graph()
    for src, dst, _p in edge_specs:
        g.add_edge(Edge(src, dst, "MEMBER_OF"))
    prob_list = [(e, p) for e, (_s, _d, p) in zip(g.traversable_edges(), edge_specs)]
    return g, prob_list


class TestExact(unittest.TestCase):
    def _check(self, specs, expected):
        g, prob_list = _graph(specs)
        result = exact_reachability(g, ["s"], "t", prob_list=prob_list)
        self.assertTrue(result["computable"], result["reason"])
        self.assertAlmostEqual(result["value"], expected, places=9)

    def test_single_edge(self):
        self._check([("s", "t", 0.5)], 0.5)

    def test_parallel_edges(self):
        self._check([("s", "t", 0.5), ("s", "t", 0.5)], 0.75)

    def test_series_edges(self):
        self._check([("s", "a", 0.5), ("a", "t", 0.5)], 0.25)

    def test_diamond(self):
        self._check([("s", "a", 0.5), ("s", "b", 0.5),
                     ("a", "t", 0.5), ("b", "t", 0.5)], 0.4375)

    def test_deterministic_path(self):
        self._check([("s", "a", 1.0), ("a", "t", 1.0)], 1.0)

    def test_disconnected(self):
        self._check([("s", "a", 0.5)], 0.0)

    def test_mixed(self):
        self._check([("s", "a", 0.5), ("a", "t", 1.0), ("s", "t", 0.25)], 0.625)

    def test_irrelevant_edge_ignored(self):
        self._check([("s", "t", 0.5), ("s", "x", 0.9), ("x", "y", 0.9)], 0.5)

    def test_target_is_start(self):
        g, prob_list = _graph([("s", "t", 0.5)])
        result = exact_reachability(g, ["t"], "t", prob_list=prob_list)
        self.assertTrue(result["computable"])
        self.assertAlmostEqual(result["value"], 1.0)

    def test_too_many_probabilistic_edges_not_computed(self):
        # A 25-edge series chain: 25 probabilistic edges exceeds the
        # cap of 24, so the exact value must come back as "not
        # computable" with a reason — never as a faked number.
        specs = [("n%02d" % i, "n%02d" % (i + 1), 0.5) for i in range(25)]
        specs[0] = ("s", "n01", 0.5)
        specs[-1] = ("n24", "t", 0.5)
        g, prob_list = _graph(specs)
        result = exact_reachability(g, ["s"], "t", prob_list=prob_list)
        self.assertFalse(result["computable"])
        self.assertIsNone(result["value"])
        self.assertIn("25", result["reason"])


class TestMonteCarlo(unittest.TestCase):
    def test_estimate_close_to_exact(self):
        # Diamond graph, exact 0.4375. Fixed seed, 20k samples:
        # the estimate must land within the CI half-width of the
        # truth (and the CI must contain it).
        g, prob_list = _graph([("s", "a", 0.5), ("s", "b", 0.5),
                               ("a", "t", 0.5), ("b", "t", 0.5)])
        result = monte_carlo_fixed(g, ["s"], "t", prob_list=prob_list,
                                   samples=20000, seed=7)
        self.assertLess(abs(result["estimate"] - 0.4375), 0.03)
        self.assertLessEqual(result["ci_low"], 0.4375)
        self.assertGreaterEqual(result["ci_high"], 0.4375)

    def test_ci_coverage(self):
        # 200 independent runs, each a fixed-N 99% CI on the diamond
        # graph (exact 0.4375). A valid 99% interval must contain the
        # truth in about 99% of runs. We require >= 97% (194/200):
        # with true coverage 0.99 the standard error is ~0.7%, so
        # 97% is ~3 sigma below the mean — and the Hoeffding
        # interval is conservative (it over-covers: measured 200/200
        # on this graph), so a failure here means the interval is
        # genuinely miscalibrated, not bad luck. The observed
        # coverage is reported in the failure message.
        g, prob_list = _graph([("s", "a", 0.5), ("s", "b", 0.5),
                               ("a", "t", 0.5), ("b", "t", 0.5)])
        covered = 0
        runs = 200
        for seed in range(runs):
            result = monte_carlo_fixed(g, ["s"], "t", prob_list=prob_list,
                                       samples=1000, seed=seed)
            if result["ci_low"] <= 0.4375 <= result["ci_high"]:
                covered += 1
        self.assertGreaterEqual(covered, 194,
                                f"99% CI coverage {covered}/{runs} "
                                f"({100.0 * covered / runs:.1f}%) is below 97%")

    def test_adaptive_stops_at_target_width(self):
        g, prob_list = _graph([("s", "a", 0.5), ("s", "b", 0.5),
                               ("a", "t", 0.5), ("b", "t", 0.5)])
        result = monte_carlo_reachability(g, ["s"], "t", prob_list=prob_list,
                                          target_width=0.02, sample_cap=100000,
                                          seed=42)
        self.assertLessEqual(result["width"], 0.02 + 1e-12)
        self.assertLessEqual(result["samples"], 100000)
        self.assertTrue(result["stopped_early"])
        self.assertLessEqual(result["ci_low"], 0.4375)
        self.assertGreaterEqual(result["ci_high"], 0.4375)

    def test_deterministic_same_seed(self):
        g, prob_list = _graph([("s", "a", 0.5), ("s", "b", 0.5),
                               ("a", "t", 0.5), ("b", "t", 0.5)])
        a = monte_carlo_reachability(g, ["s"], "t", prob_list=prob_list, seed=99)
        b = monte_carlo_reachability(g, ["s"], "t", prob_list=prob_list, seed=99)
        self.assertEqual(a, b)

    def test_target_is_start_is_one(self):
        g, prob_list = _graph([("s", "t", 0.5)])
        result = monte_carlo_reachability(g, ["t"], "t", prob_list=prob_list)
        self.assertEqual(result["estimate"], 1.0)
        self.assertEqual(result["samples"], 0)


class TestBounds(unittest.TestCase):
    def _check_bounds(self, specs, expected):
        g, prob_list = _graph(specs)
        bounds = reachability_bounds(g, ["s"], "t", prob_list=prob_list)
        self.assertLessEqual(bounds["lower"], expected + 1e-9)
        self.assertGreaterEqual(bounds["upper"], expected - 1e-9)
        self.assertLessEqual(bounds["lower"], bounds["upper"] + 1e-9)
        return bounds

    def test_bounds_contain_exact(self):
        self._check_bounds([("s", "t", 0.5)], 0.5)
        self._check_bounds([("s", "t", 0.5), ("s", "t", 0.5)], 0.75)
        self._check_bounds([("s", "a", 0.5), ("a", "t", 0.5)], 0.25)
        self._check_bounds([("s", "a", 0.5), ("s", "b", 0.5),
                            ("a", "t", 0.5), ("b", "t", 0.5)], 0.4375)
        self._check_bounds([("s", "a", 1.0), ("a", "t", 1.0)], 1.0)
        self._check_bounds([("s", "a", 0.5)], 0.0)

    def test_bounds_are_tight_on_series(self):
        # One path only: lower bound is the path probability and the
        # upper bound is the min-cut bound through its weakest edge.
        bounds = self._check_bounds([("s", "a", 0.5), ("a", "t", 0.5)], 0.25)
        self.assertAlmostEqual(bounds["lower"], 0.25)
        self.assertAlmostEqual(bounds["upper"], 0.5)


class TestAnalyzeIntegration(unittest.TestCase):
    def test_reachability_section_on_lab01(self):
        from apo.cli import analyze

        report = analyze("samples/bloodhound", "samples/cloud/aws-iam.json",
                         "samples/lab-nessus.csv", "data", "lab/config.json")
        self.assertIn("reachability", report)
        self.assertEqual(report["version"], "0.5.0")
        per_target = {t["target"]: t for t in report["reachability"]["per_target"]}
        self.assertEqual(set(per_target), {"Domain Admins", "cloud-admin"})
        for target, entry in per_target.items():
            # The gap is a number now, not "unknown".
            self.assertIsInstance(entry["gap_proxy_vs_estimate"], float)
            self.assertTrue(entry["exact_computable"])
            self.assertAlmostEqual(entry["exact"], 1.0)
            self.assertTrue(entry["exact_inside_ci"])
            self.assertTrue(entry["bounds_contain_exact"])
            self.assertLess(entry["estimation_error_vs_exact"], 0.03)

    def test_lab03_estimate_matches_exact(self):
        from apo.cli import analyze

        report = analyze("samples/lab-03/bloodhound", "samples/lab-03/cloud-empty.json",
                         "samples/lab-03/nessus.csv", "data",
                         "lab/lab-03-decoy/config.json")
        entry = report["reachability"]["per_target"][0]
        self.assertEqual(entry["target"], "DB01")
        self.assertAlmostEqual(entry["exact"], 0.9069747686828551, places=9)
        self.assertLess(entry["estimation_error_vs_exact"], 0.01)
        self.assertTrue(entry["exact_inside_ci"])
        self.assertTrue(entry["bounds_contain_exact"])
        # The bounds are tight on this lab (width < 0.01).
        self.assertLess(entry["bounds_width"], 0.01)


if __name__ == "__main__":
    unittest.main()
