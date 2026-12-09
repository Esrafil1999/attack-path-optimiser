"""s-t reachability probability: a MEASURED estimate, exact on small
graphs, and rigorous bounds (v0.3) — closing the unknown gap.

The gap this closes
-------------------
v0.2's headline metric, the connection score, is a max-flow proxy:
it is in "route-capacity units", not a probability, and the gap
between it and the true s-t reachability probability was disclosed
as UNKNOWN. This module replaces the unknown with a measured number.

The hard truth (stated plainly, not worked around)
--------------------------------------------------
Computing the EXACT s-t reachability probability in a general graph
with independent edge probabilities is #P-complete (the classic
s-t reliability problem). Nobody can compute it exactly in
polynomial time for large graphs. So "fixing the gap" does NOT mean
exact computation in general. It means three things instead:

1. A Monte Carlo estimator with a 99% confidence interval (Hoeffding
   bounds, Bonferroni-corrected for adaptive stopping), so the
   estimate always carries its own error bar.
2. An EXACT computation (factoring / deletion-contraction with
   memoisation) that runs whenever the graph is small enough
   (<= 24 probabilistic edges), used to VALIDATE the estimator:
   on every lab we can report the actual estimation error.
3. Rigorous lower and upper bounds that provably contain the true
   probability on any graph, so the output always carries a proven
   interval around the truth.

What the output now carries, per crown jewel
--------------------------------------------
* connection score (the v0.2 proxy, unchanged)
* estimated reachability probability, with a 99% CI
* the exact probability, when computable (small graphs)
* the measured gap between the proxy and the estimate — a number,
  not "unknown" (with the unit caveat: the proxy is in
  route-capacity units, the estimate is a probability; the gap is
  reported as the raw numeric difference and labelled as such)
* the estimation error |estimate - exact|, when the exact value
  is known, and the bounds interval width

Model assumptions (documented, not hidden)
-------------------------------------------
* Edge traversal events are independent (same assumption as
  probability.py path probabilities).
* Edge probabilities come from edge_probability(): measured EPSS
  for exploit edges, documented priors otherwise. The priors are
  judgements, not measurements — see probability.py.
"""

from __future__ import annotations

import math
import random
from collections import deque

from .connection import max_flow_value
from .graph import Graph
from .probability import edge_probability, most_likely_paths

# Exact computation is attempted only when the number of probabilistic
# edges (0 < p < 1) is at most this. Factoring branches only on
# probabilistic edges, so the labs (8, 13, 5) are far inside the cap.
MAX_EXACT_PROBABILISTIC_EDGES = 24
# Safety valve on the factoring recursion, so a pathological graph
# cannot hang the tool. Hitting it means "exact not computable", not
# a wrong number.
MAX_EXACT_CALLS = 200_000

# Monte Carlo defaults. The adaptive schedule stops when the full
# 99% interval width is at most this (default 0.02), or the sample
# cap is hit. The seed is fixed so runs are reproducible.
# v0.4: 99% (was 95% in v0.3). The user ordered 99%: 100% is not
# required, but the 5% gap is where a competitor slips in. At 99%
# the Hoeffding half-width is larger, so the schedule needs more
# samples to reach the same 0.02 width (64,000 instead of 32,000 on
# the labs — the checkpoints are powers of two, so the first
# checkpoint whose width fits is 64k) — the sample counts are
# reported, not hidden.
CONFIDENCE_LEVEL = 0.99
ALPHA = 1.0 - CONFIDENCE_LEVEL  # 0.01
DEFAULT_TARGET_WIDTH = 0.02
DEFAULT_SAMPLE_CAP = 100_000
DEFAULT_SEED = 20261210
_MC_CHECKPOINTS = (2000, 4000, 8000, 16000, 32000, 64000, 100000)


# ---------------------------------------------------------------------------
# Probabilities
# ---------------------------------------------------------------------------

def edge_probabilities(graph: Graph, epss=None, kev=None, msf=None):
    """Traversal probability of every traversable edge, in edge order.

    Returns a list of (edge, probability) aligned with
    ``graph.traversable_edges()``. Edges with probability 0 can never
    be traversed; edges with probability 1 always are.
    """
    out = []
    for edge in graph.traversable_edges():
        prob, _reason = edge_probability(edge, epss=epss, kev=kev, msf=msf)
        out.append((edge, float(prob)))
    return out


def _edge_identity(edge) -> tuple:
    """Stable identity for one edge (parallel edges for different CVEs
    on the same host are different steps)."""
    return (edge.src, edge.kind, edge.dst, str(edge.meta.get("cve", "")))


# ---------------------------------------------------------------------------
# Exact computation: factoring (deletion-contraction) with memoisation
# ---------------------------------------------------------------------------

class _ExactBudgetExceeded(Exception):
    pass


def _simplify(edges: frozenset, starts: frozenset, target: str):
    """Drop edges that cannot lie on any start -> target path.

    Edges are (id, src, dst, p) tuples; the id keeps parallel edges
    distinct (a plain (src, dst, p) set would collapse two identical
    parallel edges into one and undercount the probability).
    An edge (u, v) is useful only when u is reachable from a start
    and v can reach the target. Self-loops are dropped. Returns
    (kept_edges, starts, target).
    """
    succ: dict[str, set] = {}
    pred: dict[str, set] = {}
    for (_i, u, v, _p) in edges:
        succ.setdefault(u, set()).add(v)
        pred.setdefault(v, set()).add(u)
    # Nodes reachable from any start.
    seen = set(starts)
    queue = deque(starts)
    while queue:
        u = queue.popleft()
        for v in succ.get(u, ()):  # noqa: B905 - dict.get default is fine
            if v not in seen:
                seen.add(v)
                queue.append(v)
    # Nodes that can reach the target.
    can = {target}
    queue = deque([target])
    while queue:
        v = queue.popleft()
        for u in pred.get(v, ()):  # noqa: B905
            if u not in can:
                can.add(u)
                queue.append(u)
    kept = frozenset(
        (i, u, v, p) for (i, u, v, p) in edges
        if u != v and u in seen and v in can
    )
    return kept, starts, target


def _contract(edges: frozenset, u: str, v: str) -> frozenset:
    """Merge node v into node u (edge u->v is present).

    Parallel edges between the same ordered pair are combined:
    p = 1 - prod(1 - p_i), since the combined step works when at
    least one of the parallel edges works. The combined edge keeps
    the smallest id of its group (ids only need to keep parallel
    edges distinct; two edges with the same id but different
    endpoints are still distinct tuples).
    """
    combined: dict[tuple[str, str], tuple[float, object]] = {}
    for (i, a, b, p) in edges:
        a2 = u if a == v else a
        b2 = u if b == v else b
        if a2 == b2:
            continue  # self-loop after merge: adds no reachability
        key = (a2, b2)
        if key in combined:
            old_p, old_i = combined[key]
            combined[key] = (1.0 - (1.0 - old_p) * (1.0 - p),
                             old_i if old_i < i else i)
        else:
            combined[key] = (p, i)
    return frozenset((i, a, b, p) for (a, b), (p, i) in combined.items())


def _factor(edges: frozenset, starts: frozenset, target: str,
            memo: dict, calls: list) -> float:
    """Exact P(starts can reach target) by factoring. Internal."""
    calls[0] += 1
    if calls[0] > MAX_EXACT_CALLS:
        raise _ExactBudgetExceeded()
    edges, starts, target = _simplify(edges, starts, target)
    if target in starts:
        return 1.0
    if not edges:
        return 0.0
    key = (edges, starts, target)
    if key in memo:
        return memo[key]
    # No probabilistic edge left: reachability is decided by the
    # always-present edges alone. After pruning, any remaining edge
    # lies on a start -> target route, so the target is reachable.
    branching = [e for e in edges if 0.0 < e[3] < 1.0]
    if not branching:
        memo[key] = 1.0
        return 1.0
    # Deterministic branching choice: sorted order, so the recursion
    # is reproducible.
    idx, u, v, p = sorted(branching, key=lambda e: (e[1], e[2], e[3], e[0]))[0]
    # Branch 1: edge present -> contract u and v.
    contracted = _contract(edges, u, v)
    new_starts = frozenset(u if s == v else s for s in starts)
    new_target = u if target == v else target
    present = _factor(contracted, new_starts, new_target, memo, calls)
    # Branch 2: edge absent -> delete it (by id, so a parallel twin
    # with the same endpoints survives).
    deleted = frozenset(e for e in edges if e[0] != idx)
    absent = _factor(deleted, starts, target, memo, calls)
    result = p * present + (1.0 - p) * absent
    memo[key] = result
    return result


def exact_reachability(graph: Graph, starts: list[str], target: str,
                       prob_list=None, epss=None, kev=None, msf=None,
                       max_probabilistic: int = MAX_EXACT_PROBABILISTIC_EDGES) -> dict:
    """Exact s-t reachability probability, when the graph is small.

    Returns {"value": float | None, "computable": bool, "reason": str,
    "calls": int, "probabilistic_edges": int}. ``value`` is None when
    the graph is too large for exact computation; the reason says so
    instead of a wrong number being returned.
    """
    if prob_list is None:
        prob_list = edge_probabilities(graph, epss=epss, kev=kev, msf=msf)
    # Edges carry an index so parallel edges stay distinct (see
    # _simplify). Edges with p == 0 can never be present and are
    # dropped before factoring.
    edges = frozenset(
        (i, e.src, e.dst, p)
        for (i, (e, p)) in enumerate(prob_list) if p > 0.0
    )
    n_prob = sum(1 for (_e, p) in prob_list if 0.0 < p < 1.0)
    if n_prob > max_probabilistic:
        return {
            "value": None,
            "computable": False,
            "reason": f"{n_prob} probabilistic edges exceeds the exact cap "
                      f"of {max_probabilistic}; exact computation is "
                      f"#P-complete in general and is not attempted.",
            "calls": 0,
            "probabilistic_edges": n_prob,
        }
    memo: dict = {}
    calls = [0]
    try:
        value = _factor(edges, frozenset(starts), target, memo, calls)
    except _ExactBudgetExceeded:
        return {
            "value": None,
            "computable": False,
            "reason": f"factoring exceeded the {MAX_EXACT_CALLS} call "
                      f"budget; exact computation aborted, not approximated.",
            "calls": calls[0],
            "probabilistic_edges": n_prob,
        }
    return {
        "value": float(value),
        "computable": True,
        "reason": "exact by factoring (deletion-contraction) with memoisation",
        "calls": calls[0],
        "probabilistic_edges": n_prob,
    }


# ---------------------------------------------------------------------------
# Monte Carlo estimator with a 99% confidence interval
# ---------------------------------------------------------------------------

def _hoeffding_half_width(samples: int, alpha: float) -> float:
    """Hoeffding half-width for a Bernoulli mean at level 1 - alpha."""
    return math.sqrt(math.log(2.0 / alpha) / (2.0 * samples))


def _one_sample(rng: random.Random, fixed_succ: dict, sampled_succ: dict,
                starts: list[str], target: str) -> bool:
    """One random realisation: is the target reachable?

    Each probabilistic edge is drawn at most once, when its source
    node is first reached. Edges out of unreached nodes cannot affect
    reachability, so not drawing them is exact, not an approximation.
    """
    seen = set(starts)
    queue = deque(starts)
    while queue:
        u = queue.popleft()
        if u == target:
            return True
        for v in fixed_succ.get(u, ()):  # noqa: B905
            if v not in seen:
                seen.add(v)
                queue.append(v)
        for v, p in sampled_succ.get(u, ()):  # noqa: B905
            if v not in seen and rng.random() < p:
                seen.add(v)
                queue.append(v)
    return target in seen


def monte_carlo_reachability(graph: Graph, starts: list[str], target: str,
                             prob_list=None, epss=None, kev=None, msf=None,
                             target_width: float = DEFAULT_TARGET_WIDTH,
                             sample_cap: int = DEFAULT_SAMPLE_CAP,
                             seed: int = DEFAULT_SEED) -> dict:
    """Adaptive Monte Carlo estimate with a 99% confidence interval.

    Samples in batches at pre-set checkpoints. At each checkpoint the
    Hoeffding interval is evaluated with a Bonferroni split of the
    1% error budget across the checkpoints, which keeps the 99%
    coverage valid under adaptive stopping (the naive "stop when the
    interval looks narrow" without correction does not). Sampling
    stops at the first checkpoint where the full interval width is
    at most ``target_width``, or at ``sample_cap``. Deterministic:
    the same seed always gives the same numbers.
    """
    if prob_list is None:
        prob_list = edge_probabilities(graph, epss=epss, kev=kev, msf=msf)
    if target in starts:
        return {
            "estimate": 1.0, "ci_low": 1.0, "ci_high": 1.0,
            "half_width": 0.0, "width": 0.0, "samples": 0,
            "seed": seed, "stopped_early": True, "target_width": target_width,
            "method": "target is a start node: reachability is 1 by definition",
        }
    fixed_succ: dict[str, list] = {}
    sampled_succ: dict[str, list] = {}
    for edge, p in prob_list:
        if p >= 1.0:
            fixed_succ.setdefault(edge.src, []).append(edge.dst)
        elif p > 0.0:
            sampled_succ.setdefault(edge.src, []).append((edge.dst, p))
        # p == 0 edges can never be traversed: ignored.
    checkpoints = [c for c in _MC_CHECKPOINTS if c <= sample_cap]
    if not checkpoints:
        checkpoints = [sample_cap]
    n_checks = len(checkpoints)
    alpha_check = ALPHA / n_checks
    rng = random.Random(seed)
    hits = 0
    sampled = 0
    estimate = 0.0
    half = 1.0
    stopped_early = False
    for checkpoint in checkpoints:
        while sampled < checkpoint:
            if _one_sample(rng, fixed_succ, sampled_succ, starts, target):
                hits += 1
            sampled += 1
        estimate = hits / sampled
        half = _hoeffding_half_width(sampled, alpha_check)
        if 2.0 * half <= target_width:
            stopped_early = True
            break
    return {
        "estimate": estimate,
        "ci_low": max(0.0, estimate - half),
        "ci_high": min(1.0, estimate + half),
        "half_width": half,
        "width": 2.0 * half,
        "samples": sampled,
        "seed": seed,
        "stopped_early": stopped_early,
        "target_width": target_width,
        "method": "Monte Carlo, Hoeffding 99% CI, Bonferroni-corrected "
                  f"for {n_checks} adaptive checkpoints (alpha per check "
                  f"{alpha_check:.5g})",
    }


def monte_carlo_fixed(graph: Graph, starts: list[str], target: str,
                      prob_list=None, epss=None, kev=None, msf=None,
                      samples: int = 2000, seed: int = DEFAULT_SEED) -> dict:
    """Fixed-N Monte Carlo estimate with a plain Hoeffding 99% CI.

    N is chosen in advance, so no peeking correction is needed. This
    is the estimator the CI-coverage test uses.
    """
    if prob_list is None:
        prob_list = edge_probabilities(graph, epss=epss, kev=kev, msf=msf)
    if target in starts:
        return {"estimate": 1.0, "ci_low": 1.0, "ci_high": 1.0,
                "half_width": 0.0, "samples": 0, "seed": seed}
    fixed_succ: dict[str, list] = {}
    sampled_succ: dict[str, list] = {}
    for edge, p in prob_list:
        if p >= 1.0:
            fixed_succ.setdefault(edge.src, []).append(edge.dst)
        elif p > 0.0:
            sampled_succ.setdefault(edge.src, []).append((edge.dst, p))
    rng = random.Random(seed)
    hits = 0
    for _ in range(samples):
        if _one_sample(rng, fixed_succ, sampled_succ, starts, target):
            hits += 1
    estimate = hits / samples
    half = _hoeffding_half_width(samples, ALPHA)
    return {
        "estimate": estimate,
        "ci_low": max(0.0, estimate - half),
        "ci_high": min(1.0, estimate + half),
        "half_width": half,
        "samples": samples,
        "seed": seed,
    }


# ---------------------------------------------------------------------------
# Rigorous bounds (provably contain the true probability)
# ---------------------------------------------------------------------------

def reachability_bounds(graph: Graph, starts: list[str], target: str,
                        prob_list=None, epss=None, kev=None, msf=None,
                        top_k: int = 20) -> dict:
    """Lower and upper bounds on the true reachability probability.

    Lower bound: the most-likely paths, greedily restricted to
    edge-disjoint ones. Edge-disjoint path events are independent
    (disjoint edge sets, independent edges), so
    P(at least one of them works) = 1 - prod(1 - p_i), and the true
    probability is at least that (these paths are a subset of all
    paths). If no path exists the bound is 0.

    Upper bound: the minimum s-t cut in the network where edge
    capacity is -log(1 - p). For the target to be reached, at least
    one edge of every s-t cut must be present, so for any cut C,
    R <= 1 - prod_{e in C}(1 - p_e); the cut minimising
    sum(-log(1 - p)) maximises prod(1 - p) and gives the tightest
    such bound: R <= 1 - exp(-mincut). Computed by max-flow
    (polynomial). An edge with p = 1 gets a huge capacity, so a cut
    through it alone gives a bound of 1 — correct, since such a cut
    cannot rule anything out.
    """
    if prob_list is None:
        prob_list = edge_probabilities(graph, epss=epss, kev=kev, msf=msf)
    # Path probabilities are recomputed from prob_list (by object
    # identity), not taken from most_likely_paths: that function
    # scores edges with edge_probability(), which is a different
    # source of truth than an explicit prob_list handed in by a
    # caller (e.g. a test). Using the same list everywhere keeps the
    # bounds consistent with the estimator and the exact value.
    prob_by_id = {id(edge): p for (edge, p) in prob_list}

    def _path_prob(path) -> float:
        p = 1.0
        for edge in path:
            p *= prob_by_id.get(id(edge), 1.0)
        return p

    # --- lower bound: edge-disjoint most-likely paths -----------------
    likely, _complete = most_likely_paths(
        graph, starts, [target], k=top_k, epss=epss, kev=kev, msf=msf
    )
    used_keys: set = set()
    lower = 0.0
    for _prob, path in likely:
        keys = {(e.src, e.kind, e.dst) for e in path}
        if keys & used_keys:
            continue
        used_keys |= keys
        lower = 1.0 - (1.0 - lower) * (1.0 - _path_prob(path))
    # --- upper bound: min-cut in -log(1-p) capacities -----------------
    prob_by_identity = {
        _edge_identity(edge): p for (edge, p) in prob_list
    }

    def capacity(edge):
        p = prob_by_identity.get(_edge_identity(edge), 1.0)
        if p >= 1.0:
            return 1e9
        if p <= 0.0:
            return 0.0
        return -math.log(1.0 - p)

    mincut = max_flow_value(graph, starts, [target], capacity)
    upper = 1.0 - math.exp(-mincut) if mincut < 1e8 else 1.0
    return {
        "lower": lower,
        "upper": upper,
        "method": "lower: edge-disjoint most-likely paths "
                  "(independent events); upper: min-cut in -log(1-p) "
                  "capacities (every s-t cut must have an edge present)",
    }


# ---------------------------------------------------------------------------
# Per-target analysis (what analyze() calls)
# ---------------------------------------------------------------------------

def analyze_reachability(graph: Graph, starts: list[str], targets: list[str],
                         epss=None, kev=None, msf=None,
                         target_width: float = DEFAULT_TARGET_WIDTH,
                         sample_cap: int = DEFAULT_SAMPLE_CAP,
                         seed: int = DEFAULT_SEED) -> dict:
    """Reachability analysis for every crown jewel.

    Per target: the v0.2 connection score (proxy), the Monte Carlo
    estimate with 99% CI, the exact value when computable, rigorous
    bounds, and the measured gap between the proxy and the estimate.
    The gap is a number now — with the unit caveat that the
    connection score is in route-capacity units while the estimate
    is a probability.
    """
    from .connection import connection_score

    prob_list = edge_probabilities(graph, epss=epss, kev=kev, msf=msf)
    per_target = []
    for target in targets:
        conn = connection_score(graph, starts, [target],
                                epss=epss, kev=kev, msf=msf)
        mc = monte_carlo_reachability(
            graph, starts, target, prob_list=prob_list,
            target_width=target_width, sample_cap=sample_cap, seed=seed,
        )
        exact = exact_reachability(
            graph, starts, target, prob_list=prob_list,
        )
        bounds = reachability_bounds(
            graph, starts, target, prob_list=prob_list,
            epss=epss, kev=kev, msf=msf,
        )
        estimate = mc["estimate"]
        exact_value = exact["value"]
        error = (abs(estimate - exact_value)
                 if exact_value is not None else None)
        exact_in_ci = (exact_value is not None
                       and mc["ci_low"] <= exact_value <= mc["ci_high"])
        bounds_ok = (exact_value is None
                     or (bounds["lower"] - 1e-9 <= exact_value
                         <= bounds["upper"] + 1e-9))
        per_target.append({
            "target": target,
            "connection_score": conn["score"],
            "connection_unit": conn["unit"],
            "estimate": estimate,
            "ci_low": mc["ci_low"],
            "ci_high": mc["ci_high"],
            "ci_half_width": mc["half_width"],
            "ci_width": mc["width"],
            "samples": mc["samples"],
            "seed": seed,
            "exact": exact_value,
            "exact_computable": exact["computable"],
            "exact_reason": exact["reason"],
            "exact_calls": exact["calls"],
            "lower_bound": bounds["lower"],
            "upper_bound": bounds["upper"],
            "bounds_width": bounds["upper"] - bounds["lower"],
            # The measured gap: the proxy minus the estimate, as a
            # number. Units differ (route-capacity vs probability),
            # so the gap is a scale difference, not a probability
            # error — the estimation error is reported separately.
            "gap_proxy_vs_estimate": conn["score"] - estimate,
            "estimation_error_vs_exact": error,
            "exact_inside_ci": exact_in_ci,
            "bounds_contain_exact": bounds_ok,
        })
    return {
        "tool": "attack-path-optimiser",
        "version": "0.5.0",
        "confidence_level": CONFIDENCE_LEVEL,
        "method": "Monte Carlo (Hoeffding 99% CI, Bonferroni-corrected "
                  "adaptive stopping) + exact factoring on small graphs "
                  "+ rigorous lower/upper bounds. Exact s-t reachability "
                  "is #P-complete in general, so the estimate + CI + "
                  "bounds replace the unknown gap; they do not claim "
                  "exactness where the math forbids it.",
        "target_width": target_width,
        "sample_cap": sample_cap,
        "per_target": per_target,
    }
