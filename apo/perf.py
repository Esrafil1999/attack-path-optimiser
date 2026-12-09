"""Performance at scale (v0.4): a ~10,000-node synthetic graph and
timings for the core steps.

The graph is layered and realistic for an enterprise AD estate:
owned users (starts) -> computers (sessions) -> groups (membership)
-> servers -> Domain Admins, plus vulnerability edges (EXPLOITS with
real CVE ids), kerberoasting, and a cloud IAM chain to cloud-admin.
Every edge has a unique (src, kind, dst) triple, so no two edges
collapse under ``Graph.remove_edges`` (which keys on that triple).

Honest notes on the numbers
---------------------------
* v0.5: ``Graph.successors`` now uses an adjacency index (built
  lazily, invalidated on mutation), so BFS and Edmonds-Karp are
  O(E) per augmenting path instead of O(V x E). The choke ranking
  also skips edges whose (u, v) pair carries no flow in the computed
  max-flow — those have drop exactly 0.0 (the flow found is still
  feasible without them) — so the full ranking is measured for real
  below, not projected. See apo/connection.py.
* Monte Carlo is timed per crown jewel at the v0.4 99% target
  width (0.02). Exact factoring is not attempted on this graph
  (far over the 24-probabilistic-edge cap) — recorded as
  "not computable", which is the correct answer, not a failure.
"""

from __future__ import annotations

import random
import signal
import time

from .connection import connection_score, edge_connection_drops
from .graph import Edge, Graph, Node
from .ilp import shared_cost_fixset
from .reachability import exact_reachability, monte_carlo_reachability

# Fixed seed: the same graph every run, so timings are comparable.
DEFAULT_SEED = 20261210

# A small pool of real CVE ids for the EXPLOITS edges. Without EPSS
# data they fall back to the documented 0.05 prior (see
# probability.py); the perf harness is about graph size, not about
# the CVE values.
CVE_POOL = [
    "CVE-2021-44228",  # Log4Shell
    "CVE-2017-0144",   # EternalBlue
    "CVE-2020-1472",   # Zerologon
    "CVE-2023-23397",  # Outlook elevation
    "CVE-2023-48795",  # Terrapin
    "CVE-2021-34527",  # PrintNightmare
    "CVE-2019-0708",   # BlueKeep
    "CVE-2020-0688",   # Exchange
]


def generate_large_graph(n_users: int = 8000, n_computers: int = 1500,
                         n_groups: int = 400, n_servers: int = 50,
                         n_cloud_roles: int = 20, n_service_accounts: int = 28,
                         seed: int = DEFAULT_SEED) -> dict:
    """Build the ~10,000-node synthetic estate.

    Returns {"graph": Graph, "starts": [...], "targets": [...],
    "stats": {...}}. Deterministic for a fixed seed.
    """
    rng = random.Random(seed)
    graph = Graph()

    users = [f"u{i:05d}" for i in range(n_users)]
    computers = [f"c{i:05d}" for i in range(n_computers)]
    groups = [f"g{i:04d}" for i in range(n_groups)]
    servers = [f"s{i:02d}" for i in range(n_servers)]
    roles = [f"r{i:02d}" for i in range(n_cloud_roles)]
    svc = [f"svc{i:02d}" for i in range(n_service_accounts)]

    for u in users:
        graph.add_node(Node(u, "user"))
    for c in computers:
        graph.add_node(Node(c, "computer"))
    for g in groups:
        graph.add_node(Node(g, "group"))
    for s in servers:
        graph.add_node(Node(s, "computer"))
    for r in roles:
        graph.add_node(Node(r, "iam_role"))
    for s in svc:
        graph.add_node(Node(s, "user"))
    graph.add_node(Node("Domain Admins", "group"))
    graph.add_node(Node("cloud-admin", "iam_role"))

    def add(src, dst, kind, **meta):
        graph.add_edge(Edge(src, dst, kind, meta=meta))

    # Membership: each user in one group; some groups nested.
    for u in users:
        add(u, rng.choice(groups), "MEMBER_OF")
    for _ in range(200):
        a, b = rng.sample(groups, 2)
        add(a, b, "MEMBER_OF")
    # Ten groups are members of Domain Admins.
    for g in rng.sample(groups, min(10, n_groups)):
        add(g, "Domain Admins", "MEMBER_OF")

    # Local admin: each group administers three computers.
    for g in groups:
        for c in rng.sample(computers, 3):
            add(g, c, "ADMIN_TO")
    # Some groups administer servers; servers' admin groups reach
    # Domain Admins through the membership above.
    for s in servers:
        for g in rng.sample(groups, 2):
            add(g, s, "ADMIN_TO")

    # Sessions: each computer has two logged-on users.
    for c in computers:
        for u in rng.sample(users, 2):
            add(c, u, "HAS_SESSION")

    # Vulnerability edges: users exploit computers (one CVE each).
    for _ in range(2500):
        add(rng.choice(users), rng.choice(computers + servers), "EXPLOITS",
            cve=rng.choice(CVE_POOL))

    # Kerberoasting: users -> service accounts.
    for _ in range(300):
        add(rng.choice(users), rng.choice(svc), "KERBEROAST")

    # Cloud: role chains, instance profiles, leaked credentials.
    for i in range(n_cloud_roles - 1):
        add(roles[i], roles[i + 1], "ASSUME_ROLE")
    for c in rng.sample(computers, min(150, n_computers)):
        add(c, rng.choice(roles), "INSTANCE_PROFILE")
    for u in rng.sample(users, min(50, n_users)):
        add(u, rng.choice(roles), "LEAKED_CREDENTIAL")

    # Planted backbone (guaranteed connectivity, so the scores are
    # meaningful rather than 0): owned users reach both crown jewels.
    starts = users[:5]
    add(starts[0], computers[0], "HAS_SESSION")
    add(groups[0], computers[0], "ADMIN_TO")
    add(groups[0], "Domain Admins", "MEMBER_OF")
    add(starts[1], servers[0], "EXPLOITS", cve="CVE-2021-44228")
    add(groups[1], servers[0], "ADMIN_TO")
    add(groups[1], "Domain Admins", "MEMBER_OF")
    add(starts[2], roles[0], "LEAKED_CREDENTIAL")
    add(roles[-1], "cloud-admin", "ASSUME_ROLE")

    return {
        "graph": graph,
        "starts": starts,
        "targets": ["Domain Admins", "cloud-admin"],
        "stats": graph.stats(),
    }


def _timed(fn):
    """Run fn() and return (result, seconds)."""
    start = time.monotonic()
    result = fn()
    return result, time.monotonic() - start


class _StepTimeout(Exception):
    pass


def _timed_or_timeout(fn, timeout: float):
    """Run fn() with a wall-clock timeout (main thread only).

    Returns (result, seconds, completed). A step that does not
    finish in time returns completed=False and result=None — the
    timeout is reported, never faked.
    """
    def _handler(signum, frame):  # noqa: ARG001
        raise _StepTimeout()

    old = signal.signal(signal.SIGALRM, _handler)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        start = time.monotonic()
        result = fn()
        return result, time.monotonic() - start, True
    except _StepTimeout:
        return None, timeout, False
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def measure_large_graph(bundle: dict, step_timeout: float = 900.0) -> dict:
    """Time the core steps on the generated graph.

    Returns a dict of step -> {"seconds": float, ...}. Steps that
    cannot complete in ``step_timeout`` seconds are reported with
    "completed": False and the timeout — never faked, never projected.
    The choke ranking is measured for real (full run, v0.5); the v0.4
    harness projected it from one max-flow time (~10.4 days).
    """
    graph = bundle["graph"]
    starts = bundle["starts"]
    targets = bundle["targets"]
    out: dict = {"graph_stats": bundle["stats"], "steps": {}}

    # 1. Connection score (one max-flow).
    result, secs, done = _timed_or_timeout(
        lambda: connection_score(graph, starts, targets), step_timeout)
    if done:
        out["steps"]["connection_score"] = {
            "seconds": round(secs, 3),
            "score": result["score"],
            "completed": True,
        }
    else:
        out["steps"]["connection_score"] = {
            "seconds": None,
            "completed": False,
            "reason": f"did not complete in {step_timeout:.0f}s",
        }

    # 2. Choke ranking (full run, measured for real — v0.5).
    # The v0.4 harness projected this from one max-flow (~10.4 days).
    # With the adjacency index and the flow-carrying-edge shortcut
    # (apo/connection.py) the full ranking runs for real; it is timed
    # here with the same per-step timeout as the other steps.
    result, secs, done = _timed_or_timeout(
        lambda: edge_connection_drops(graph, starts, targets), step_timeout)
    if done:
        nonzero = sum(1 for r in result if r["drop"] > 1e-9)
        out["steps"]["choke_ranking"] = {
            "seconds": round(secs, 3),
            "edges_ranked": len(result),
            "edges_with_drop": nonzero,
            "top_drop": result[0]["drop"] if result else None,
            "projected": False,
            "completed": True,
        }
    else:
        out["steps"]["choke_ranking"] = {
            "seconds": None,
            "completed": False,
            "reason": f"did not complete in {step_timeout:.0f}s",
        }

    # 3. Monte Carlo reachability (99% CI, target width 0.02), one target.
    result, secs, done = _timed_or_timeout(
        lambda: monte_carlo_reachability(
            graph, starts, targets[0], target_width=0.02,
            sample_cap=100000, seed=DEFAULT_SEED),
        step_timeout)
    if done:
        out["steps"]["monte_carlo_99pct_one_target"] = {
            "seconds": round(secs, 3),
            "samples": result["samples"],
            "estimate": result["estimate"],
            "ci_width": result["width"],
            "stopped_early": result["stopped_early"],
            "completed": True,
        }
    else:
        out["steps"]["monte_carlo_99pct_one_target"] = {
            "seconds": None,
            "completed": False,
            "reason": f"did not complete in {step_timeout:.0f}s",
        }

    # 4. Shared-cost ILP fix set (SciPy/HiGHS when available).
    result, secs, done = _timed_or_timeout(
        lambda: shared_cost_fixset(graph, starts, targets), step_timeout)
    if done:
        out["steps"]["shared_cost_ilp"] = {
            "seconds": round(secs, 3),
            "solver": result["solver"],
            "cost": result["cost"],
            "iterations": result["iterations"],
            "proven_optimal": result["proven_optimal"],
            "severed": result["severed"],
            "lower_bound": result.get("lower_bound"),
            "optimality_gap_pct": result.get("optimality_gap_pct"),
            "completed": True,
        }
    else:
        out["steps"]["shared_cost_ilp"] = {
            "seconds": None,
            "completed": False,
            "reason": f"did not complete in {step_timeout:.0f}s",
        }

    # 5. Exact factoring: expected to refuse (>24 probabilistic edges).
    exact, secs = _timed(
        lambda: exact_reachability(graph, starts, targets[0]))
    out["steps"]["exact_reachability"] = {
        "seconds": round(secs, 3),
        "computable": exact["computable"],
        "value": exact["value"],
        "reason": exact["reason"],
        "completed": True,
    }
    return out
