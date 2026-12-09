"""Shared-cost fix sets: one fix removing several edges (v0.2).

The problem v0.1 documented but did not solve
-----------------------------------------------
In the edge-cost model one fix removes exactly one edge, and the
minimum cut is exact and polynomial. Reality is different: one patch
removes the same CVE from every host it is on; disabling one account
removes every edge that account participates in; one GPO change fixes
many hosts at once. When fixes share costs, the problem becomes
network interdiction — NP-hard. v0.1 refused to fake it. v0.2 solves
it properly, with the boundary disclosed:

* Exact method: constraint generation (row generation) over an ILP.
  Variables y_a in {0,1} say whether fix action a is taken.
  Constraints: for every attacker-to-target path P, at least one
  action covering an edge of P must be taken. Enumerating all paths
  is #P-complete, so the constraints are generated lazily: solve the
  ILP over the paths found so far, find the shortest remaining path
  in the graph with those fixes applied (BFS — polynomial), and if
  one exists, add it as a constraint and repeat. When no path
  remains, the solution is feasible, and it is optimal: the ILP over
  a subset of constraints is a relaxation (a lower bound), and a
  feasible solution attaining that bound is optimal for the full
  problem. Termination is guaranteed (each iteration adds a path the
  current solution does not sever); an iteration cap is enforced and
  reported if hit, in which case the result is labelled NOT PROVEN
  OPTIMAL.
* Solver: scipy.optimize.milp (HiGHS, free) when SciPy is importable.
  The MIP gap reported by the solver is printed. SciPy is an
  *optional* dependency: the tool runs without it.
* Fallback (no SciPy): greedy by connection-drop per cost over fix
  actions, recomputed after each action, until the flow is 0. The
  fallback's optimality gap is MEASURED, not unknown: a packing
  lower bound (``_packing_lower_bound``) — a feasible solution of
  the dual of the LP relaxation of the set-cover formulation,
  computed with BFS only, no solver needed. The reported gap is
  (greedy cost - lower bound) / lower bound, always a number.

Fix actions (built from the graph)
----------------------------------
* ``patch:<CVE>`` — patch one CVE: removes every EXPLOITS edge
  carrying that CVE (cost 2 each, one action).
* ``disable:<principal>`` — disable one account/principal: removes
  every traversable edge incident to that node except structural
  edges (cost 3 — a workflow change, not a trivial config change).
* ``edge:<key>`` — the v0.1 model: one action per edge, at the
  edge's own cost. This makes the shared-cost ILP a strict
  generalisation of the edge-cost min-cut: with only edge actions,
  the ILP optimum equals the min-cut cost, which is how the
  implementation is tested.
"""

from __future__ import annotations

import math

from .connection import _prob_capacity_fn, max_flow_value
from .graph import Graph
from .paths import bfs_shortest_path

_EPS = 1e-9


# ---------------------------------------------------------------------------
# Fix actions
# ---------------------------------------------------------------------------

class FixAction:
    def __init__(self, action_id: str, cost: int, edge_keys: set, description: str):
        self.id = action_id
        self.cost = cost
        self.edge_keys = set(edge_keys)
        self.description = description

    def __repr__(self):
        return f"FixAction({self.id}, cost={self.cost}, edges={len(self.edge_keys)})"


def build_fix_actions(graph: Graph) -> list[FixAction]:
    """All fix actions available on this graph.

    Shared-cost actions first (they are the point of this module),
    then one single-edge action per fixable edge.
    """
    actions: list[FixAction] = []
    by_key = {e.key: e for e in graph.traversable_edges()}

    # Patch actions: one CVE, every host it is on.
    by_cve: dict[str, list] = {}
    for edge in graph.traversable_edges():
        cve = edge.meta.get("cve")
        if edge.kind == "EXPLOITS" and cve:
            by_cve.setdefault(str(cve).upper(), []).append(edge)
    for cve, edges in sorted(by_cve.items()):
        hosts = sorted({e.dst for e in edges})
        actions.append(FixAction(
            f"patch:{cve}", 2, {e.key for e in edges},
            f"Patch {cve} on {', '.join(hosts)} (one patch, {len(edges)} edge(s))",
        ))

    # Disable actions: one principal, every incident fixable edge.
    principals: dict[str, list] = {}
    for edge in graph.traversable_edges():
        if edge.cost is None:
            continue  # structural edges cannot be removed by any action
        for node_id in (edge.src, edge.dst):
            node = graph.node(node_id)
            if node is not None and node.type in ("user", "group", "iam_user", "iam_role",
                                                  "k8s_service_account", "cicd_workflow"):
                principals.setdefault(node_id, []).append(edge)
    for principal, edges in sorted(principals.items()):
        keys = {e.key for e in edges}
        if keys:
            actions.append(FixAction(
                f"disable:{principal}", 3, keys,
                f"Disable {principal} (removes {len(keys)} edge(s))",
            ))

    # Single-edge actions (the v0.1 model, as a fallback for every edge).
    for edge in graph.traversable_edges():
        if edge.cost is None:
            continue
        actions.append(FixAction(
            f"edge:{edge.key}", edge.cost, {edge.key},
            edge.fix or edge.label,
        ))
    return actions


# ---------------------------------------------------------------------------
# Constraint generation
# ---------------------------------------------------------------------------

def _covers(path: list, action: FixAction) -> bool:
    return any(e.key in action.edge_keys for e in path)


def _solve_ilp(actions: list[FixAction], paths: list[list]):
    """Solve the set-cover ILP over the generated paths with HiGHS.

    Returns (cost, [actions], mip_gap). Raises ImportError when SciPy
    is not available.
    """
    import numpy as np
    from scipy.optimize import Bounds, LinearConstraint, milp
    from scipy.sparse import lil_matrix

    n = len(actions)
    c = np.array([float(a.cost) for a in actions])
    m = len(paths)
    A = lil_matrix((m, n), dtype=float)
    for i, path in enumerate(paths):
        for j, action in enumerate(actions):
            if _covers(path, action):
                A[i, j] = 1.0
    res = milp(
        c,
        constraints=LinearConstraint(A.tocsr(), lb=np.ones(m), ub=np.full(m, np.inf)),
        integrality=np.ones(n),
        bounds=Bounds(lb=np.zeros(n), ub=np.ones(n)),
    )
    if not res.success:
        raise RuntimeError(f"ILP solver failed: {res.message}")
    chosen = [actions[j] for j in range(n) if res.x[j] > 0.5]
    return float(res.fun), chosen, float(getattr(res, "mip_gap", 0.0) or 0.0)


def _greedy_cover(actions: list[FixAction], paths: list[list]) -> tuple[float, list]:
    """Greedy set cover over the generated paths (fallback only).

    Repeatedly take the action covering the most uncovered paths per
    unit cost. Classic bound: ln(n)+1 where n is the number of paths
    covered — but that bound is for the *generated* path set, not for
    the full (uncountable) path set, so it is not used as the
    optimality claim. The reported gap is measured against the
    packing lower bound instead (see ``_packing_lower_bound``).
    """
    uncovered = list(paths)
    chosen: list[FixAction] = []
    cost = 0.0
    while uncovered:
        best = None
        best_ratio = -1.0
        for action in actions:
            if action in chosen:
                continue
            covered = sum(1 for p in uncovered if _covers(p, action))
            if covered == 0:
                continue
            ratio = covered / action.cost
            if ratio > best_ratio:
                best_ratio = ratio
                best = action
        if best is None:
            raise ValueError("Greedy cover cannot cover the remaining paths.")
        chosen.append(best)
        cost += best.cost
        uncovered = [p for p in uncovered if not _covers(p, best)]
    return cost, chosen


def _packing_lower_bound(graph: Graph, starts: list[str], targets: list[str],
                         actions: list[FixAction],
                         max_iterations: int = 500) -> dict:
    """Proven lower bound on the cheapest shared-cost fix set.

    This is a feasible solution of the DUAL of the LP relaxation of
    the set-cover formulation (minimise sum c_j x_j subject to every
    attacker-to-target path being covered, 0 <= x_j <= 1). A
    dual-feasible solution lower-bounds the LP value, which
    lower-bounds the integer optimum — so this is a proven lower
    bound, computed with BFS only and no solver, which is exactly
    what the greedy fallback needs (the fallback runs precisely
    when no solver is available).

    Construction: greedily pick witness paths. A path P may be a
    witness only when NO action covering P also covers an earlier
    witness path (checked against every covering action, not just
    the cheapest). Then any feasible fix set must use a distinct
    action for each witness path — no single action can sever two
    of them — and the action it uses for P_i costs at least the
    cheapest action covering P_i. So the optimum is at least the
    sum of those minima. A path that cannot be a witness has its
    edges removed from the working graph and the search continues;
    each iteration removes an edge or adds a witness, so it
    terminates. ``max_iterations`` caps the work on huge graphs:
    hitting it returns a partial (still valid) bound with
    ``complete`` False.
    """
    by_key = {e.key: e for e in graph.traversable_edges()}
    working = graph.copy()
    witnesses: list[tuple[list, float]] = []
    iterations = 0
    complete = True
    while iterations < max_iterations:
        iterations += 1
        path = bfs_shortest_path(working, starts, targets)
        if path is None:
            break
        path_keys = {e.key for e in path}
        covering = [a for a in actions if a.edge_keys & path_keys]
        if not covering:
            break  # path uses only structural edges: unfixable
        blocked = False
        for action in covering:
            for (wpath, _c) in witnesses:
                wkeys = {e.key for e in wpath}
                if action.edge_keys & wkeys:
                    blocked = True
                    break
            if blocked:
                break
        # Whether witness or not, this path's edges leave the working
        # graph: a witness path is severed by its own action, and a
        # blocked path is already accounted for by an earlier witness.
        working = working.remove_edges(
            [by_key[k] for k in path_keys if k in by_key])
        if blocked:
            continue
        witnesses.append((path, min(a.cost for a in covering)))
    else:
        complete = False
    return {
        "lower_bound": sum(c for _p, c in witnesses),
        "witness_paths": len(witnesses),
        "iterations": iterations,
        "complete": complete,
        "method": "packing bound: witness paths no single action can "
                  "cover twice (dual-feasible for the LP relaxation); "
                  "the optimum is at least the sum of the cheapest "
                  "covering action per witness path",
    }


def shared_cost_fixset(graph: Graph, starts: list[str], targets: list[str],
                       max_iterations: int = 200,
                       force_greedy: bool = False) -> dict:
    """Cheapest shared-cost fix set by constraint generation.

    Returns a dict with solver used, cost, actions, the number of
    generated path constraints, iterations, and the optimality
    disclosure. ``force_greedy`` forces the greedy fallback (used
    by the tests to exercise the fallback deterministically).

    The optimality gap is ALWAYS a measured number, never
    "unknown": when the ILP proves optimal it is 0 (MIP gap
    reported); when the greedy fallback is used, the gap is
    measured against the packing lower bound (a dual-feasible bound
    for the LP relaxation — see ``_packing_lower_bound``).
    """
    actions = build_fix_actions(graph)
    by_key = {e.key: e for e in graph.traversable_edges()}

    def apply_actions(chosen: list[FixAction]) -> Graph:
        keys = set()
        for action in chosen:
            keys |= action.edge_keys
        return graph.remove_edges([by_key[k] for k in keys if k in by_key])

    generated: list[list] = []
    chosen: list[FixAction] = []
    cost = 0.0
    solver = "scipy.milp (HiGHS)"
    mip_gap = 0.0
    proven_optimal = True
    iterations = 0
    try:
        import scipy  # noqa: F401  (checked only for availability)
        scipy_available = True
    except ImportError:
        scipy_available = False
    use_ilp = scipy_available and not force_greedy
    if use_ilp:
        solver = "scipy.milp (HiGHS)"
    elif force_greedy:
        solver = "greedy fallback (forced by caller)"
    else:
        solver = "greedy fallback (SciPy not installed)"

    for iteration in range(1, max_iterations + 1):
        iterations = iteration
        # Separation oracle: shortest remaining path (BFS, polynomial).
        working = apply_actions(chosen)
        path = bfs_shortest_path(working, starts, targets)
        if path is None:
            break  # no path remains: feasible; and optimal if ILP was used
        generated.append(path)
        if use_ilp:
            try:
                cost, chosen, mip_gap = _solve_ilp(actions, generated)
            except Exception as exc:  # solver failure -> fall back honestly
                use_ilp = False
                solver = f"greedy fallback (ILP failed: {exc})"
                cost, chosen = _greedy_cover(actions, generated)
                proven_optimal = False
        else:
            cost, chosen = _greedy_cover(actions, generated)
            proven_optimal = False
    else:
        proven_optimal = False  # iteration cap hit

    # Final verification: the chosen actions must sever the graph
    # (checked by reachability, not by enumeration).
    fixed = apply_actions(chosen)
    still_connected = bfs_shortest_path(fixed, starts, targets) is not None
    is_optimal = proven_optimal and not still_connected

    # The optimality gap is ALWAYS a measured number. ILP path: the
    # solver proved optimality, so the gap is the MIP gap (0 when
    # solved to optimality). Fallback path: the gap is measured
    # against the packing lower bound — a proven lower bound on the
    # optimum, so (cost - lower bound) / lower bound is an upper
    # bound on how far the greedy cost sits above the optimum.
    if is_optimal:
        lower_bound = float(cost)
        gap_pct = float(mip_gap) * 100.0
        optimality = (
            "EXACT (constraint generation + ILP; MIP gap reported). The ILP "
            "over the generated paths is a relaxation; a feasible solution "
            "attaining it is optimal for the full problem."
        )
    else:
        packing = _packing_lower_bound(graph, starts, targets, actions)
        lower_bound = float(packing["lower_bound"])
        gap_pct = ((cost - lower_bound) / lower_bound * 100.0
                   if lower_bound > 0 else 0.0)
        optimality = (
            "NOT PROVEN OPTIMAL: greedy fallback (or iteration cap) was "
            "used. The fix set is feasible (it severs the graph) but "
            f"its cost ({cost:g}) may exceed the optimum: proven lower "
            f"bound {lower_bound:g} (packing bound, dual-feasible for "
            "the LP relaxation), so the optimality gap is at most "
            f"{gap_pct:.1f}% — measured, not unknown."
        )

    return {
        "solver": solver,
        "cost": cost,
        "actions": [
            {"id": a.id, "cost": a.cost, "edges": sorted(a.edge_keys),
             "description": a.description}
            for a in chosen
        ],
        "generated_path_constraints": len(generated),
        "iterations": iterations,
        "proven_optimal": is_optimal,
        "severed": not still_connected,
        "mip_gap": mip_gap,
        "lower_bound": lower_bound,
        "optimality_gap_pct": gap_pct,
        "optimality": optimality,
    }


def greedy_connection_shared_cost(graph: Graph, starts: list[str], targets: list[str],
                                  epss=None, kev=None, msf=None) -> dict:
    """Connection-greedy fallback over fix actions (no ILP, no enumeration).

    Repeatedly take the action with the best connection-drop per unit
    cost until the connection is 0. Feasible, but heuristic — the
    optimality gap is MEASURED against the packing lower bound
    (dual-feasible for the LP relaxation), not unknown.
    """
    actions = build_fix_actions(graph)
    by_key = {e.key: e for e in graph.traversable_edges()}
    capacity_fn = _prob_capacity_fn(epss, kev, msf)
    working = graph.copy()
    chosen: list[FixAction] = []
    while max_flow_value(working, starts, targets, capacity_fn) > _EPS:
        base = max_flow_value(working, starts, targets, capacity_fn)
        best = None
        best_ratio = -1.0
        for action in actions:
            if action in chosen:
                continue
            keys = {k for k in action.edge_keys if k in {e.key for e in working.traversable_edges()}}
            if not keys:
                continue
            reduced = working.remove_edges([by_key[k] for k in keys])
            drop = base - max_flow_value(reduced, starts, targets, capacity_fn)
            ratio = drop / action.cost if action.cost else 0.0
            if ratio > best_ratio:
                best_ratio = ratio
                best = action
        if best is None or best_ratio <= _EPS:
            raise ValueError(
                "Greedy connection fix set cannot be completed: the remaining "
                "connection can only be severed by removing structural edges."
            )
        chosen.append(best)
        working = working.remove_edges([by_key[k] for k in best.edge_keys if k in by_key])
    cost = sum(a.cost for a in chosen)
    packing = _packing_lower_bound(graph, starts, targets, actions)
    lower_bound = float(packing["lower_bound"])
    gap_pct = ((cost - lower_bound) / lower_bound * 100.0
               if lower_bound > 0 else 0.0)
    return {
        "cost": cost,
        "actions": [
            {"id": a.id, "cost": a.cost, "edges": sorted(a.edge_keys),
             "description": a.description}
            for a in chosen
        ],
        "lower_bound": lower_bound,
        "optimality_gap_pct": gap_pct,
        "optimality": "Heuristic (greedy by connection-drop per cost over "
                      "fix actions). The optimality gap is measured "
                      f"against the packing lower bound ({lower_bound:g}): "
                      f"at most {gap_pct:.1f}% above the optimum — "
                      "measured, not unknown.",
    }
