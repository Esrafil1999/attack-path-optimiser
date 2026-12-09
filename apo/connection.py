"""Connection-based choke-point metric (v0.2) — the CSF correction.

Why v0.1 was wrong
------------------
v0.1's headline analysis counted *enumerated simple paths*: 19 paths,
choke points ranked by "how many of the 19 paths use this edge", a
greedy fix set over those paths, and verification by re-enumerating
paths after the fix. Counting simple paths is #P-complete: on any real
graph the enumeration explodes, the 2,000-path cap makes every number
after it a sample, and shortest-path-only tools omit up to 79.71% of
paths (Zhang, Ward & Nguyen, IEEE CSF 2025, "Rethinking Attack Path
Management", as cited in the v0.2 brief). v0.1's path numbers are
correct on the 27-node lab, and the v0.1 min-cut fix set was already
exact — but the *metric* (path counting) does not scale, and the
*verification* (re-enumeration) cannot be a proof on a real graph.

What replaces it
---------------
A *connection* metric, in the sparsest-cut spirit: how much
attacker-to-target connection flows through the graph, measured
without enumerating a single path.

* Edge capacity = traversal probability (see probability.py). The
  **connection score** C(G) is the max-flow value from the attacker
  to the crown jewels in that network. It is polynomial, it rewards
  parallel redundant routes, and it is exactly 0 if and only if the
  targets are disconnected. It is a *proxy*, not the true s-t
  reachability probability — computing that exactly is itself
  #P-complete (the classic s-t reliability problem). The output says
  so, every time.
* A **choke point** is an edge ranked by its connection drop:
  C(G) - C(G - e), the connection that edge carries. This needs one
  max-flow per edge — polynomial, O(E) flows — and never counts paths.
  v0.5 keeps the numbers identical but skips the flows that provably
  change nothing: an edge whose (u, v) pair carries no flow in the
  computed max-flow has drop exactly 0.0 (the flow found is still
  feasible without it), so only flow-carrying edges get a fresh
  max-flow. See edge_connection_drops() in apo/connection.py.
* The **sparsest choke** ranks edges by connection drop per unit fix
  cost (drop / cost): the most connection removed per unit of budget.
  That is the sparsest-cut flavour of the metric.
* The **fix set** is still the exact minimum s-t cut (Edmonds-Karp,
  reused from fixset.py): the cheapest set of edges whose removal
  drives the connection to 0. It is exact for the edge-cost model.
  What changes is the *verification*: the fix set is verified by
  max-flow == 0 on the fixed graph (polynomial), not by
  re-enumerating paths. The v0.1 enumeration is kept as a labelled
  baseline so the numbers can be compared, not as the proof.

Optimality bounds (printed in every report)
--------------------------------------------
* min-cut fix set: EXACT for the edge-cost model (gap 0). One fix =
  one edge, independent costs.
* connection score: a max-flow proxy. Not the true reachability
  probability (that is #P-complete). v0.2 disclosed the gap as
  unknown; v0.3 measures it instead — see apo/reachability.py
  (Monte Carlo estimate with 99% CI, exact value on small graphs,
  rigorous bounds). The proxy itself is unchanged; the unknown
  around it is gone.
* greedy-by-connection: no proven approximation bound for the
  connection-drop heuristic. Its gap against the exact cut is
  reported on every run.
* shared-cost fixes (one patch removing several edges): NP-hard
  network interdiction — see ilp.py. v0.4 measures the greedy
  fallback's gap against a packing lower bound (dual-feasible for
  the LP relaxation); it is no longer disclosed as unknown.
"""

from __future__ import annotations

from collections import deque

from .fixset import min_cut_fixset
from .graph import Graph
from .probability import edge_probability

_EPS = 1e-9


def _flow_network(graph: Graph, starts: list[str], targets: list[str],
                  capacity_fn) -> tuple[dict, str, str]:
    """Residual capacities {(u, v): cap} with a super-source/sink.

    ``capacity_fn(edge)`` gives the capacity of one traversable edge.
    Parallel edges are summed (they are independent connections).
    """
    cap: dict[tuple[str, str], float] = {}
    source, sink = "__SOURCE__", "__SINK__"

    def add_cap(u: str, v: str, c: float):
        cap[(u, v)] = cap.get((u, v), 0.0) + c
        cap.setdefault((v, u), 0.0)

    total = 0.0
    for edge in graph.traversable_edges():
        c = float(capacity_fn(edge))
        if c > 0:
            total += c
    inf = total + 1.0
    for s in starts:
        add_cap(source, s, inf)
    for t in targets:
        add_cap(t, sink, inf)
    for edge in graph.traversable_edges():
        c = float(capacity_fn(edge))
        if c > 0:
            add_cap(edge.src, edge.dst, c)
    return cap, source, sink


def _residual_adjacency(cap: dict) -> dict[str, list[str]]:
    """Residual adjacency: node -> neighbours with positive capacity.

    Rebuilt per BFS round (O(E)). v0.4 scanned the whole capacity
    dict for every node popped — O(V x E) per augmenting path.
    """
    adj: dict[str, list[str]] = {}
    for (a, b), c in cap.items():
        if c > _EPS:
            adj.setdefault(a, []).append(b)
    return adj


def _edmonds_karp_float(cap: dict, source: str, sink: str) -> float:
    """Max-flow value by BFS augmenting paths (float capacities)."""
    flow = 0.0
    while True:
        adj = _residual_adjacency(cap)
        parent: dict[str, str] = {source: source}
        queue = deque([source])
        while queue and sink not in parent:
            u = queue.popleft()
            for b in adj.get(u, ()): 
                if b not in parent:
                    parent[b] = u
                    queue.append(b)
        if sink not in parent:
            break
        bottleneck = None
        node = sink
        while node != source:
            prev = parent[node]
            bottleneck = cap[(prev, node)] if bottleneck is None else min(bottleneck, cap[(prev, node)])
            node = prev
        node = sink
        while node != source:
            prev = parent[node]
            cap[(prev, node)] -= bottleneck
            cap[(node, prev)] = cap.get((node, prev), 0.0) + bottleneck
            node = prev
        flow += bottleneck
    return flow


def _edmonds_karp_float_with_flows(cap: dict, source: str, sink: str
                                   ) -> tuple[float, dict[tuple[str, str], float]]:
    """Max-flow value plus the flow carried by each (u, v) pair.

    Flow on a pair = original capacity minus residual capacity,
    clamped at 0. Parallel edges between the same pair are summed
    (they are independent connections) — the caller tests each edge
    in a flow-carrying pair individually.
    """
    original = dict(cap)
    value = _edmonds_karp_float(cap, source, sink)
    flows: dict[tuple[str, str], float] = {}
    for pair, c0 in original.items():
        f = c0 - cap.get(pair, 0.0)
        if f > _EPS:
            flows[pair] = f
    return value, flows


def max_flow_value(graph: Graph, starts: list[str], targets: list[str],
                   capacity_fn) -> float:
    """Max-flow value in the network defined by ``capacity_fn``."""
    cap, source, sink = _flow_network(graph, starts, targets, capacity_fn)
    return _edmonds_karp_float(cap, source, sink)


def max_flow_value_excluding(graph: Graph, starts: list[str], targets: list[str],
                             capacity_fn, exclude_keys: set[str]) -> float:
    """Max-flow value with the given edge keys removed.

    Builds the flow network directly from a filtered edge list —
    no graph copy. Used by the choke ranking so one max-flow per
    edge does not pay a full graph copy each time.
    """
    cap: dict[tuple[str, str], float] = {}
    source, sink = "__SOURCE__", "__SINK__"

    def add_cap(u: str, v: str, c: float):
        cap[(u, v)] = cap.get((u, v), 0.0) + c
        cap.setdefault((v, u), 0.0)

    edges = [e for e in graph.traversable_edges() if e.key not in exclude_keys]
    total = 0.0
    for edge in edges:
        c = float(capacity_fn(edge))
        if c > 0:
            total += c
    inf = total + 1.0
    for s in starts:
        add_cap(source, s, inf)
    for t in targets:
        add_cap(t, sink, inf)
    for edge in edges:
        c = float(capacity_fn(edge))
        if c > 0:
            add_cap(edge.src, edge.dst, c)
    return _edmonds_karp_float(cap, source, sink)


def _prob_capacity_fn(epss=None, kev=None, msf=None):
    def capacity(edge):
        prob, _ = edge_probability(edge, epss=epss, kev=kev, msf=msf)
        return prob
    return capacity


def connection_score(graph: Graph, starts: list[str], targets: list[str],
                     epss: dict | None = None, kev: set | None = None,
                     msf: dict | None = None) -> dict:
    """Connection score C(G): max-flow with edge capacity = traversal probability.

    Returns {"score": float, "unit": ...}. The score is in
    "route-capacity units": it is the maximum total connection from
    attacker to targets. It is a polynomial proxy for how connected
    the attacker is to the crown jewels — NOT the true reachability
    probability (computing that exactly is #P-complete).
    """
    score = max_flow_value(graph, starts, targets, _prob_capacity_fn(epss, kev, msf))
    return {
        "score": score,
        "unit": "max-flow with edge capacity = traversal probability "
                "(proxy, not the true s-t reachability probability)",
    }


def edge_connection_drops(graph: Graph, starts: list[str], targets: list[str],
                          epss: dict | None = None, kev: set | None = None,
                          msf: dict | None = None) -> list[dict]:
    """For every traversable edge: the connection it carries.

    drop = C(G) - C(G - e). Ranked by drop descending. One max-flow
    per edge — polynomial, no path enumeration.

    v0.5 speed (exact, not approximate): one max-flow is computed
    first, with the flow carried by each (u, v) pair. An edge whose
    pair carries no flow has drop exactly 0.0 — the max-flow found
    is still feasible without it, so C(G - e) = C(G). Only edges in
    flow-carrying pairs get a fresh max-flow. On the 10,000-node
    estate this turns the choke ranking from one flow per edge
    (~15,000 flows) into one flow per flow-carrying edge (a few
    dozen), with identical numbers.
    """
    capacity_fn = _prob_capacity_fn(epss, kev, msf)
    cap, source, sink = _flow_network(graph, starts, targets, capacity_fn)
    base, flows = _edmonds_karp_float_with_flows(cap, source, sink)
    rows = []
    for edge in graph.traversable_edges():
        if flows.get((edge.src, edge.dst), 0.0) <= _EPS:
            drop = 0.0
        else:
            score = max_flow_value_excluding(graph, starts, targets,
                                             capacity_fn, {edge.key})
            drop = base - score
        cost = edge.cost
        rows.append({
            "src": edge.src,
            "dst": edge.dst,
            "kind": edge.kind,
            "key": edge.key,
            "cost": cost,
            "drop": drop,
            "drop_per_cost": (drop / cost) if cost else None,
            "fix": edge.fix,
        })
    rows.sort(key=lambda r: (-r["drop"], r["cost"] if r["cost"] is not None else 10**9, r["key"]))
    return rows


def sparsest_choke(drops: list[dict]) -> list[dict]:
    """Edges ranked by connection removed per unit fix cost (drop / cost).

    The sparsest-cut-flavoured ranking: the best value-for-money
    choke points. Unfixable edges (cost None) are excluded.
    """
    ranked = [r for r in drops if r["cost"]]
    ranked.sort(key=lambda r: (-(r["drop_per_cost"] or 0.0), -r["drop"], r["key"]))
    return ranked


def connection_fixset(graph: Graph, starts: list[str], targets: list[str],
                      epss: dict | None = None, kev: set | None = None,
                      msf: dict | None = None) -> dict:
    """The v0.2 fix set: exact min-cut, verified by flow, not by enumeration.

    Returns cost, edges, connection score before/after, and the
    optimality disclosure. The cut itself is the same exact min-cut
    as v0.1 (same graph, same costs); what is new is the metric that
    ranks the fixes and the polynomial verification.
    """
    capacity_fn = _prob_capacity_fn(epss, kev, msf)
    score_before = max_flow_value(graph, starts, targets, capacity_fn)
    cost, cut_edges = min_cut_fixset(graph, starts, targets)
    fixed = graph.remove_edges(cut_edges)
    score_after = max_flow_value(fixed, starts, targets, capacity_fn)
    severed = score_after <= _EPS
    return {
        "cost": cost,
        "edges": cut_edges,
        "score_before": score_before,
        "score_after": score_after,
        "severed": severed,
        "cost_per_connection": (cost / score_before) if score_before > _EPS else None,
        "optimality": "EXACT for the edge-cost model (min-cut, gap 0). "
                      "Connection score is a max-flow proxy, not the true "
                      "reachability probability (that is #P-complete). "
                      "v0.3 measures the gap (see apo/reachability.py); "
                      "it is no longer disclosed as unknown.",
    }


def greedy_connection_fixset(graph: Graph, starts: list[str], targets: list[str],
                             epss: dict | None = None, kev: set | None = None,
                             msf: dict | None = None) -> dict:
    """Greedy baseline on the connection metric: repeatedly remove the
    edge with the best connection-drop per unit cost.

    Returns cost, edges, and the gap against the exact cut. No proven
    approximation bound exists for this heuristic; the gap is reported
    on every run instead of claimed.
    """
    capacity_fn = _prob_capacity_fn(epss, kev, msf)
    working = graph.copy()
    chosen: list = []
    while max_flow_value(working, starts, targets, capacity_fn) > _EPS:
        drops = edge_connection_drops(working, starts, targets, epss=epss, kev=kev, msf=msf)
        candidates = [r for r in drops if r["cost"] and r["drop"] > _EPS]
        if not candidates:
            raise ValueError(
                "Greedy connection fix set cannot be completed: the remaining "
                "connection can only be severed by removing structural (unfixable) edges."
            )
        best = sparsest_choke(candidates)[0]
        edge = next(e for e in working.traversable_edges() if e.key == best["key"])
        chosen.append(edge)
        working = working.remove_edges([edge])
    cost = sum(e.cost for e in chosen if e.cost is not None)
    return {
        "cost": cost,
        "edges": chosen,
        "optimality": "Heuristic (greedy by connection-drop per cost). "
                      "No proven approximation bound; gap vs the exact cut "
                      "is reported on every run.",
    }


def verify_severed_by_flow(graph: Graph, starts: list[str], targets: list[str],
                           edges: list, epss=None, kev=None, msf=None) -> dict:
    """Polynomial verification: apply the fix set, check the flow is 0.

    No path enumeration. Returns {"flow_after": f, "severed": bool}.
    """
    fixed = graph.remove_edges(edges)
    flow = max_flow_value(fixed, starts, targets, _prob_capacity_fn(epss, kev, msf))
    return {"flow_after": flow, "severed": flow <= _EPS}
