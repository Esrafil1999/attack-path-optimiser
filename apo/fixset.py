"""Fix-set computation: the cheapest set of fixes that severs every path.

Two algorithms, compared against each other:

1. EXACT minimum cut (the headline result). The problem "remove the
   cheapest set of edges so no path remains from any start to any
   target" is a minimum s-t cut, solvable exactly in polynomial time by
   max-flow (Edmonds-Karp). We build a flow network with a super-source
   connected to every start node and every target connected to a
   super-sink, both at infinite capacity; each traversable edge gets
   capacity = its fix cost (unfixable edges get infinite capacity, so a
   finite cut can never pick them). The max-flow value equals the
   minimum fix cost, and the reachable set in the residual graph gives
   the cut edges. This is exact — not a heuristic — under the stated
   model (one fix = one edge, independent costs).

   Parallel edges are handled exactly by the standard trick: each
   original edge u->v is replaced by u->m (capacity = cost) and
   m->v (capacity = infinite), where m is a fresh middle node. Cutting
   u->m then corresponds to removing exactly that one edge.

2. GREEDY baseline (what a naive tool does). Repeatedly remove the
   edge that lies on the most remaining paths (ties: cheapest first,
   then edge key). Greedy is fast and intuitive — and provably
   suboptimal. The gap between greedy and exact is reported honestly:
   it is the budget a naive tool wastes.

No CP-SAT / ILP solver is used or needed for this formulation. If
fixes ever share costs (one patch removing several edges) or have
dependencies, the problem becomes NP-hard network interdiction and
would need a solver — that is a documented v0.2 extension, not faked
here.
"""

from __future__ import annotations

from collections import deque

from .graph import Graph
from .paths import bfs_shortest_path, enumerate_paths, reachable


def _inf_capacity(graph: Graph) -> int:
    """Infinite capacity: larger than any possible finite cut."""
    total = sum(e.cost for e in graph.traversable_edges() if e.cost is not None)
    return total + 1


def _build_flow_network(graph: Graph, starts: list[str], targets: list[str]):
    """Return (residual capacities dict, source, sink, edge middle nodes).

    Residual capacities are stored as {(u, v): capacity}. Each original
    traversable edge u->v with cost c becomes u->m (cap c) and m->v
    (cap INF). The super-source S connects to every start (cap INF);
    every target connects to the super-sink T (cap INF).
    """
    inf = _inf_capacity(graph)
    cap: dict[tuple[str, str], int] = {}
    middle_of: dict[str, str] = {}   # edge key -> middle node id
    source, sink = "__SOURCE__", "__SINK__"

    def add_cap(u: str, v: str, c: int):
        cap[(u, v)] = cap.get((u, v), 0) + c
        cap.setdefault((v, u), 0)

    for s in starts:
        add_cap(source, s, inf)
    for t in targets:
        add_cap(t, sink, inf)
    for i, edge in enumerate(graph.traversable_edges()):
        m = f"__m{i}__"
        middle_of[edge.key] = m
        c = edge.cost if edge.cost is not None else inf
        add_cap(edge.src, m, c)
        add_cap(m, edge.dst, inf)
    return cap, source, sink, middle_of


def _residual_adjacency(cap: dict) -> dict[str, list[str]]:
    """Residual adjacency: node -> neighbours with positive capacity.

    Rebuilt per BFS round (O(E)). The v0.4 code scanned the whole
    capacity dict for every node popped — O(V x E) per augmenting
    path. With adjacency, one BFS round is O(E).
    """
    adj: dict[str, list[str]] = {}
    for (a, b), c in cap.items():
        if c > 0:
            adj.setdefault(a, []).append(b)
    return adj


def _edmonds_karp(cap: dict, source: str, sink: str) -> int:
    """Max flow value by BFS augmenting paths (Edmonds-Karp)."""
    flow = 0
    while True:
        adj = _residual_adjacency(cap)
        parent: dict[str, tuple[str, int]] = {}
        queue = deque([source])
        parent[source] = (source, 0)
        while queue and sink not in parent:
            u = queue.popleft()
            for b in adj.get(u, ()): 
                if b not in parent:
                    parent[b] = (u, cap[(u, b)])
                    queue.append(b)
        if sink not in parent:
            break
        # Bottleneck on the found path.
        bottleneck = None
        node = sink
        while node != source:
            prev, _ = parent[node]
            bottleneck = cap[(prev, node)] if bottleneck is None else min(bottleneck, cap[(prev, node)])
            node = prev
        node = sink
        while node != source:
            prev, _ = parent[node]
            cap[(prev, node)] -= bottleneck
            cap[(node, prev)] = cap.get((node, prev), 0) + bottleneck
            node = prev
        flow += bottleneck
    return flow


def _reachable_in_residual(cap: dict, source: str) -> set:
    adj = _residual_adjacency(cap)
    seen = {source}
    queue = deque([source])
    while queue:
        u = queue.popleft()
        for b in adj.get(u, ()): 
            if b not in seen:
                seen.add(b)
                queue.append(b)
    return seen


def min_cut_fixset(graph: Graph, starts: list[str], targets: list[str]):
    """Exact minimum-cost fix set. Returns (cost, [edges]).

    The cost is the minimum total fix cost; the edges are the cut.
    Raises ValueError when no finite cut exists (i.e. some path can
    only be severed by an unfixable edge).
    """
    cap, source, sink, middle_of = _build_flow_network(graph, starts, targets)
    flow_value = _edmonds_karp(cap, source, sink)
    inf = _inf_capacity(graph)
    if flow_value >= inf:
        raise ValueError(
            "No finite fix set exists: at least one attack path can only "
            "be severed by removing a structural (unfixable) edge."
        )
    reached = _reachable_in_residual(cap, source)
    cut = []
    for edge in graph.traversable_edges():
        m = middle_of[edge.key]
        # The edge is cut when its middle node is on the far side of the
        # reachable set: the u->m arc carries flow and is saturated.
        if edge.src in reached and m not in reached:
            cut.append(edge)
    cost = sum(e.cost for e in cut if e.cost is not None)
    return cost, cut


def greedy_fixset(graph: Graph, starts: list[str], targets: list[str],
                  max_len: int = 12, limit: int = 2000):
    """Greedy baseline: repeatedly remove the edge on the most paths.

    Ties are broken by lowest cost, then by edge key (deterministic).
    Returns (cost, [edges]).
    """
    working = graph.copy()
    chosen: list = []
    while reachable(working, starts, targets):
        paths, _ = enumerate_paths(working, starts, targets, max_len=max_len, limit=limit)
        if not paths:
            break
        counts: dict[str, int] = {}
        by_key = {}
        for path in paths:
            for edge in path:
                if edge.cost is None:
                    continue  # structural edge: cannot be fixed, never a candidate
                counts[edge.key] = counts.get(edge.key, 0) + 1
                by_key[edge.key] = edge
        if not counts:
            raise ValueError(
                "Greedy fix set cannot be completed: the remaining paths "
                "can only be severed by removing structural (unfixable) edges."
            )
        best_key = min(counts, key=lambda k: (-counts[k], by_key[k].cost, k))
        best = by_key[best_key]
        chosen.append(best)
        working = working.remove_edges([best])
    cost = sum(e.cost for e in chosen if e.cost is not None)
    return cost, chosen


def apply_fixset(graph: Graph, edges: list) -> Graph:
    """Return a copy of the graph with the fix-set edges removed."""
    return graph.remove_edges(edges)


def verify_fixset(graph: Graph, starts: list[str], targets: list[str], edges: list) -> dict:
    """Apply the fix set and re-run the path search.

    Returns {"paths_remaining": n, "severed": bool, "shortest": ...}.
    """
    fixed = apply_fixset(graph, edges)
    remaining, _ = enumerate_paths(fixed, starts, targets)
    return {
        "paths_remaining": len(remaining),
        "severed": len(remaining) == 0,
        "shortest_remaining": bfs_shortest_path(fixed, starts, targets),
    }
