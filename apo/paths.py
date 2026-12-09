"""Path finding over the unified attack graph.

Two operations:
- BFS shortest path (what a BloodHound-style analysis reports).
- Exhaustive enumeration of simple paths up to a length bound (what the
  fix-set computation needs: you cannot prove every path is severed if
  you only ever looked at the shortest one).

Enumeration is exponential in the worst case, so it is bounded by
max_len and a path cap. The lab graph is small enough that the bound
never binds; on a real graph the bound is a documented limit (see
ARCHITECTURE.md).
"""

from __future__ import annotations

from collections import Counter, deque

from .graph import Graph


def bfs_shortest_path(graph: Graph, starts: list[str], targets: list[str]):
    """Shortest path (by edge count) from any start to any target.

    Returns a list of edges, or None when no path exists. Only
    traversable edges are walked.
    """
    target_set = set(targets)
    queue: deque[tuple[str, list]] = deque()
    visited: dict[str, list] = {}
    for s in starts:
        queue.append((s, []))
        visited[s] = []
    while queue:
        node, path = queue.popleft()
        if node in target_set:
            return path
        for edge in graph.successors(node):
            if edge.dst not in visited:
                visited[edge.dst] = path + [edge]
                queue.append((edge.dst, path + [edge]))
    return None


def reachable(graph: Graph, starts: list[str], targets: list[str]) -> bool:
    """True when any target is reachable from any start."""
    return bfs_shortest_path(graph, starts, targets) is not None


def enumerate_paths(graph: Graph, starts: list[str], targets: list[str],
                    max_len: int = 12, limit: int = 2000) -> list[list]:
    """All simple paths from any start to any target.

    A simple path never revisits a node (cycles are cut). Paths are
    returned in discovery order. Stops at `limit` paths and records
    whether the enumeration was truncated.
    """
    target_set = set(targets)
    paths: list[list] = []
    truncated = False

    def dfs(node: str, path: list, visited: set):
        nonlocal truncated
        if len(paths) >= limit:
            truncated = True
            return
        if node in target_set and path:
            paths.append(list(path))
            return
        if len(path) >= max_len:
            return
        for edge in graph.successors(node):
            if edge.dst in visited:
                continue
            visited.add(edge.dst)
            path.append(edge)
            dfs(edge.dst, path, visited)
            path.pop()
            visited.discard(edge.dst)
            if len(paths) >= limit:
                truncated = True
                return

    for s in starts:
        dfs(s, [], {s})
        if len(paths) >= limit:
            truncated = True
            break
    return paths, truncated


def edge_usage(paths: list[list]) -> Counter:
    """How many enumerated paths use each edge (choke-point ranking)."""
    counts: Counter = Counter()
    for path in paths:
        for edge in path:
            counts[edge.key] += 1
    return counts


def path_crosses_boundary(path: list, boundary_kinds: set) -> bool:
    """True when the path uses at least one edge of the given kinds."""
    return any(e.kind in boundary_kinds for e in path)
