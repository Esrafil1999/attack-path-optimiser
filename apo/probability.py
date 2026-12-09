"""Per-edge traversal probability and most-likely-path ranking (v0.2).

Why this exists
---------------
v0.1 treated every traversable edge as equally traversable: a path was
either possible or not. That is wrong in two ways. First, a Log4Shell
exploit with EPSS 0.99999 is not the same step as kerberoasting a
service account whose password might be strong. Second, the
shortest-path view (fewest steps) is not the most-likely-path view:
an attacker takes the path most likely to work, not the shortest one.

What a probability means here
-----------------------------
``edge_probability`` returns P(the attacker traverses this edge |
the attacker controls the source node), a number in (0, 1].

* EXPLOITS edges use real data: the EPSS score of the CVE (the
  probability it is exploited in the next 30 days). When EPSS is
  missing, KEV membership (known exploited in the wild) gives 0.5 and
  a Metasploit exploit module alone gives 0.1. Those two numbers are
  documented priors, not measurements — the research is explicit that
  conditional, environment-specific exploitation probabilities have no
  public ground truth (IEEE CSF 2025 frontier research).
* Deterministic steps (group membership, local admin, role assumption,
  reading a bucket you have access to) are 1.0 once the source node is
  controlled. That is a modelling statement, not a measurement: the
  graph says the right exists, so the step works.
* Steps that can fail (a session may have expired, a leaked credential
  may have been rotated, a kerberoasted hash may resist cracking, a
  compromised action may be pinned by the time it runs) carry a
  documented prior. Every prior is listed in PRIORS with its reason,
  and the output prints the reason, so an analyst can replace any
  prior with a measured value.

Path probability is the product of edge probabilities (independence
assumption, documented). A path's ``-log`` cost is additive, so the
most-likely path is a shortest path in ``-log(p)`` space (Dijkstra),
and the top-k most-likely paths come from a bounded best-first search
— no full enumeration, no exponential blow-up.

Time awareness
--------------
EPSS is inherently a 30-day window: the probability is "exploited in
the next 30 days". KEV entries carry a CISA due date (the deadline by
which a federal agency must patch); ``kev_due`` is attached to exploit
edges and surfaced in the output, so a path through a CVE whose KEV
due date has passed is flagged as overdue, not just likely.
"""

from __future__ import annotations

import datetime
import heapq
import json
import math

# ---------------------------------------------------------------------------
# Priors for steps that can fail.
#
# Every value here is an analyst prior, not a measurement. The only
# measured inputs are EPSS (for exploit edges) and KEV membership.
# An analyst who has measured a value (e.g. "30% of our sessions are
# still live after 8 hours") should replace the prior. The reason
# string is printed with the edge so the judgement is auditable.
# ---------------------------------------------------------------------------

PRIORS: dict[str, tuple[float, str]] = {
    # Kerberoasting: the TGS is always obtainable, but cracking the
    # hash depends on password strength. 0.5 = "unknown password".
    "KERBEROAST": (0.5, "kerberoast crack depends on service-account password strength"),
    # A privileged session recorded by BloodHound may have expired
    # since collection.
    "HAS_SESSION": (0.7, "session may have expired since collection"),
    # A leaked credential may have been rotated since it was written
    # to the share.
    "LEAKED_CREDENTIAL": (0.8, "leaked credential may have been rotated"),
    # A compromised GitHub Action may have been pinned or removed
    # before the workflow runs again.
    "GHA_ACTION_COMPROMISE": (0.6, "compromised action may be pinned or removed before the next run"),
    "GHA_RUN": (0.6, "workflow run requires a trigger the attacker can reach"),
    # A secret exposed through a workflow depends on the workflow's
    # permissions and on whether the secret is still valid.
    "GHA_SECRET_LEAK": (0.7, "secret exfiltration depends on workflow permissions"),
    # A privileged pod / hostPath may or may not give node access
    # depending on the runtime and admission controls.
    "K8S_PRIV_ESC": (0.5, "privileged/hostPath escape depends on runtime and admission controls"),
    # A GitOps sync applies whatever is in git; whether the attacker
    # can land a change depends on branch protection.
    "GITOPS_SYNC": (0.8, "GitOps sync applies git content; branch protection may block the change"),
}

# Fallbacks for exploit edges when EPSS is missing (documented priors).
KEV_NO_EPSS_PROB = 0.5    # in KEV: known exploited in the wild
MSF_NO_EPSS_PROB = 0.1    # Metasploit exploit module exists, no EPSS
UNKNOWN_EXPLOIT_PROB = 0.05


def load_kev_records(path: str) -> dict:
    """CISA KEV catalog -> {CVE: {"due": dueDate, "ransomware": bool}}."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else data
    out = {}
    for v in vulns:
        cve = str(v.get("cveID", "")).upper()
        if cve:
            out[cve] = {
                "due": v.get("dueDate", ""),
                "ransomware": str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
            }
    return out


def edge_probability(edge, epss: dict | None = None, kev: set | None = None,
                     msf: dict | None = None, kev_records: dict | None = None):
    """Traversal probability of one edge -> (probability, reason).

    ``epss`` is {CVE: float}, ``kev`` is a set of CVE ids, ``msf`` is
    the Metasploit module map. For EXPLOITS edges the CVE comes from
    edge.meta["cve"] (or edge.meta["epss"] when already attached).
    """
    kind = edge.kind
    if kind == "EXPLOITS":
        cve = str(edge.meta.get("cve", "")).upper()
        epss_val = edge.meta.get("epss")
        if epss_val is None and epss is not None:
            epss_val = epss.get(cve)
        if epss_val is not None:
            try:
                p = float(epss_val)
                if 0.0 < p <= 1.0:
                    return p, f"EPSS {p:.5g} (30-day exploitation probability)"
            except (TypeError, ValueError):
                pass
        if kev is not None and cve in kev:
            return KEV_NO_EPSS_PROB, "in CISA KEV (known exploited), EPSS unknown"
        if msf is not None:
            mod = msf.get(cve)
            if mod and mod.get("type") == "exploit":
                return MSF_NO_EPSS_PROB, "Metasploit exploit module exists, EPSS unknown"
        return UNKNOWN_EXPLOIT_PROB, "exploit edge with no EPSS/KEV/MSF signal"
    if kind in PRIORS:
        p, reason = PRIORS[kind]
        return p, reason
    # Deterministic steps: once the source node is controlled, the step
    # works (the graph asserts the right exists).
    return 1.0, "deterministic once the source node is controlled"


def path_probability(path: list, epss: dict | None = None, kev: set | None = None,
                     msf: dict | None = None) -> float:
    """Product of edge probabilities (independence assumption)."""
    p = 1.0
    for edge in path:
        prob, _ = edge_probability(edge, epss=epss, kev=kev, msf=msf)
        p *= prob
    return p


def _log_cost(edge, epss=None, kev=None, msf=None) -> float:
    prob, _ = edge_probability(edge, epss=epss, kev=kev, msf=msf)
    return -math.log(max(prob, 1e-12))


def most_likely_paths(graph, starts: list[str], targets: list[str], k: int = 5,
                      epss: dict | None = None, kev: set | None = None,
                      msf: dict | None = None, expansion_budget: int = 20000):
    """Top-k most-likely simple paths, best-first, no full enumeration.

    A priority queue over partial paths ordered by -log(probability)
    yields paths in decreasing probability order (each popped complete
    path is the next most likely). Simple paths only (no node is
    revisited). Returns (results, complete) where results is a list of
    (probability, [edges]) and complete is False when the expansion
    budget bound, i.e. the k-th path may not be the true k-th most
    likely one. The bound is reported, never hidden.
    """
    target_set = set(targets)
    # Heap entries: (log_cost, steps, counter, node, path_edges, visited).
    # Ties in probability are broken by fewer steps: among equally
    # likely paths the shorter one is operationally more likely (fewer
    # chances to be detected or to fail). The tie-break is documented
    # in probability.py, not hidden in the ordering.
    counter = 0
    heap: list = []
    for s in starts:
        heapq.heappush(heap, (0.0, 0, counter, s, [], frozenset({s})))
        counter += 1
    results: list = []
    expansions = 0
    complete = True
    while heap and len(results) < k:
        if expansions >= expansion_budget:
            complete = False
            break
        log_cost, _, _, node, path, visited = heapq.heappop(heap)
        expansions += 1
        if node in target_set and path:
            results.append((math.exp(-log_cost), list(path)))
            continue
        for edge in graph.successors(node):
            if edge.dst in visited:
                continue
            heapq.heappush(
                heap,
                (log_cost + _log_cost(edge, epss=epss, kev=kev, msf=msf),
                 len(path) + 1, counter, edge.dst, path + [edge], visited | {edge.dst}),
            )
            counter += 1
    return results, complete


def path_kev_urgency(path: list, kev_records: dict | None = None) -> dict:
    """KEV due-date urgency for a path: the earliest overdue/nearest due date.

    Returns {"earliest_due": str, "overdue": [cves], "ransomware": [cves]}.
    Dates are ISO strings; comparison is lexicographic (valid for ISO).
    """
    if not kev_records:
        return {"earliest_due": "", "overdue": [], "ransomware": []}
    # The analysis date is today: KEV due dates are compared against the
    # day the tool runs, not a hard-coded date (a hard-coded date goes
    # stale and then marks every due date overdue — or none of them).
    today = datetime.date.today().isoformat()
    earliest = ""
    overdue: list[str] = []
    ransomware: list[str] = []
    for edge in path:
        cve = str(edge.meta.get("cve", "")).upper()
        rec = kev_records.get(cve) if cve else None
        if not rec:
            continue
        due = rec.get("due", "")
        if due and (not earliest or due < earliest):
            earliest = due
        if due and due < today:
            overdue.append(cve)
        if rec.get("ransomware"):
            ransomware.append(cve)
    return {"earliest_due": earliest, "overdue": overdue, "ransomware": ransomware}
