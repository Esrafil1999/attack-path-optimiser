"""Typed directed graph for attack-path analysis.

The graph has typed nodes and typed edges. Some edges are *traversable*
(they are steps an attacker can take); others are *provenance* edges
(they record a fact, e.g. "this host has this CVE", and are never walked).

Every traversable edge carries a fix cost (an integer on a 1-10 scale, or
None when the edge is structural and cannot be fixed) and a human-readable
fix description. The fix set is computed over edges, so one fix = one
edge: this is the modelling assumption that makes the minimum-cut result
exact. See ARCHITECTURE.md for the full discussion.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Edge kinds. AD_KINDS are the ones a BloodHound shortest-path query
# traverses; CLOUD_KINDS and VULN_KINDS only exist in the unified graph.
AD_KINDS = {
    "MEMBER_OF",
    "ADMIN_TO",
    "HAS_SESSION",
    "GENERIC_ALL",
    "GENERIC_WRITE",
    "WRITE_DACL",
    "ADD_MEMBER",
    "FORCE_CHANGE_PASSWORD",
    "APPLIES_TO",
    "IS_DC_FOR",
}

VULN_KINDS = {
    "EXPLOITS",        # attacker -> host, labelled with the CVE (traversable)
    "KERBEROAST",      # user -> kerberoastable service account (traversable)
    "HAS_VULN",        # host -> CVE node, provenance only (not traversable)
}

CLOUD_KINDS = {
    "ASSUME_ROLE",
    "INSTANCE_PROFILE",
    "CAN_READ",
    "CONTAINS_NTDS_BACKUP",
    "LEAKED_CREDENTIAL",
}

# Kubernetes + CI/CD edge kinds (v0.2). See apo/k8s.py for the parser
# and ARCHITECTURE.md for the model.
K8S_KINDS = {
    "K8S_SA_TOKEN",     # pod (or host) -> service account: the token is mounted/readable
    "K8S_SA_CAN",       # service account -> cluster role: an RBAC binding grants it
    "K8S_PRIV_ESC",     # pod -> node/cluster-admin: privileged pod or hostPath escape
    "K8S_POD_ACCESS",   # host -> pod: owning the host gives access to the pod on it
    "IRSA_ASSUME",      # Kubernetes service account -> IAM role (IRSA)
    "GITOPS_SYNC",      # GitOps controller -> namespace: applies whatever is in git
}

CICD_KINDS = {
    "GHA_RUN",              # attacker -> workflow: trigger a run via a compromised action
    "GHA_ACTION_USES",      # workflow -> action: the workflow runs this action
    "GHA_ACTION_COMPROMISE",  # action -> secret: the compromised action exfiltrates it
    "GHA_OIDC_ASSUME",      # workflow -> IAM role: OIDC trust, no stored key needed
    "GHA_SECRET_LEAK",      # workflow -> secret: the run can read the secret
    "CICD_SECRET_LEAK",     # workflow -> secret (generic CI/CD)
}

# Default fix cost per edge kind (1 = trivial config change, 10 = major
# project). Costs are analyst judgements, documented in ARCHITECTURE.md.
# Input files may override the cost of an individual edge.
DEFAULT_COSTS = {
    "MEMBER_OF": 1,
    "GENERIC_ALL": 1,
    "GENERIC_WRITE": 1,
    "WRITE_DACL": 1,
    "ADD_MEMBER": 1,
    "FORCE_CHANGE_PASSWORD": 1,
    "ADMIN_TO": 2,
    "EXPLOITS": 2,
    "KERBEROAST": 2,
    "ASSUME_ROLE": 2,
    "CAN_READ": 2,
    "CONTAINS_NTDS_BACKUP": 2,
    "LEAKED_CREDENTIAL": 2,
    "HAS_SESSION": 3,
    "INSTANCE_PROFILE": 3,
    "PHISHED_CREDS": 8,
    # Kubernetes + CI/CD (v0.2). Same 1-10 judgement scale.
    "K8S_SA_TOKEN": 2,
    "K8S_SA_CAN": 1,
    "K8S_PRIV_ESC": 3,
    "K8S_POD_ACCESS": 2,
    "IRSA_ASSUME": 2,
    "GITOPS_SYNC": 2,
    "GHA_RUN": 3,
    "GHA_ACTION_USES": 1,
    "GHA_ACTION_COMPROMISE": 2,
    "GHA_OIDC_ASSUME": 2,
    "GHA_SECRET_LEAK": 2,
    "CICD_SECRET_LEAK": 2,
    # Structural edges have no fix: cost None (infinite).
    "IS_DC_FOR": None,
    "APPLIES_TO": None,
    "HAS_VULN": None,
}

# Human-readable fix text per edge kind, used when the input file does not
# carry its own fix description.
DEFAULT_FIXES = {
    "MEMBER_OF": "Remove the account from the group",
    "GENERIC_ALL": "Remove the GenericAll ACE",
    "GENERIC_WRITE": "Remove the GenericWrite ACE",
    "WRITE_DACL": "Remove the WriteDACL ACE",
    "ADD_MEMBER": "Remove the AddMember ACE",
    "FORCE_CHANGE_PASSWORD": "Remove the ForceChangePassword ACE",
    "ADMIN_TO": "Remove the group from the local Administrators of the host",
    "EXPLOITS": "Patch the CVE on the host",
    "KERBEROAST": "Set a long random password for the service account; move it to a gMSA",
    "ASSUME_ROLE": "Remove the principal from the role trust policy",
    "CAN_READ": "Remove the read permission",
    "CONTAINS_NTDS_BACKUP": "Remove the NTDS backup from the bucket; store backups in a restricted vault",
    "LEAKED_CREDENTIAL": "Remove the credential from the share and rotate it",
    "HAS_SESSION": "Remove standing privileged sessions on the host",
    "INSTANCE_PROFILE": "Replace the EC2 instance profile with a least-privilege role",
    "PHISHED_CREDS": "Roll out phishing-resistant MFA (FIDO2)",
    "K8S_SA_TOKEN": "Remove the service-account token mount; use projected tokens with short expiry",
    "K8S_SA_CAN": "Remove the RBAC binding (RoleBinding/ClusterRoleBinding)",
    "K8S_PRIV_ESC": "Remove privileged/hostPath from the pod spec; enforce Pod Security Standards",
    "K8S_POD_ACCESS": "Isolate the pod from the host (separate node pool; no host access to pod filesystems)",
    "IRSA_ASSUME": "Remove the IAM role from the service account's IRSA trust policy",
    "GITOPS_SYNC": "Require signed commits and branch protection on the GitOps repository",
    "GHA_RUN": "Pin the compromised action to a verified SHA or remove it from the workflow",
    "GHA_ACTION_USES": "Remove the action from the workflow",
    "GHA_ACTION_COMPROMISE": "Remove the compromised action and rotate every secret it could read",
    "GHA_OIDC_ASSUME": "Remove the IAM role from the workflow's OIDC trust policy",
    "GHA_SECRET_LEAK": "Remove the secret from the workflow's permissions and rotate it",
    "CICD_SECRET_LEAK": "Remove the secret from the pipeline and rotate it",
    "IS_DC_FOR": "Structural: the domain controller is the domain. Fix the paths that lead here.",
    "APPLIES_TO": "Structural: GPO linkage.",
    "HAS_VULN": "Provenance only, not a fixable step.",
}


@dataclass
class Node:
    """One entity in the graph: a user, host, group, CVE, cloud principal..."""

    id: str                    # stable id, e.g. "j.doe", "WS01", "CVE-2017-0144"
    type: str                  # user | computer | group | gpo | vulnerability | iam_user | iam_role | s3_bucket | secret | attacker | k8s_pod | k8s_service_account | k8s_cluster_role | k8s_namespace | gitops_controller | cicd_workflow | cicd_action | cicd_secret
    label: str = ""            # human-readable name
    attrs: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.label:
            self.label = self.id


@dataclass
class Edge:
    """One directed step (or fact) between two nodes."""

    src: str
    dst: str
    kind: str                  # e.g. MEMBER_OF, EXPLOITS, ASSUME_ROLE
    cost: int | None = None    # fix cost 1-10; None = structural / unfixable
    fix: str = ""              # what a human does to remove this edge
    traversable: bool = True   # False = provenance only, never walked
    label: str = ""            # human-readable step, e.g. "exploits CVE-2017-0144 on WS01"
    meta: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.cost is None and self.kind in DEFAULT_COSTS:
            self.cost = DEFAULT_COSTS[self.kind]
        if not self.fix and self.kind in DEFAULT_FIXES:
            self.fix = DEFAULT_FIXES[self.kind]
        if not self.label:
            self.label = f"{self.src} -[{self.kind}]-> {self.dst}"

    @property
    def key(self) -> str:
        return f"{self.src}|{self.kind}|{self.dst}"


class Graph:
    """A directed multigraph with typed nodes and edges.

    v0.5: an adjacency index (src -> [edges]) so ``successors`` is
    O(out-degree) instead of a linear scan over all edges. The index
    is built lazily and invalidated on every mutation (``add_edge``,
    ``remove_edges`` via ``copy``). BFS and Edmonds-Karp go from
    O(V x E) per augmenting path to O(E) — the 10,000-node choke
    ranking that v0.4 projected at ~10.4 days now runs for real.
    """

    def __init__(self):
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []
        self._succ_index: dict[str, list[Edge]] = {}
        self._succ_dirty = True

    def add_node(self, node: Node) -> Node:
        if node.id not in self.nodes:
            self.nodes[node.id] = node
        return self.nodes[node.id]

    def add_edge(self, edge: Edge) -> Edge:
        self.add_node(Node(edge.src, "unknown"))
        self.add_node(Node(edge.dst, "unknown"))
        self.edges.append(edge)
        self._succ_dirty = True
        return edge

    def node(self, node_id: str) -> Node | None:
        return self.nodes.get(node_id)

    def _rebuild_succ_index(self) -> None:
        index: dict[str, list[Edge]] = {}
        for e in self.edges:
            index.setdefault(e.src, []).append(e)
        self._succ_index = index
        self._succ_dirty = False

    def successors(self, node_id: str, traversable_only: bool = True) -> list[Edge]:
        if self._succ_dirty:
            self._rebuild_succ_index()
        out = self._succ_index.get(node_id, [])
        if traversable_only:
            return [e for e in out if e.traversable]
        return list(out)

    def traversable_edges(self) -> list[Edge]:
        return [e for e in self.edges if e.traversable]

    def edges_by_kind(self, kind: str) -> list[Edge]:
        return [e for e in self.edges if e.kind == kind]

    def nodes_by_type(self, node_type: str) -> list[Node]:
        return [n for n in self.nodes.values() if n.type == node_type]

    def copy(self) -> "Graph":
        g = Graph()
        g.nodes = {k: Node(v.id, v.type, v.label, dict(v.attrs)) for k, v in self.nodes.items()}
        g.edges = [
            Edge(e.src, e.dst, e.kind, e.cost, e.fix, e.traversable, e.label, dict(e.meta))
            for e in self.edges
        ]
        g._succ_dirty = True
        return g

    def remove_edges(self, edges: list[Edge]) -> "Graph":
        """Return a copy of the graph with the given edges removed."""
        keys = {e.key for e in edges}
        g = self.copy()
        g.edges = [e for e in g.edges if e.key not in keys]
        g._succ_dirty = True
        return g

    def stats(self) -> dict:
        kinds: dict[str, int] = {}
        for e in self.edges:
            kinds[e.kind] = kinds.get(e.kind, 0) + 1
        types: dict[str, int] = {}
        for n in self.nodes.values():
            types[n.type] = types.get(n.type, 0) + 1
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "traversable_edges": len(self.traversable_edges()),
            "node_types": types,
            "edge_kinds": kinds,
        }
