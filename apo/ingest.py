"""Input parsers: Nessus CSV, BloodHound/SharpHound JSON, cloud IAM JSON.

The Nessus CSV parser is adapted from the KEV prioritizer v0.3 engine
(now vendored as apo/kev.py) — same column handling, same multi-CVE
splitting.

Exploit-edge rule (documented in ARCHITECTURE.md): a Nessus finding
becomes a traversable EXPLOITS edge from the attacker to the host only
when the CVE is in the CISA KEV catalog OR has a Metasploit module of
type "exploit" in the framework metadata. A CVE that is neither (e.g. a
ReDoS library bug) becomes a HAS_VULN provenance edge only — it is a
fact, not an attack step. This is what keeps dead-end vulnerabilities
from inventing paths.
"""

from __future__ import annotations

import csv
import json
import re

from .graph import AD_KINDS, DEFAULT_COSTS, Edge, Graph, Node
from .k8s import parse_k8s_cicd
from .probability import load_kev_records

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# ACE rights that BloodHound treats as attack steps (a principal holding
# one of these on an object can take it over).
ACE_KINDS = {"GenericAll", "GenericWrite", "WriteDACL", "AddMember", "ForceChangePassword"}

# BloodHound ACE right name -> our canonical edge kind.
ACE_KIND_MAP = {
    "GenericAll": "GENERIC_ALL",
    "GenericWrite": "GENERIC_WRITE",
    "WriteDACL": "WRITE_DACL",
    "AddMember": "ADD_MEMBER",
    "ForceChangePassword": "FORCE_CHANGE_PASSWORD",
}

# Edge kinds the BloodHound shortest-path baseline traverses.
BASELINE_KINDS = {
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


# ---------------------------------------------------------------------------
# Vulnerability data (KEV catalog, Metasploit module map, EPSS cache)
# ---------------------------------------------------------------------------

def load_kev(path: str) -> set:
    """CISA KEV catalog -> set of CVE ids."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else data
    return {str(v.get("cveID", "")).upper() for v in vulns if v.get("cveID")}


def load_msf_modules(path: str) -> dict:
    """Metasploit module map -> {CVE: {module, rank, type}}."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "modules" in data:
        return data["modules"]
    return data


def load_epss_cache(path: str) -> dict:
    """EPSS cache -> {CVE: float}. Handles both {cve: float} and
    {cve: {epss: float}} shapes."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    out = {}
    if isinstance(data, dict):
        for cve, val in data.items():
            if isinstance(val, dict):
                epss = val.get("epss")
            else:
                epss = val
            try:
                out[str(cve).upper()] = float(epss)
            except (TypeError, ValueError):
                continue
    return out


def is_exploitable(cve: str, kev: set, msf: dict) -> tuple[bool, str]:
    """Decide whether a CVE is a usable remote-exploitation step.

    Returns (exploitable, reason). A CVE counts when it is in CISA KEV
    (known exploited in the wild) or when Metasploit ships an *exploit*
    module for it. Auxiliary/scanner modules do not count: they do not
    give code execution.
    """
    cve = cve.upper()
    if cve in kev:
        return True, "in CISA KEV (known exploited)"
    mod = msf.get(cve)
    if mod and mod.get("type") == "exploit":
        return True, f"Metasploit exploit module {mod.get('module')} (rank {mod.get('rank')})"
    return False, "not in KEV and no Metasploit exploit module"


# ---------------------------------------------------------------------------
# Nessus CSV (adapted from kev-prioritizer v0.3)
# ---------------------------------------------------------------------------

class Finding:
    def __init__(self, cve, title, host, port="", service="", cvss=0.0, source="nessus"):
        self.cve = cve
        self.title = title
        self.host = host
        self.port = port
        self.service = service
        self.cvss = cvss
        self.source = source


def parse_nessus_csv(path: str) -> list[Finding]:
    """Nessus 'Download CSV' export.

    Expected columns: Plugin ID, CVE, CVSS, Risk, Host, Protocol, Port,
    Name, Synopsis, Solution, Plugin Output. The CVE column may hold
    several CVEs — one finding is created per CVE. Rows with no CVE
    become one finding with cve == "".
    """
    findings = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if not any(str(v or "").strip() for v in row.values()):
                continue
            cves = CVE_RE.findall(row.get("CVE", "") or "")
            try:
                cvss = float(row.get("CVSS", "") or 0.0)
            except ValueError:
                cvss = 0.0
            base = dict(
                title=(row.get("Name", "") or "").strip(),
                host=(row.get("Host", "") or "").strip(),
                port=(row.get("Port", "") or "").strip(),
                service=(row.get("Protocol", "") or "").strip(),
                cvss=cvss,
                source="nessus",
            )
            if not cves:
                findings.append(Finding(cve="", **base))
            else:
                for cve in sorted(set(c.upper() for c in cves)):
                    findings.append(Finding(cve=cve, **base))
    return findings


# ---------------------------------------------------------------------------
# BloodHound / SharpHound JSON
# ---------------------------------------------------------------------------

def _short_name(name: str) -> str:
    """'J.DOE@CORP.LOCAL' -> 'j.doe'; 'WS01.CORP.LOCAL' -> 'WS01'."""
    name = (name or "").strip()
    if "@" in name:
        return name.split("@")[0].lower()
    return name.split(".")[0]


def _load_json(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def parse_bloodhound(ad_dir: str, owned_users: list[str]) -> tuple[Graph, dict]:
    """Parse a SharpHound/BloodHound CE collection directory.

    Reads users.json, computers.json, groups.json, domains.json. Returns
    (graph, info) where info carries the SID map, the IP map, the list of
    kerberoastable accounts and a count of skipped/ignored records.

    Kerberoasting is modelled as an edge from each *owned* user (the
    users the attacker is known to hold — see the lab config) to each
    kerberoastable account. Any authenticated user can request a TGS, so
    modelling it from every user would be the literal truth; restricting
    it to owned users keeps the graph to the paths the attacker can
    actually take from the assumed starting position. The fix is on the
    service account either way.

    Two passes: pass 1 registers every SID (users, computers, groups)
    so that ACEs and memberships can always resolve their principal;
    pass 2 creates the edges.
    """
    graph = Graph()
    sid_to_id: dict[str, str] = {}
    ip_to_id: dict[str, str] = {}
    kerberoastable: list[str] = []
    skipped: list[str] = []

    users = _load_json(f"{ad_dir}/users.json").get("data", [])
    computers = _load_json(f"{ad_dir}/computers.json").get("data", [])
    groups = _load_json(f"{ad_dir}/groups.json").get("data", [])
    domains = _load_json(f"{ad_dir}/domains.json").get("data", [])

    def resolve(sid: str) -> str:
        return sid_to_id.get(sid, sid)

    # ---- pass 1: nodes ------------------------------------------------
    for u in users:
        props = u.get("Properties", {})
        uid = _short_name(props.get("name", ""))
        if not uid:
            skipped.append(f"user without a name: {u.get('ObjectIdentifier')}")
            continue
        sid_to_id[u["ObjectIdentifier"]] = uid
        graph.add_node(Node(uid, "user", props.get("displayname", uid), {
            "sid": u["ObjectIdentifier"],
            "enabled": props.get("enabled"),
            "admincount": props.get("admincount"),
            "hasspn": props.get("hasspn", False),
        }))
        if props.get("hasspn"):
            kerberoastable.append(uid)

    for c in computers:
        props = c.get("Properties", {})
        cid = _short_name(props.get("name", ""))
        if not cid:
            skipped.append(f"computer without a name: {c.get('ObjectIdentifier')}")
            continue
        sid_to_id[c["ObjectIdentifier"]] = cid
        if props.get("ipaddress"):
            ip_to_id[str(props["ipaddress"]).strip()] = cid
        graph.add_node(Node(cid, "computer", props.get("displayname", cid), {
            "sid": c["ObjectIdentifier"],
            "ip": props.get("ipaddress", ""),
            "os": props.get("operatingsystem", ""),
            "cloud_instance": bool(props.get("cloud_instance", False)),
        }))

    for g in groups:
        props = g.get("Properties", {})
        gid = props.get("displayname", "") or _short_name(props.get("name", ""))
        if not gid:
            skipped.append(f"group without a name: {g.get('ObjectIdentifier')}")
            continue
        sid_to_id[g["ObjectIdentifier"]] = gid
        graph.add_node(Node(gid, "group", gid, {
            "sid": g["ObjectIdentifier"],
            "admincount": props.get("admincount"),
            "highvalue": props.get("highvalue", False),
        }))

    for d in domains:
        for gpo in d.get("GPOs", []):
            gid = gpo.get("Name", "") or gpo.get("Guid", "")
            if gid:
                graph.add_node(Node(gid, "gpo", gid, {"guid": gpo.get("Guid", "")}))

    # ---- pass 2: edges ------------------------------------------------
    for u in users:
        uid = sid_to_id.get(u["ObjectIdentifier"])
        if not uid:
            continue
        for ace in u.get("Aces", []):
            kind = ace.get("RightName", "")
            if kind in ACE_KINDS:
                principal = resolve(ace.get("PrincipalSID", ""))
                graph.add_edge(Edge(principal, uid, ACE_KIND_MAP[kind],
                                    cost=ace.get("Cost"),
                                    label=f"{principal} has {kind} on {uid}",
                                    meta={"right": kind}))

    for c in computers:
        cid = sid_to_id.get(c["ObjectIdentifier"])
        if not cid:
            continue
        for admin in c.get("LocalAdmins", {}).get("Results", []):
            principal = resolve(admin.get("ObjectIdentifier", ""))
            graph.add_edge(Edge(principal, cid, "ADMIN_TO",
                                cost=admin.get("Cost"),
                                label=f"{principal} is a local admin on {cid}"))
        for session in c.get("Sessions", {}).get("Results", []):
            user = resolve(session.get("UserSID", ""))
            graph.add_edge(Edge(cid, user, "HAS_SESSION",
                                cost=session.get("Cost"),
                                label=f"{user} has a session on {cid}"))

    for g in groups:
        gid = sid_to_id.get(g["ObjectIdentifier"])
        if not gid:
            continue
        for member in g.get("Members", []):
            mid = resolve(member.get("ObjectIdentifier", ""))
            graph.add_edge(Edge(mid, gid, "MEMBER_OF",
                                label=f"{mid} is a member of {gid}"))
        for ace in g.get("Aces", []):
            kind = ace.get("RightName", "")
            if kind in ACE_KINDS:
                principal = resolve(ace.get("PrincipalSID", ""))
                graph.add_edge(Edge(principal, gid, ACE_KIND_MAP[kind],
                                    cost=ace.get("Cost"),
                                    label=f"{principal} has {kind} on {gid}",
                                    meta={"right": kind}))

    # Kerberoast edges: owned users -> kerberoastable service accounts.
    for owner in owned_users:
        for target in kerberoastable:
            if owner != target:
                graph.add_edge(Edge(owner, target, "KERBEROAST",
                                    label=f"{owner} can Kerberoast {target}",
                                    meta={"technique": "T1558.003"}))

    info = {
        "sid_to_id": sid_to_id,
        "ip_to_id": ip_to_id,
        "kerberoastable": kerberoastable,
        "skipped": skipped,
    }
    return graph, info


# ---------------------------------------------------------------------------
# Cloud IAM JSON (PMapper/Cartography-inspired schema, documented in
# ARCHITECTURE.md)
# ---------------------------------------------------------------------------

def parse_cloud_iam(path: str) -> tuple[Graph, list[str]]:
    """Parse the cloud IAM file. Returns (graph, crown_jewel_ids)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    graph = Graph()
    crown_jewels: list[str] = []

    for p in data.get("principals", []):
        pid = p["id"]
        graph.add_node(Node(pid, p.get("type", "iam_user"), p.get("name", pid), {
            "description": p.get("description", ""),
        }))
        if p.get("crown_jewel"):
            crown_jewels.append(pid)

    for r in data.get("resources", []):
        rid = r["id"]
        graph.add_node(Node(rid, r.get("type", "resource"), r.get("name", rid), {
            "description": r.get("description", ""),
        }))
        if r.get("instance_profile"):
            graph.add_edge(Edge(rid, r["instance_profile"], "INSTANCE_PROFILE",
                                cost=DEFAULT_COSTS["INSTANCE_PROFILE"],
                                fix="Replace the EC2 instance profile with a least-privilege role",
                                label=f"{rid} runs with instance profile {r['instance_profile']}"))
        if r.get("contains_ntds_backup"):
            graph.add_edge(Edge(rid, "DC01", "CONTAINS_NTDS_BACKUP",
                                cost=DEFAULT_COSTS["CONTAINS_NTDS_BACKUP"],
                                fix="Remove the NTDS backup from the bucket; store backups in a restricted vault",
                                label=f"{rid} contains an NTDS.dit backup (read it = full domain compromise)"))

    for ar in data.get("assume_role", []):
        graph.add_edge(Edge(ar["from"], ar["to"], "ASSUME_ROLE",
                            cost=ar.get("cost", DEFAULT_COSTS["ASSUME_ROLE"]),
                            fix=ar.get("fix", "Remove the principal from the role trust policy"),
                            label=f"{ar['from']} can assume role {ar['to']}"))

    for acc in data.get("access", []):
        graph.add_edge(Edge(acc["from"], acc["to"], "CAN_READ",
                            cost=acc.get("cost", DEFAULT_COSTS["CAN_READ"]),
                            fix=acc.get("fix", "Remove the read permission"),
                            label=f"{acc['from']} can read {acc['to']} ({acc.get('action', '')})"))

    for leak in data.get("leaked_credentials", []):
        host = leak["location_host"]
        graph.add_node(Node(f"secret:{leak['principal']}", "secret",
                            f"AWS key for {leak['principal']}",
                            {"location": leak.get("location", ""), "kind": leak.get("kind", "")}))
        graph.add_edge(Edge(host, leak["principal"], "LEAKED_CREDENTIAL",
                            cost=leak.get("cost", DEFAULT_COSTS["LEAKED_CREDENTIAL"]),
                            fix=leak.get("fix", "Remove the credential from the share and rotate it"),
                            label=f"{host} leaks a {leak.get('kind', 'credential')} for {leak['principal']}"))

    return graph, crown_jewels


# ---------------------------------------------------------------------------
# Unification
# ---------------------------------------------------------------------------

def build_unified_graph(ad_dir: str, cloud_path: str, nessus_path: str,
                        data_dir: str, config: dict,
                        k8s_path: str | None = None) -> tuple[Graph, dict]:
    """Build ONE graph from the three sources (plus K8s/CI-CD when given).

    Returns (graph, context) where context holds starts, targets, the
    IP map and per-source stats. The attacker node is added first; the
    phished-credentials edge (attacker -> owned user) is an analyst
    assertion from the lab config, not a collector fact.
    """
    kev = load_kev(f"{data_dir}/kev.json")
    kev_records = load_kev_records(f"{data_dir}/kev.json")
    msf = load_msf_modules(f"{data_dir}/msf-modules.json")
    epss = load_epss_cache(f"{data_dir}/epss-cache.json")

    graph = Graph()
    attacker = config.get("attacker_node", "attacker")
    graph.add_node(Node(attacker, "attacker", "Attacker (external)", {}))

    ad_graph, ad_info = parse_bloodhound(ad_dir, config.get("owned_users", []))
    cloud_graph, cloud_crowns = parse_cloud_iam(cloud_path)

    for node in ad_graph.nodes.values():
        graph.add_node(node)
    for edge in ad_graph.edges:
        graph.add_edge(edge)
    for node in cloud_graph.nodes.values():
        graph.add_node(node)
    for edge in cloud_graph.edges:
        graph.add_edge(edge)

    # Kubernetes + CI/CD (v0.2): merged the same way, with the same
    # attacker node, so K8s/CI-CD edges can start from the attacker
    # and end at cloud IAM roles (IRSA / OIDC) or cluster-admin.
    k8s_crowns: list[str] = []
    k8s_stats: dict = {}
    if k8s_path:
        k8s_graph, k8s_crowns = parse_k8s_cicd(k8s_path, attacker_id=attacker)
        for node in k8s_graph.nodes.values():
            if node.id not in graph.nodes or graph.nodes[node.id].type == "unknown":
                graph.nodes[node.id] = node
        for edge in k8s_graph.edges:
            graph.add_edge(edge)
        k8s_stats = k8s_graph.stats()

    # Analyst-declared starting position: the attacker holds the phished
    # credentials of the owned users.
    for user in config.get("owned_users", []):
        graph.add_edge(Edge(attacker, user, "PHISHED_CREDS",
                            cost=DEFAULT_COSTS["PHISHED_CREDS"],
                            fix="Roll out phishing-resistant MFA (FIDO2)",
                            label=f"Attacker holds phished credentials for {user}"))

    # Analyst-declared structural edges (domain controller, GPO linkage).
    for se in config.get("structural_edges", []):
        graph.add_edge(Edge(se["src"], se["dst"], se["kind"],
                            cost=se.get("cost"),
                            fix=se.get("fix", ""),
                            label=se.get("label", f"{se['src']} -[{se['kind']}]-> {se['dst']}")))

    # Vulnerability data: Nessus findings become EXPLOITS edges (when the
    # CVE is exploitable by the KEV/MSF rule) and HAS_VULN provenance
    # edges (for every finding with a CVE).
    findings = parse_nessus_csv(nessus_path)
    exploit_edges = 0
    provenance_edges = 0
    ignored_findings = 0
    # Duplicate Nessus rows (same CVE on the same host) used to create
    # twin EXPLOITS / HAS_VULN edges: Graph.remove_edges keys on
    # (src, kind, dst), so the twins collapsed on removal while their
    # capacity double-counted in the max-flow. Dedupe per (host, CVE).
    seen_provenance: set = set()
    seen_exploit: set = set()
    for f in findings:
        host_node = ad_info["ip_to_id"].get(f.host)
        if not host_node:
            ignored_findings += 1
            continue
        if not f.cve:
            ignored_findings += 1
            continue
        graph.add_node(Node(f.cve, "vulnerability", f.cve, {
            "title": f.title, "cvss": f.cvss, "source": f.source,
        }))
        if (host_node, f.cve) not in seen_provenance:
            seen_provenance.add((host_node, f.cve))
            graph.add_edge(Edge(host_node, f.cve, "HAS_VULN",
                                cost=None, fix="Provenance only, not a fixable step.",
                                traversable=False,
                                label=f"{host_node} is vulnerable to {f.cve}"))
            provenance_edges += 1
        ok, reason = is_exploitable(f.cve, kev, msf)
        if ok and (host_node, f.cve) not in seen_exploit:
            seen_exploit.add((host_node, f.cve))
            kev_rec = kev_records.get(f.cve, {})
            graph.add_edge(Edge(attacker, host_node, "EXPLOITS",
                                cost=DEFAULT_COSTS["EXPLOITS"],
                                fix=f"Patch {f.cve} on {host_node}",
                                label=f"Attacker exploits {f.cve} on {host_node}",
                                meta={"cve": f.cve, "cvss": f.cvss,
                                      "epss": epss.get(f.cve), "reason": reason,
                                      "kev_due": kev_rec.get("due", ""),
                                      "kev_ransomware": kev_rec.get("ransomware", False)}))
            exploit_edges += 1

    targets = list(dict.fromkeys(list(config.get("crown_jewels", [])) + cloud_crowns + k8s_crowns))
    context = {
        "starts": [attacker],
        "targets": targets,
        "ip_to_id": ad_info["ip_to_id"],
        "kerberoastable": ad_info["kerberoastable"],
        "kev_size": len(kev),
        "msf_size": len(msf),
        "findings": len(findings),
        "exploit_edges": exploit_edges,
        "provenance_edges": provenance_edges,
        "ignored_findings": ignored_findings,
        "skipped_records": ad_info["skipped"],
        "k8s_stats": k8s_stats,
        "graph_stats": graph.stats(),
    }
    return graph, context
