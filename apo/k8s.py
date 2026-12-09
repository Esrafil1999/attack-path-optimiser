"""Kubernetes + CI/CD ingest (v0.2): the fourth and fifth domains in the
unified graph.

Why these belong here
---------------------
BloodHound CE 8.0 (OpenGraph, July 2025) already ingests GitHub,
Snowflake, 1Password and MSSQL into AD/Entra graphs — "unified graph"
alone is no longer novel. What is still missing in the open is the
*connection* analysis across those domains (see connection.py) and the
*Kubernetes / CI-CD* edges that modern estates actually get breached
through: a compromised GitHub Action running in a workflow that holds
an OIDC trust to a cloud admin role, or a pod whose service account
is bound to cluster-admin and also assumes an AWS role via IRSA.

Input schema (JSON, all fields optional unless noted)
-----------------------------------------------------
{
  "namespaces": [{"id": "ns-prod", "name": "prod"}],
  "service_accounts": [
    {"id": "sa-deploy", "namespace": "ns-prod",
     "can": [{"role": "cluster-admin"}],       # RBAC bindings (K8S_SA_CAN)
     "irsa_role": "deploy-role"}               # IRSA trust to an IAM role
  ],
  "pods": [
    {"id": "pod-web", "namespace": "ns-prod",
     "service_account": "sa-deploy",
     "privileged": true, "host_path": true,    # -> K8S_PRIV_ESC edge
     "host": "WEB01"}                          # optional: AD computer it runs on
  ],
  "cluster_roles": [{"id": "cluster-admin", "crown_jewel": true}],
  "workflows": [
    {"id": "wf-deploy", "repo": "corp/app",
     "uses_actions": ["evil/action@v1"],
     "oidc_role": "deploy-role",               # OIDC trust to an IAM role
     "secrets": ["AWS_KEY"]}
  ],
  "actions": [{"id": "evil/action@v1", "compromised": true}],
  "gitops": [{"id": "argo", "namespace": "ns-prod",
              "syncs_from": "corp/gitops-repo"}]
}

Edges created (all traversable unless noted)
---------------------------------------------
* pod -> service account        K8S_SA_TOKEN     (the token is mounted in the pod)
* host -> service account       K8S_SA_TOKEN     (host can read the pod's token)
* host -> pod                   K8S_POD_ACCESS   (owning the host gives access to the pod)
* service account -> role       K8S_SA_CAN       (an RBAC binding grants it)
* pod -> cluster-admin          K8S_PRIV_ESC     (privileged pod or hostPath)
* service account -> IAM role   IRSA_ASSUME      (IRSA trust)
* attacker -> workflow          GHA_RUN          (only when a used action is compromised)
* workflow -> action            GHA_ACTION_USES  (the workflow runs this action)
* action -> secret              GHA_ACTION_COMPROMISE (only when the action is compromised)
* workflow -> IAM role          GHA_OIDC_ASSUME  (OIDC trust, no stored key needed)
* workflow -> secret            GHA_SECRET_LEAK  (the run can read the secret)
* gitops controller -> ns       GITOPS_SYNC      (applies whatever is in git)

Safety rule: this parser only *reads* a JSON description. It never
runs kubectl, never contacts a cluster, never triggers a workflow.
A `--run-nmap` style flag was deliberately rejected for the same
reason in v0.1: the tool analyses data you already collected.
"""

from __future__ import annotations

import json

from .graph import DEFAULT_COSTS, Edge, Graph, Node


def parse_k8s_cicd(path: str, attacker_id: str = "attacker") -> tuple[Graph, list[str]]:
    """Parse a Kubernetes + CI/CD JSON file. Returns (graph, crown_jewel_ids)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    graph = Graph()
    graph.add_node(Node(attacker_id, "attacker", "Attacker (external)", {}))
    crown_jewels: list[str] = []

    for ns in data.get("namespaces", []):
        nid = ns["id"]
        graph.add_node(Node(nid, "k8s_namespace", ns.get("name", nid), {}))

    for role in data.get("cluster_roles", []):
        rid = role["id"]
        graph.add_node(Node(rid, "k8s_cluster_role", role.get("name", rid), {
            "description": role.get("description", ""),
        }))
        if role.get("crown_jewel"):
            crown_jewels.append(rid)

    for sa in data.get("service_accounts", []):
        sid = sa["id"]
        graph.add_node(Node(sid, "k8s_service_account", sa.get("name", sid), {
            "namespace": sa.get("namespace", ""),
        }))
        for binding in sa.get("can", []):
            role = binding["role"]
            graph.add_node(Node(role, "k8s_cluster_role", role, {}))
            graph.add_edge(Edge(sid, role, "K8S_SA_CAN",
                                cost=DEFAULT_COSTS["K8S_SA_CAN"],
                                label=f"{sid} is bound to {role}"))
        if sa.get("irsa_role"):
            graph.add_edge(Edge(sid, sa["irsa_role"], "IRSA_ASSUME",
                                cost=DEFAULT_COSTS["IRSA_ASSUME"],
                                label=f"{sid} assumes IAM role {sa['irsa_role']} via IRSA"))

    for pod in data.get("pods", []):
        pid = pod["id"]
        graph.add_node(Node(pid, "k8s_pod", pod.get("name", pid), {
            "namespace": pod.get("namespace", ""),
            "image": pod.get("image", ""),
            "privileged": bool(pod.get("privileged", False)),
            "host_path": bool(pod.get("host_path", False)),
        }))
        sa = pod.get("service_account")
        if sa:
            graph.add_edge(Edge(pid, sa, "K8S_SA_TOKEN",
                                cost=DEFAULT_COSTS["K8S_SA_TOKEN"],
                                label=f"{pid} mounts the token of {sa}"))
        if pod.get("privileged") or pod.get("host_path"):
            graph.add_edge(Edge(pid, "cluster-admin", "K8S_PRIV_ESC",
                                cost=DEFAULT_COSTS["K8S_PRIV_ESC"],
                                label=f"{pid} is privileged/hostPath and can escape to the node"))
            graph.add_node(Node("cluster-admin", "k8s_cluster_role", "cluster-admin", {}))
        host = pod.get("host")
        if host:
            # Owning the host gives access to the pod running on it.
            graph.add_edge(Edge(host, pid, "K8S_POD_ACCESS",
                                cost=DEFAULT_COSTS["K8S_POD_ACCESS"],
                                label=f"{host} hosts {pid}"))
        if host and sa:
            # A compromised host can read the pod's service-account token.
            graph.add_edge(Edge(host, sa, "K8S_SA_TOKEN",
                                cost=DEFAULT_COSTS["K8S_SA_TOKEN"],
                                label=f"{host} can read the token of {sa} mounted in {pid}"))

    for action in data.get("actions", []):
        aid = action["id"]
        graph.add_node(Node(aid, "cicd_action", aid, {
            "compromised": bool(action.get("compromised", False)),
        }))

    compromised_actions = {
        a["id"] for a in data.get("actions", []) if a.get("compromised")
    }

    for wf in data.get("workflows", []):
        wid = wf["id"]
        graph.add_node(Node(wid, "cicd_workflow", wf.get("name", wid), {
            "repo": wf.get("repo", ""),
        }))
        uses_compromised = any(a in compromised_actions for a in wf.get("uses_actions", []))
        for action_id in wf.get("uses_actions", []):
            graph.add_edge(Edge(wid, action_id, "GHA_ACTION_USES",
                                cost=DEFAULT_COSTS["GHA_ACTION_USES"],
                                label=f"{wid} runs action {action_id}"))
        if uses_compromised:
            # The attacker can trigger this workflow because it runs a
            # compromised action.
            graph.add_edge(Edge(attacker_id, wid, "GHA_RUN",
                                cost=DEFAULT_COSTS["GHA_RUN"],
                                label=f"Attacker triggers {wid} (runs a compromised action)"))
        for secret in wf.get("secrets", []):
            secret_id = f"secret:{secret}"
            graph.add_node(Node(secret_id, "cicd_secret", f"Secret {secret}", {
                "workflow": wid,
            }))
            if uses_compromised:
                graph.add_edge(Edge(wid, secret_id, "GHA_SECRET_LEAK",
                                    cost=DEFAULT_COSTS["GHA_SECRET_LEAK"],
                                    label=f"{wid} can read secret {secret}"))
            # A compromised action exfiltrates every secret the workflow holds.
            for action_id in wf.get("uses_actions", []):
                if action_id in compromised_actions:
                    graph.add_edge(Edge(action_id, secret_id, "GHA_ACTION_COMPROMISE",
                                        cost=DEFAULT_COSTS["GHA_ACTION_COMPROMISE"],
                                        label=f"Compromised action {action_id} exfiltrates {secret}"))
        if wf.get("oidc_role"):
            graph.add_edge(Edge(wid, wf["oidc_role"], "GHA_OIDC_ASSUME",
                                cost=DEFAULT_COSTS["GHA_OIDC_ASSUME"],
                                label=f"{wid} assumes IAM role {wf['oidc_role']} via OIDC"))

    for gitops in data.get("gitops", []):
        gid = gitops["id"]
        graph.add_node(Node(gid, "gitops_controller", gitops.get("name", gid), {
            "syncs_from": gitops.get("syncs_from", ""),
        }))
        ns = gitops.get("namespace")
        if ns:
            graph.add_edge(Edge(gid, ns, "GITOPS_SYNC",
                                cost=DEFAULT_COSTS["GITOPS_SYNC"],
                                label=f"{gid} syncs {gitops.get('syncs_from', '')} into {ns}"))

    return graph, crown_jewels
