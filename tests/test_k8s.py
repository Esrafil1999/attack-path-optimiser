"""Tests for apo.k8s: Kubernetes + CI/CD ingest (v0.2).

The parser only reads a JSON description — it never runs kubectl, never
contacts a cluster, never triggers a workflow. These tests assert the
edges it creates, including the safety gate: a GHA_RUN edge exists
only when the workflow runs a compromised action.
"""

import json
import os
import tempfile
import unittest

from apo.k8s import parse_k8s_cicd


def _write(data) -> str:
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    return path


BASE = {
    "namespaces": [{"id": "ns-prod", "name": "prod"}],
    "cluster_roles": [{"id": "cluster-admin", "name": "cluster-admin", "crown_jewel": True}],
    "service_accounts": [
        {"id": "sa-deploy", "namespace": "ns-prod",
         "can": [{"role": "cluster-admin"}], "irsa_role": "deploy-role"},
    ],
    "pods": [
        {"id": "pod-web", "namespace": "ns-prod", "service_account": "sa-deploy",
         "privileged": True, "host_path": True, "host": "WEB01"},
    ],
    "actions": [{"id": "evil/action@v1", "compromised": True}],
    "workflows": [
        {"id": "wf-deploy", "repo": "corp/app", "uses_actions": ["evil/action@v1"],
         "oidc_role": "deploy-role", "secrets": ["AWS_KEY"]},
    ],
    "gitops": [{"id": "argo", "name": "argo", "namespace": "ns-prod",
                "syncs_from": "corp/gitops-repo"}],
}


class TestK8sParser(unittest.TestCase):
    def test_nodes_and_crown_jewels(self):
        path = _write(BASE)
        try:
            graph, crowns = parse_k8s_cicd(path)
        finally:
            os.unlink(path)
        self.assertEqual(crowns, ["cluster-admin"])
        self.assertEqual({n.type for n in graph.nodes.values() if n.id == "pod-web"},
                         {"k8s_pod"})
        self.assertEqual({n.type for n in graph.nodes.values() if n.id == "sa-deploy"},
                         {"k8s_service_account"})

    def test_k8s_edges(self):
        path = _write(BASE)
        try:
            graph, _ = parse_k8s_cicd(path)
        finally:
            os.unlink(path)
        kinds = {(e.src, e.kind, e.dst) for e in graph.edges}
        self.assertIn(("pod-web", "K8S_SA_TOKEN", "sa-deploy"), kinds)
        self.assertIn(("WEB01", "K8S_SA_TOKEN", "sa-deploy"), kinds)
        self.assertIn(("WEB01", "K8S_POD_ACCESS", "pod-web"), kinds)
        self.assertIn(("sa-deploy", "K8S_SA_CAN", "cluster-admin"), kinds)
        self.assertIn(("pod-web", "K8S_PRIV_ESC", "cluster-admin"), kinds)
        self.assertIn(("sa-deploy", "IRSA_ASSUME", "deploy-role"), kinds)
        self.assertIn(("argo", "GITOPS_SYNC", "ns-prod"), kinds)

    def test_cicd_edges(self):
        path = _write(BASE)
        try:
            graph, _ = parse_k8s_cicd(path)
        finally:
            os.unlink(path)
        kinds = {(e.src, e.kind, e.dst) for e in graph.edges}
        self.assertIn(("attacker", "GHA_RUN", "wf-deploy"), kinds)
        self.assertIn(("wf-deploy", "GHA_ACTION_USES", "evil/action@v1"), kinds)
        self.assertIn(("evil/action@v1", "GHA_ACTION_COMPROMISE", "secret:AWS_KEY"), kinds)
        self.assertIn(("wf-deploy", "GHA_OIDC_ASSUME", "deploy-role"), kinds)
        self.assertIn(("wf-deploy", "GHA_SECRET_LEAK", "secret:AWS_KEY"), kinds)

    def test_no_gha_run_without_compromised_action(self):
        clean = dict(BASE)
        clean["actions"] = [{"id": "good/action@v1", "compromised": False}]
        clean["workflows"] = [
            {"id": "wf-deploy", "repo": "corp/app", "uses_actions": ["good/action@v1"],
             "oidc_role": "deploy-role", "secrets": ["AWS_KEY"]},
        ]
        path = _write(clean)
        try:
            graph, _ = parse_k8s_cicd(path)
        finally:
            os.unlink(path)
        kinds = {(e.src, e.kind, e.dst) for e in graph.edges}
        self.assertNotIn(("attacker", "GHA_RUN", "wf-deploy"), kinds)
        # The OIDC edge still exists (the workflow holds the trust),
        # but the attacker has no way to trigger it.
        self.assertIn(("wf-deploy", "GHA_OIDC_ASSUME", "deploy-role"), kinds)

    def test_non_privileged_pod_has_no_escape_edge(self):
        data = dict(BASE)
        data["pods"] = [
            {"id": "pod-web", "namespace": "ns-prod", "service_account": "sa-deploy",
             "privileged": False, "host_path": False, "host": "WEB01"},
        ]
        path = _write(data)
        try:
            graph, _ = parse_k8s_cicd(path)
        finally:
            os.unlink(path)
        kinds = {(e.src, e.kind, e.dst) for e in graph.edges}
        self.assertNotIn(("pod-web", "K8S_PRIV_ESC", "cluster-admin"), kinds)
        self.assertIn(("pod-web", "K8S_SA_TOKEN", "sa-deploy"), kinds)


if __name__ == "__main__":
    unittest.main()
