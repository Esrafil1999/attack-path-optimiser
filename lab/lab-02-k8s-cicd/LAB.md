# Lab 02: CORP.LOCAL + Kubernetes + CI/CD (synthetic)

Lab 01's estate plus a production Kubernetes namespace (`ns-prod`) and
one GitHub Actions deploy workflow (`wf-deploy`). Same AD, cloud and
Nessus inputs as lab 01; the only new input is `samples/lab-02/k8s.json`.

## What the K8s/CI-CD layer adds

| Element | Fact | Why it matters |
|---|---|---|
| `pod-web` | Runs on WEB01, privileged + hostPath, mounts `sa-deploy`'s token | Owning WEB01 (Log4Shell) now reaches the pod and its token |
| `sa-deploy` | Bound to `cluster-admin`; IRSA to IAM `deploy-role` | One service account bridges K8s and AWS |
| `wf-deploy` | Runs compromised action `evil/action@v1`; OIDC to `deploy-role` | Attacker triggers the workflow and gets a cloud role with no stored key |
| `argo` | GitOps syncs `corp/gitops-repo` into `ns-prod` | A git compromise becomes a cluster compromise |

## New attack paths (beyond lab 01's 19 — lab 02 enumerates 40)

* **CI/CD to cloud, 3 steps:** attacker → `wf-deploy` (GHA_RUN) →
  `deploy-role` (GHA_OIDC_ASSUME) → `cloud-admin`. The new *shortest*
  path (3 steps, was 4) — and it needs no CVE at all. But its
  probability is only 0.6 (the GHA_RUN prior), while the *most-likely*
  paths are the deterministic AD → K8s routes (p = 1.0, 7 steps:
  phished j.doe → Helpdesk → IT-Admins → WEB01 → `sa-deploy` token
  → `cluster-admin`). Shortest (3 steps, p = 0.6) ≠ most likely
  (7 steps, p = 1.0). That is the point: shortest ≠ most likely.
* **AD to K8s:** any path that reaches WEB01 now continues to
  `pod-web` (K8S_POD_ACCESS) → `cluster-admin` (K8S_PRIV_ESC), or to
  `sa-deploy` (token) → `cluster-admin` (RBAC) / `deploy-role`
  (IRSA) → `cloud-admin`.
* **New crown jewel:** `cluster-admin` (Kubernetes).
* **Connection:** 2.5 → 3.1; cheapest fix set cost 4 → **6** (the
  v0.1 fix set plus removing the workflow's OIDC trust). A
  shortest-path-only baseline still sees 1 path and omits 97.5% of
  the unified path set.

## Ground truth

Pinned in `ground-truth.json` and asserted by `tests/test_benchmark.py`:
paths enumerated, connection fix cost, most-likely-path probability,
and the top choke edge by connection. The numbers come from running
the tool, then checking each one by hand against this document.
