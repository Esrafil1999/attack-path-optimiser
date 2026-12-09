# Lab 03: The decoy lab (synthetic)

A minimal lab designed to prove two things a shortest-path tool gets
wrong. One crown jewel host (`DB01`), two DBAs, two workstations, no
cloud, no owned users, no phished credentials.

## The three paths (hand-designed, all real in the model)

| # | Route | Steps | Probability |
|---|---|---|---|
| P1 | EternalBlue on WS01 → dba1 session → DB01 (local admin) | 3 | 0.9923 × 0.7 × 1.0 = **0.69461** |
| P2 | EternalBlue on WS02 → dba2 session → DB01 (local admin) | 3 | **0.69461** |
| P3 | Direct exploit of CVE-2025-48633 on DB01 | **1** | EPSS 0.00255 |

**Shortest path ≠ most-likely path.** The shortest path (P3, 1 step)
is the *least* likely (p = 0.00255: in KEV, so known exploited
historically, but almost never exploited *now* — EPSS 0.00255). The
most-likely paths (P1, P2, p = 0.69461) are 3 steps long. A tool that
reports only the shortest path tells the defender to fix the wrong
thing first.

**Shared-cost beats edge-cost.** Both EternalBlue edges are the same
CVE on two hosts — one patch removes both.

| Fix set | Cost | Why |
|---|---|---|
| Edge-cost min-cut | **6** | Both EternalBlue edges (2+2) + the direct exploit edge (2) |
| Shared-cost ILP | **4** | `patch:CVE-2017-0144` (2) + `patch:CVE-2025-48633` (2) |

The ADMIN_TO edges cost 8 each by design: dba1/dba2 are local admins
on DB01 because of a legacy application dependency, so removing
their admin rights is a project, not a config change (the `Cost: 8`
override is in `computers.json`). That is what forces the optimum
through the patches instead of the admin rights.

## Ground truth

Pinned in `ground-truth.json` and asserted by `tests/test_benchmark.py`:
3 paths, connection fix cost 6, shared-cost fix cost 4, most-likely
probability 0.69461, and the top choke edge by connection.
