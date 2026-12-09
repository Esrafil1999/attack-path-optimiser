# Attack-Path Optimiser — Architecture (v0.5)

## v0.5: one tool, seven commands — read this first

v0.5 merges the attack-path optimiser (v0.4) with the three
KEV-prioritizer tools (enrich, audit, SSVC) into a single `apo`
command with exactly **seven** commands — `scan`, `aggressive`,
`analyze`, `enrich`, `audit`, `ssvc`, `benchmark` — and no `report`
command: every command writes its HTML + PDF report automatically
and serves it on localhost (127.0.0.1, ephemeral port). `aggressive`
runs everything in one go. A glossary inside `--help` and inside
every HTML report explains every term in plain English. CVSS is
gone from all report output: ranking is by connection/probability
and KEV/EPSS only (P3 = EPSS ≥ 0.10; score = 100 if KEV +
EPSS×10; SSVC technical impact from KEV/EPSS).

The v0.4 performance gap is closed, too. The 10,000-node choke
ranking — projected at ~10.4 days in v0.4 — now runs for real in
**17.8s**, and the connection score in **0.134s** (was 58.1s).
Three changes did it: (1) an adjacency index on the graph (lazy,
invalidated on mutation), so `successors()` is O(degree) instead
of O(E); (2) Edmonds-Karp rewritten with a per-round residual
adjacency instead of scanning all edges per BFS; (3) a
flow-carrying optimisation in the choke ranking — for each edge
e = (u, v), only re-run max-flow when the (u, v) pair carries flow
in the current max-flow; otherwise the drop is exactly 0.0. That
last step is a proof, not a heuristic: if no flow crosses (u, v),
removing e leaves the max-flow found still feasible, so the
max-flow value cannot fall. The measured numbers are in README.md
and REPORT.md.

## v0.4: 99%, no gaps left, and usable — read this first

v0.4 closes the last remaining gaps and makes the tool genuinely
usable. The Monte Carlo estimator moves from a 95% to a **99%
confidence interval** (64,000 samples for width ≤ 0.02, measured
coverage 200/200 on the diamond graph); the ILP greedy-fallback
gap is now a **measured number** — a packing lower bound
(dual-feasible for the LP relaxation), so `optimality_gap_pct` is
always a number, never "unknown". The tool also grows a complete
`--help` tree for every command, a styled HTML report, installation
docs, and measured performance at 10,000 nodes (connection score
58.1s; choke ranking impractical at that scale without an
adjacency index — v0.5). See REPORT.md for the measured numbers.

## v0.3: the unknown gap is now a measured number

v0.2 ended with one disclosed unknown: the connection score is a
max-flow proxy, and the gap between it and the true s-t
reachability probability was "unknown". v0.3 closes that gap — not
by computing the exact probability (that is #P-complete in general
and nobody can do it in polynomial time), but by replacing the
unknown with a measurement (`apo/reachability.py`):

* **Monte Carlo estimate with a 99% confidence interval** (since
  v0.4; 95% in v0.3)
  (Hoeffding bounds, Bonferroni-corrected for adaptive stopping):
  the estimate always carries its own error bar. Adaptive sampling
  stops when the full interval width is at most 0.02 (or the
  100,000-sample cap is hit). Deterministic: a fixed seed gives the
  same numbers every run.
* **Exact computation on small graphs** (factoring /
  deletion-contraction with memoisation, attempted when there are
  at most 24 probabilistic edges): used to VALIDATE the estimator.
  On all three labs the exact value is known, so the actual
  estimation error is reported — lab-03's is 0.0002 (v0.4).
* **Rigorous bounds that provably contain the truth** on any graph:
  a lower bound from edge-disjoint most-likely paths and an upper
  bound from the min-cut in -log(1-p) capacities. Lab-03's bounds
  are [0.9070, 0.9102] around the exact 0.9070.
* The output now reports, per crown jewel: connection score,
  estimate with CI, exact value when computable, bounds, and the
  measured gap between the proxy and the estimate — a number, not
  "unknown". (Units differ — route-capacity vs probability — so
  the gap is a scale difference, reported as a raw number and
  labelled as such; the estimation error is reported separately.)

What v0.3 does NOT do: it does not claim exactness where the math
forbids it. The exact value is unavailable on large graphs (that is
the #P-completeness fact, stated in the output every run), the
priors behind the edge probabilities are still judgements, and the
independence assumption still stands. The gap is no longer unknown;
the remaining limits are the ones listed in §7.

## v0.2: the CSF correction

v0.1's core was **refuted** by new research: Zhang, Ward & Nguyen,
"Rethinking Attack Path Management", IEEE CSF 2025. Counting simple
paths is #P-complete; shortest-path-only tools omit up to 79.71% of
paths. v0.1 counted enumerated paths (19 on the lab), ranked choke
points by path count, ran a greedy fix set over those paths, and
*verified* by re-enumerating paths. That works on a 27-node lab and
cannot work on a real graph: the 2,000-path cap makes every number
after it a sample, not a proof.

v0.2 replaces the metric, not the tool:

* **Connection, not path counting.** The headline metric is now a
  max-flow connection score (edge capacity = traversal probability),
  choke points ranked by connection drop (C(G) − C(G − e)), and a
  sparsest-cut-flavoured ranking by drop per unit cost. No path is
  enumerated anywhere in this section. See §2.1.
* **The fix set is unchanged — and that is the honest result.** The
  exact min-cut was already connection-correct: on lab-01 the v0.2
  fix set is the same cost-4 set as v0.1. What was wrong was the
  *metric* (path counting) and the *verification* (re-enumeration),
  not the cut. Verification is now max-flow == 0 (polynomial).
* **Probability, not reachability.** Edges carry a traversal
  probability (EPSS for exploits, documented priors elsewhere), so
  paths are ranked by likelihood, not by length. On lab-03 the
  shortest path (1 step, p = 0.00255) is the *least* likely path.
  See §2.2.
* **Shared-cost fixes are now solved, not refused.** One patch
  removing the same CVE from two hosts is NP-hard network
  interdiction; v0.2 solves it exactly by constraint generation
  over an ILP (SciPy/HiGHS, optional) with a greedy fallback whose
  gap is disclosed as unknown. See §3.3.
* **BloodHound CE 8.0 (OpenGraph, July 2025) already ingests
  GitHub/Snowflake/1Password/MSSQL into AD/Entra graphs**, so
  "unified graph" alone is no longer novel. The novelty is the
  metric + provability + benchmark. v0.2 adds the domains BloodHound
  does not model as attack steps: Kubernetes (service accounts,
  IRSA, GitOps) and CI/CD (compromised GitHub Actions, OIDC). See §1.4.
* **The benchmark now exists.** Three labelled labs with pinned
  ground truth (`lab/`, `lab/lab-02-k8s-cicd/`,
  `lab/lab-03-decoy/`), runnable with `python3 main.py benchmark`.
  No such benchmark exists in the open — this is the biggest open
  gap, and the seed is shipped in this repo. See §6.

The v0.1 path enumeration, min-cut and greedy are kept as a labelled
**baseline** in the output so the numbers can be compared — not as
the proof. Every v0.1 test still passes unchanged.

## The idea in one paragraph

Most security tools answer one question inside one silo. A vulnerability
scanner ranks CVEs. BloodHound finds the shortest Active Directory path
to Domain Admin. A cloud tool maps IAM roles. **No free tool puts the
three together and asks the question that actually matters: what is the
cheapest set of fixes that provably severs *every* path an attacker can
take to *any* crown jewel — across on-prem AD, vulnerabilities, and
cloud — and can you prove the paths are gone afterwards?** This
prototype does exactly that, on a synthetic lab, with an exact
algorithm (not a heuristic) for the fix set.

## What it is not

It is not another CVE re-ranker. The kev-prioritizer (the previous
direction) only re-sorted scanner output; a direct clone already exists
(CVE_Prioritizer, 714 stars) and Tenable/Qualys/Rapid7 all ship the
same ranking. This tool's claim is different: it reasons about
**paths through a combined graph**, and its fix set is **provably
minimal** under the stated cost model. That is the depth. If the graph
model is wrong, the proof is worthless — so the limits of the model
are documented as carefully as the algorithm (§7).

## 1. The unified graph

### 1.1 Node types

| Type | Meaning | Source |
|---|---|---|
| `attacker` | The external attacker (single start node) | lab config |
| `user` | AD user (incl. service accounts) | BloodHound users.json |
| `computer` | AD computer (DC, server, workstation) | BloodHound computers.json |
| `group` | AD group | BloodHound groups.json |
| `gpo` | Group Policy Object | BloodHound domains.json |
| `vulnerability` | A CVE (provenance node) | Nessus CSV |
| `iam_user` / `iam_role` | AWS IAM principals | cloud IAM JSON |
| `s3_bucket` | AWS S3 bucket | cloud IAM JSON |
| `secret` | A leaked credential (provenance node) | cloud IAM JSON |
| `k8s_pod` / `k8s_service_account` / `k8s_cluster_role` / `k8s_namespace` | Kubernetes objects | K8s JSON (v0.2) |
| `gitops_controller` | Argo CD / Flux controller | K8s JSON (v0.2) |
| `cicd_workflow` / `cicd_action` / `cicd_secret` | GitHub Actions workflow, action, secret | K8s JSON (v0.2) |

### 1.2 Edge types

Edges are **traversable** (an attacker step) or **provenance** (a fact
that is recorded but never walked).

| Kind | Direction | Traversable | Meaning |
|---|---|---|---|
| `PHISHED_CREDS` | attacker → user | yes | Attacker holds the user's phished credentials |
| `EXPLOITS` | attacker → computer | yes | Attacker exploits a CVE on the host (CVE in edge meta) |
| `KERBEROAST` | user → service account | yes | Request a TGS, crack it offline, own the account |
| `HAS_SESSION` | computer → user | yes | A privileged session lives on this host |
| `MEMBER_OF` | user/group → group | yes | Group membership |
| `ADMIN_TO` | group/user → computer | yes | Local administrator on the host |
| `GENERIC_ALL` / `GENERIC_WRITE` / `WRITE_DACL` / `ADD_MEMBER` | principal → object | yes | AD ACL rights that give takeover |
| `ASSUME_ROLE` | principal → role | yes | IAM role assumption |
| `INSTANCE_PROFILE` | EC2 host → IAM principal | yes | The host runs with these cloud credentials |
| `CAN_READ` | principal → bucket | yes | Read access to an S3 bucket |
| `CONTAINS_NTDS_BACKUP` | bucket → DC | yes | The bucket holds an NTDS.dit backup |
| `LEAKED_CREDENTIAL` | host → IAM principal | yes | A cloud credential is stored on this host |
| `IS_DC_FOR` | DC → Domain Admins | yes, unfixable | The DC *is* the domain |
| `APPLIES_TO` | GPO → computer | yes, unfixable | GPO linkage |
| `HAS_VULN` | host → CVE | **no** | Provenance: the host has this CVE |

### 1.3 How the three sources combine

The combination points — where one source's data creates an edge in
another source's graph — are the whole point:

1. **Vuln → AD.** A Nessus finding becomes a traversable `EXPLOITS`
   edge from the attacker to the host **only** when the CVE is in the
   CISA KEV catalog (known exploited in the wild) or Metasploit ships
   an *exploit* module for it. A CVE that is neither (e.g. a ReDoS
   library bug) becomes a `HAS_VULN` provenance edge only. This rule
   is what keeps dead-end vulnerabilities from inventing paths: in
   the lab, 2 of 4 CVE findings create exploit edges and 2 do not.
2. **AD → cloud.** An EC2 host's instance profile (`INSTANCE_PROFILE`)
   and a leaked credential on a file share (`LEAKED_CREDENTIAL`) are
   edges from AD computers to cloud principals. A compromised
   workstation can therefore reach a cloud admin role — and the
   reverse (cloud → AD) happens through `CONTAINS_NTDS_BACKUP`.
3. **Identity → identity.** BloodHound sessions, memberships, local
   admins and ACLs are the AD substrate the other two sources plug
   into.

### 1.4 Kubernetes + CI/CD (v0.2)

The fourth and fifth domains. The parser (`apo/k8s.py`) reads a JSON
description only — it never runs kubectl, never contacts a cluster,
never triggers a workflow.

| Edge kind | Direction | Meaning |
|---|---|---|
| `K8S_SA_TOKEN` | pod/host → service account | The token is mounted in the pod (or readable from the host) |
| `K8S_POD_ACCESS` | host → pod | Owning the host gives access to the pod running on it |
| `K8S_SA_CAN` | service account → cluster role | An RBAC binding grants it |
| `K8S_PRIV_ESC` | pod → cluster-admin | Privileged pod or hostPath escape |
| `IRSA_ASSUME` | K8s service account → IAM role | IRSA trust (K8s → cloud) |
| `GITOPS_SYNC` | GitOps controller → namespace | Applies whatever is in git |
| `GHA_RUN` | attacker → workflow | Trigger a run — only when the workflow uses a compromised action |
| `GHA_ACTION_USES` | workflow → action | The workflow runs this action |
| `GHA_ACTION_COMPROMISE` | action → secret | The compromised action exfiltrates the secret |
| `GHA_OIDC_ASSUME` | workflow → IAM role | OIDC trust, no stored key needed |
| `GHA_SECRET_LEAK` | workflow → secret | The run can read the secret |

The combination points: a pod's host links K8s to AD (own the host,
get the token); IRSA and OIDC link K8s/CI-CD to cloud IAM roles; a
compromised action is a new attacker start that needs no CVE at all
(lab-02: the shortest path to cloud-admin is 3 steps via the workflow,
with no vulnerability involved).

## 2. Path finding and the connection metric

### 2.1 The connection metric (v0.2 headline)

Counting paths is #P-complete, so v0.2 does not count them. The
metric is a **max-flow connection score**: build a flow network from
the attacker (super-source) to the crown jewels (super-sink) where
each traversable edge has capacity = its traversal probability
(§2.2). The max-flow value C(G) is the connection score:

* **Polynomial.** One max-flow, no enumeration.
* **Rewards redundancy.** Parallel routes add connection; a single
  chain does not.
* **Exactly 0 iff disconnected.** The fix set is verified by
  C(G) = 0 after the fixes — a polynomial proof, not a re-enumeration.

C(G) is a **proxy**, not the true s-t reachability probability:
computing that exactly is itself #P-complete (the classic s-t
reliability problem). v0.2 disclosed the gap between the proxy and
the true probability as unknown. **v0.3 measures it instead**
(`apo/reachability.py`): a Monte Carlo estimate with a 99% CI, the
exact value on small graphs, and rigorous bounds — see the v0.3
preamble above. The output states the #P-completeness fact on
every run; what changed is that the gap is now a number, not a
disclaimer.

A **choke point** is an edge ranked by its connection drop,
C(G) − C(G − e): how much connection that edge carries. One max-flow
per edge, O(E) flows, no path counting. The **sparsest choke** ranks
edges by drop per unit fix cost — the sparsest-cut flavour of the
metric: the most connection removed per unit of budget. (The true
sparsest cut is NP-hard in general; this ranking is a heuristic
over the connection metric, and is labelled as such.)

### 2.2 Probability: per-edge likelihood, most-likely paths

Every traversable edge carries a traversal probability
(`apo/probability.py`):

* **EXPLOITS edges use measured data:** the EPSS score of the CVE
  (the probability it is exploited in the next 30 days). When EPSS
  is missing: KEV membership gives 0.5, a Metasploit exploit module
  alone gives 0.1. KEV due dates are attached to exploit edges and
  surfaced in the output (an overdue KEV due date is a deadline
  already missed, not just a likelihood).
* **Deterministic steps are 1.0** once the source node is
  controlled (membership, local admin, role assumption — the graph
  asserts the right exists, so the step works).
* **Steps that can fail carry documented priors** (Kerberoast 0.5,
  session 0.7, leaked credential 0.8, compromised action 0.6,
  privileged-pod escape 0.5, GitOps sync 0.8). Every prior is a
  judgement, printed with its reason, replaceable by a measured
  value. The research is explicit that conditional,
  environment-specific exploitation probabilities have no public
  ground truth.

A path's probability is the product of its edge probabilities
(independence assumption, documented). The **most-likely path** is
the shortest path in −log(p) space (Dijkstra); the top-5 come from a
bounded best-first search (no full enumeration, expansion budget
reported). Ties in probability are broken by fewer steps (fewer
chances to be detected). The result: on lab-03 the shortest path
(1 step, p = 0.00255) is the *least* likely path, and the most-likely
paths (3 steps, p = 0.69461) are the ones to fix first.

### 2.3 The v0.1 enumeration (baseline only)

- **Shortest path** (BFS): what a BloodHound-style analysis reports.
  One path, the shortest one.
- **Full enumeration** (DFS, simple paths only, bounded by max length
  12 and a 2,000-path cap): kept as the v0.1 baseline so the numbers
  can be compared (19 paths on lab-01, 40 on lab-02, 3 on lab-03).
  It is labelled as the refuted metric in the output and is never
  used as a proof. The bound is a documented limit: on a real graph
  the enumeration explodes, and the v0.2 analysis does not need it.

## 3. The fix set: exact minimum cut

### 3.1 The problem, stated precisely

> Given the directed graph, a set of start nodes and a set of target
> nodes, and a fix cost on every traversable edge, find the
> minimum-cost set of edges whose removal leaves no path from any
> start to any target.

This is the **minimum s-t cut** problem (with a super-source
connected to all starts and a super-sink connected from all
targets). It is solvable **exactly in polynomial time** by max-flow.
The prototype implements **Edmonds-Karp** (BFS augmenting paths) in
the standard library — no solver, no dependency, no heuristic.

Two implementation details matter for exactness:

- **Parallel edges.** Two different edges between the same pair of
  nodes (e.g. two different rights) must be cut independently. The
  prototype uses the standard middle-node trick: each original edge
  `u → v` with cost `c` becomes `u → m` (capacity `c`) and `m → v`
  (capacity ∞), where `m` is a fresh node. The cut is then recovered
  exactly, edge by edge.
- **Unfixable edges.** Structural edges (`IS_DC_FOR`) get infinite
  capacity, so a finite cut can never select them. If no finite cut
  exists, the tool raises an error instead of silently returning a
  wrong answer.

### 3.2 Why the min-cut needs no solver — and where a solver is needed

No solver is needed for the edge-cost formulation — max-flow *is*
the exact algorithm. A solver becomes necessary when the model
changes:

- **Shared-cost fixes** (one patch removes several edges, e.g. one
  patch for the same CVE on two hosts) turn the problem into network
  interdiction, which is NP-hard. v0.2 solves this exactly — see
  §3.3.
- **Fix dependencies** ("you must do A before B works") need the
  same machinery (not yet implemented).
- **Node-removal fixes** ("disable this account") are handled by node
  splitting in flow networks and stay polynomial — a v0.4 extension.
  The shared-cost ILP already includes `disable:<principal>` actions
  as a first step in that direction.

### 3.3 Shared-cost fixes: constraint generation + ILP (v0.2)

Fix actions: `patch:<CVE>` (one patch, every host with that CVE),
`disable:<principal>` (one account, every incident edge),
`edge:<key>` (the v0.1 model, one edge). The ILP minimises total
action cost subject to: for every attacker-to-target path, at least
one action covering an edge of the path is taken.

Enumerating all paths is #P-complete, so constraints are generated
lazily: solve the ILP over the paths found so far, find the shortest
remaining path in the graph with those fixes applied (BFS —
polynomial), and if one exists, add it and repeat. When no path
remains, the solution is feasible, and it is optimal: the ILP over a
subset of constraints is a relaxation (a lower bound), and a feasible
solution attaining that bound is optimal for the full problem. An
iteration cap is enforced and reported if hit, in which case the
result is labelled NOT PROVEN OPTIMAL.

Solver: `scipy.optimize.milp` (HiGHS, free) when SciPy is
importable; the MIP gap is printed (0.0 on all three labs). SciPy is
an *optional* dependency: without it the tool falls back to a greedy
set cover over the generated paths, and the result is labelled NOT
PROVEN OPTIMAL with the gap disclosed as unknown. A second fallback,
greedy by connection-drop per cost over fix actions, is available
with no proven approximation bound — also disclosed, never claimed.

On lab-03 the shared-cost ILP costs **4** where the edge-cost
min-cut costs **6**: one patch removes both EternalBlue edges. On
lab-01 it finds an *alternative* cost-4 optimum the edge model
cannot express (disable `dev-backup` + remove a.smith from Domain
Admins). Both are proven optimal (MIP gap 0.0).

### 3.3 The greedy baseline (for comparison)

A naive tool picks fixes greedily: repeatedly remove the edge on the
most remaining paths. The prototype implements this and reports the
gap against the exact cut. On the small unit-test graph greedy costs
4 vs the exact 3 (33% wasted budget). On the lab graph greedy happens
to tie the optimum (cost 4 = 4) — reported honestly, not hidden.

## 4. Verification

After computing a fix set, the tool **re-runs the max-flow on the
graph with those edges removed** and reports the connection score
(0.0000 = severed). A fix set is only accepted when the flow is 0.
No path enumeration is involved — the verification is polynomial.
The v0.1 verification (re-enumerate paths, count 0 remaining) is
kept as a baseline check on the small labs, not as the proof. The
same flow check is applied to the BloodHound-baseline fix set — which
is how the prototype proves the baseline fix leaves 14 of 19 paths
open (and, in connection terms, leaves the connection at 2.2 of 2.5
on lab-01 — the baseline fix removes only 0.3 of connection).

## 5. The cost model

Fix costs are integers on a 1–10 scale, set per edge kind (see
`apo/graph.py: DEFAULT_COSTS`), overridable per edge in the input
files:

| Cost | Meaning | Examples |
|---|---|---|
| 1 | Trivial config change | Remove a group member, remove an ACE |
| 2 | A patch or a policy change | Patch a CVE, change a trust policy |
| 3 | A workflow change | Session hygiene, least-privilege instance profile |
| 8 | A project | Phishing-resistant MFA rollout |
| ∞ | Structural, cannot be fixed | "The DC is the domain" |

Costs are analyst judgements. The minimum cut is exact **given**
these costs; change the costs and the answer changes. The tool
prints every fix with its cost so the judgement is auditable.

## 6. Benchmark: three labelled labs with ground truth (v0.2)

No public ground-truth benchmark for attack-path analysis exists in
the open — that is the biggest open gap, and v0.2 ships the seed.
`python3 main.py benchmark [--shared-cost]` runs all three labs and
checks the pinned numbers in each lab's `ground-truth.json`.
`tests/test_benchmark.py` asserts the same numbers.

| Lab | Estate | Nodes / edges | Paths (v0.1) | Conn. score | Fix cost | What it proves |
|---|---|---|---|---|---|---|
| lab-01-corp | AD + vuln + cloud | 27 / 34 | 19 | 2.5 | 4 | Unified graph finds 13 paths the analyst missed; baseline fix leaves 14 of 19 open (connection 2.2 of 2.5) |
| lab-02-k8s-cicd | lab-01 + K8s + CI/CD | 35 / 46 | 40 | 3.1 | 6 | A compromised action is a 3-step path to cloud-admin with no CVE; shortest (3 steps, p=0.6) ≠ most-likely (7 steps, p=1.0) |
| lab-03-decoy | Minimal AD + vuln | 9 / 9 | 3 | 1.4 | 6 (4 shared) | Shortest path (1 step, p=0.00255) is the least likely; one patch beats two edge fixes (ILP 4 vs min-cut 6) |

### 6.1 Scaling up (v0.4+)

| Step | What | Why it matters |
|---|---|---|
| 1 | Import a real GOAD lab (Game of Active Directory) | ~30 VMs, realistic misconfigurations, known attack paths from the GOAD community |
| 2 | Real BloodHound collection on the GOAD lab | Proves the parser against real SharpHound output, not just synthetic JSON |
| 3 | Graph pruning before analysis | Drop nodes not reachable from any start *and* not able to reach any target; this alone cuts most real graphs by an order of magnitude |
| 4 | Performance numbers on 10k-node / 100k-edge graphs | The connection metric is polynomial, but O(E) max-flows need measuring |
| 5 | More benchmark labs (ADCS, delegation, cloud-only) | Each new edge catalogue needs a lab with pinned ground truth |

### 6.2 Scaling limits (honest)

- The connection metric is polynomial, but the choke ranking costs
  one max-flow per edge — O(E) flows. At 10,000 nodes / 15,537
  edges v0.5 measures the full ranking at 17.8s (flow-carrying
  optimisation: only edges whose (u, v) pair carries flow are
  re-run). On a 100k-edge graph that is still 100k flows in the
  worst case; if needed, rank by a cheaper approximation (e.g. flow
  decomposition shares) with the approximation disclosed.
- The ILP constraint generation is exact but its iteration count is
  data-dependent; the cap is enforced and reported.
- The prototype has no performance measurements on 100k-edge
  graphs yet. The 10k-node numbers are measured (v0.5); 100k-edge
  is still unmeasured, not claimed.

## 7. Honest limits of v0.3

1. **The proof is only as good as the model.** Unknown
   vulnerabilities, unknown ACLs, unknown cloud permissions and
   unknown trust relationships are not in the graph. A "0 connection"
   result means "0 connection in the modelled graph", not "the
   network is secure".
2. **The connection score is a proxy, not a true probability.**
   Max-flow with probability capacities measures parallel,
   likely routes; the true s-t reachability probability is
   #P-complete and is not computed exactly on large graphs. Since
   v0.3 the gap is measured, not unknown: every run reports the
   Monte Carlo estimate with a 99% CI, the exact value on small
   graphs, and rigorous bounds (see the v0.3 preamble). The
   remaining unknowns are the priors and the independence
   assumption (limit 3), not the gap itself.
3. **Priors are judgements, not measurements.** Kerberoast 0.5,
   session 0.7, compromised action 0.6 and the other priors are
   documented guesses. EPSS is the only measured likelihood, and it
   is a global 30-day figure, not an environment-specific one.
   Path probabilities assume edge independence, which is false in
   the strict sense (a defender who patches one host often patches
   them all) — the product is a ranking device, not a forecast.
4. **Kerberoasting is under-approximated.** The prototype creates
   kerberoast edges only from users the attacker is known to hold.
   In reality any authenticated user can request a TGS. The fix is
   on the service account either way, but the connection score is a
   lower bound.
5. **Backup Operators are not modelled.** In real AD, Backup
   Operators can read the DC's disk (NTDS.dit). The lab's
   `backup_svc` is a dead end in this model; a real assessment
   would add that edge.
6. **No DCSync, delegation, GPO abuse, ADCS (certificate) abuse,
   shadow credentials, or LAPS.** The edge-kind catalogue is a
   starter set, not the BloodHound catalogue.
7. **Costs are judgements.** The min-cut is exact given the costs;
   the costs themselves are estimates.
8. **Node-removal fixes are partial.** The shared-cost ILP has
   `disable:<principal>` actions, but the edge-cost min-cut still
   removes edges only; a full node-splitting formulation is v0.4.
9. **Fix dependencies are not modelled.** "You must do A before B
   works" is out of scope for both optimisers.
10. **Synthetic data only.** No real AD, no real cloud account, no
    real scanner output has been tested. The parsers handle the
    SharpHound shape as documented, but real collections have
    quirks (missing fields, huge files, odd SIDs) that v0.2 has not
    met.
11. **No performance data at scale.** The connection metric is
    polynomial, but O(E) max-flows and the ILP iteration count are
    unmeasured on large graphs.
12. **K8s/CI-CD data is hand-written JSON.** No real cluster or
    workflow has been ingested; the schema is the prototype's own,
    not a collector's output.
13. **No persistence, no scheduling, no ticketing.** The output is
    a terminal report and a JSON file. Jira/ServiceNow integration
    is a product feature, not a prototype feature.
14. **The reachability estimate is not the truth.** The Monte Carlo
    estimate carries a 99% CI, not a guarantee — on any single run
    the exact value can sit outside the interval (about 1% of runs
    by construction). The exact value is only computed when the
    graph has at most 24 probabilistic edges; on a real graph the
    output is estimate + CI + bounds, and the CI width target
    (0.02) costs up to 100,000 samples per crown jewel. The bounds
    are rigorous but can be loose (lab-01's bounds are [1, 1]
    because a deterministic path exists; on a graph with only weak
    parallel routes the interval can be wide).

## 8. Roadmap to a credible v1 (Black Hat Arsenal bar)

Arsenal reviewers (and the researchers whose work this builds on)
look for: a real problem, a working tool, reproducible evidence, and
no fake claims. The gap from v0.3 to that bar:

- [x] Connection-based metric replacing path counting (v0.2).
- [x] Probabilistic, time-aware scoring (v0.2).
- [x] K8s + CI/CD edge pack (v0.2).
- [x] Measured reachability: estimate + 99% CI + bounds + exact
      on small graphs (v0.3; 99% since v0.4).
- [x] ILP greedy-fallback gap measured via packing lower bound (v0.4).
- [x] Complete --help tree, --version, HTML report, installation docs (v0.4).
- [x] Performance measured at 10,000 nodes (v0.4; v0.5: full choke
      ranking 17.8s measured, connection score 0.134s).
- [x] One tool, seven commands, `apo` installable via `pip install .`
      (v0.5); `aggressive` runs everything (v0.5).
- [x] Every command writes HTML + PDF and serves it on localhost
      (v0.5); glossary in help and reports (v0.5); CVSS removed from
      all report output (v0.5).
- [x] Demo video of all seven commands (v0.5, 77s, 1280x720).
- [x] Public ground-truth benchmark seed, 3 labs (v0.2).
- [x] Shared-cost fixes via ILP with disclosed bounds (v0.2).
- [ ] Real GOAD lab run with published numbers (paths found, fix
      cost, runtime) — not just the synthetic mini-labs.
- [ ] Side-by-side with BloodHound on the same lab (shortest path
      vs connection score vs fix set), with the comparison automated.
- [ ] Full BloodHound edge catalogue (DCSync, delegation,
      WriteDACL/GPO abuse, ADCS ESC1-8, shadow credentials,
      ReadLAPSPassword, AddKeyCredentialLink).
- [ ] Node-removal fixes via node splitting; fix dependencies.
- [ ] Performance numbers on 10k-node / 100k-edge graphs.
- [ ] A methodology write-up ("Stop patching by CVSS, start
      cutting choke points") with the lab data attached.
- [ ] A live demo video of the GOAD run.
- [ ] Threat model and safety docs: read-only collectors only,
      explicit scope, no scanning of targets you do not own.
