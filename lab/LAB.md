# The lab: CORP.LOCAL (synthetic, GOAD-style)

A small fictional company used only to test this prototype. No real
organisation, no real people, no real systems. All data is invented.

> **v0.2 note.** The v0.1 lab is unchanged — it is now lab-01 of a
> three-lab benchmark (`python3 main.py benchmark`). The v0.2
> headline metric on this lab is the **connection score 2.5 → 0**
> (max-flow with probability capacities), not the path count; the
> 19 enumerated paths are kept only as the v0.1 baseline. The fix
> set is unchanged (cost 4, same 3 edges) — on this lab the v0.1
> min-cut was already right; what changed is the metric, the
> verification (flow, not enumeration), and the ranking
> (most-likely path first, not shortest). See `lab/ground-truth.json`
> and `ARCHITECTURE.md` §2 for the numbers. Lab-02 adds
> Kubernetes + CI/CD; lab-03 is the decoy that proves the shortest
> path can be the least likely one.
> **v0.4 note.** The estimator now reports a 99% CI (was 95% in
> v0.3): on this lab both crown jewels have exact reachability 1.0
> (a deterministic path exists), the Monte Carlo estimate is 1.0
> with 99% CI [0.9925, 1.0000] (N=64000), and the bounds are
> [1, 1]. The measured gap (proxy minus estimate) is 0.70 for
> Domain Admins and 0.00 for cloud-admin. The ILP greedy-fallback
> gap is now a measured number too: on this lab the greedy set
> costs 4 with a packing lower bound of 3 (33.3% reported — an
> upper bound, the bound is loose here). See `apo/reachability.py`,
> `apo/ilp.py`, and `ARCHITECTURE.md` (v0.4 preamble).

## The estate

**Domain:** `CORP.LOCAL` (functional level 2016), one domain
controller `DC01` (10.10.10.10).

| Host | IP | Role | Notable |
|---|---|---|---|
| DC01 | 10.10.10.10 | Domain controller | — |
| SRV01 | 10.10.10.11 | File + SQL Server | Runs SQL as `svc_sql`; file share holds an AWS key |
| WS01 | 10.10.10.12 | Sales workstation | SMBv1 enabled, unpatched (EternalBlue) |
| WS02 | 10.10.10.13 | Helpdesk workstation | — |
| WEB01 | 10.10.10.14 | Public web server (IIS + Java, port 8080) | Log4Shell; runs on EC2 with instance profile `dev-backup` |

**People:**

| User | Role | Notable |
|---|---|---|
| j.doe | Sales rep | Phished — the attacker's starting credential |
| m.lee | Helpdesk technician | Member of Helpdesk; has a session on WS01 |
| a.smith | Senior sysadmin | Member of Domain Admins *and* IT-Admins; session on SRV01 |
| svc_sql | SQL service account | Kerberoastable (SPN `MSSQLSvc/SRV01:1433`); member of Server Admins |
| backup_svc | Backup service account | Member of Backup Operators; session on SRV01 (a dead end in this model) |

**Groups:** Domain Admins (a.smith), IT-Admins (a.smith),
Helpdesk (m.lee), Server Admins (svc_sql), Backup Operators
(backup_svc), Domain Users (everyone).

**The three misconfigurations that matter:**

1. **Helpdesk has GenericAll on IT-Admins**, and IT-Admins is a
   local admin on every server and workstation.
2. **svc_sql is kerberoastable** and sits in Server Admins, which
   is a local admin on SRV01 — where a.smith (Domain Admin) has a
   session.
3. **WEB01 is an EC2 instance** whose instance profile is
   `dev-backup`, an IAM user that can assume `deploy-role`, which
   can assume `cloud-admin` — and can read the `corp-backups` S3
   bucket, which holds an NTDS.dit backup. A copy of the
   `dev-backup` AWS key also sits on a SRV01 file share.

## Crown jewels

- **Domain Admins** (AD crown jewel)
- **cloud-admin** (AWS break-glass admin role)

## Ground truth: the 6 paths the analyst designed

| # | Route | Steps |
|---|---|---|
| P1 | EternalBlue on WS01 → m.lee session → Helpdesk → IT-Admins → SRV01 → a.smith → Domain Admins | 7 |
| P2 | Phished j.doe → Kerberoast svc_sql → Server Admins → SRV01 → a.smith → Domain Admins | 6 |
| P3 | Log4Shell on WEB01 → instance profile dev-backup → deploy-role → cloud-admin | 4 |
| P4 | Log4Shell on WEB01 → dev-backup → S3 NTDS backup → DC01 → Domain Admins | 5 |
| P5 | EternalBlue → … → SRV01 → leaked AWS key → dev-backup → deploy-role → cloud-admin | 8 |
| P6 | Phished j.doe → GenericAll on m.lee → Helpdesk → IT-Admins → SRV01 → a.smith → Domain Admins | 7 |

## What the tool actually found: 19 paths

The 6 designed paths are all present — plus 13 the analyst missed.
Every one was checked by hand and is real in the lab model. The
missed ones come from two interactions the hand analysis never
traced:

- **IT-Admins is a local admin on WEB01.** So *any* path that
  reaches IT-Admins also reaches the cloud instance profile —
  no Log4Shell needed. (Paths 4, 5, 7, 8, 18, 19.)
- **a.smith is a member of IT-Admins.** So *any* path that reaches
  a.smith also reaches IT-Admins — and therefore WEB01.
  (Paths 7, 8.)
- **IT-Admins is a local admin on WS02**, where j.doe has a
  session — so a path can loop back through WS02 to Kerberoast
  svc_sql. (Paths 16, 17.)

The full list of 19 is pinned in `tests/test_lab.py`.

## The fix sets

- **Exact minimum cut (cost 4):** remove m.lee from Helpdesk (1),
  remove svc_sql from Server Admins (1), patch Log4Shell on WEB01
  (2). Verified: 0 paths remain.
- **Greedy baseline (cost 4):** ties the optimum on this lab.
- **BloodHound-only baseline (cost 1):** remove j.doe's GenericAll
  on m.lee. Leaves **14 of 19 paths** open.

## Known modelling gaps in this lab

- `backup_svc` (Backup Operators) is a dead end here. In real AD,
  Backup Operators can read the DC's disk and therefore NTDS.dit.
  A real assessment would add that edge; the prototype does not.
- Kerberoasting is modelled only from `j.doe` (the owned user).
  In reality any authenticated user can request a TGS.
- The GPO (`Workstation Policy`) has no dangerous ACE in this lab;
  it exists to prove the parser handles GPO objects.
- `WS02`'s session of `j.doe` and the `IT-Admins → WS02` admin
  right exist only to show the tool handles the resulting detour
  paths (16, 17) correctly.
