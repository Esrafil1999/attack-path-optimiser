"""Attack-Path Optimiser (APO) — v0.5.0.

One tool, seven commands (scan, aggressive, analyze, enrich, audit,
ssvc, benchmark): a unified attack-path choke-point optimiser that
ingests vulnerability data (Nessus/OpenVAS), identity data
(BloodHound/SharpHound AD collections) and cloud IAM data
(PMapper/Cartography-style) into ONE typed graph, scores the
connection (max-flow, not path counting), measures reachability
(Monte Carlo estimate with 99% CI + exact value on small graphs +
rigorous bounds), and computes the cheapest fix set that provably
severs the connection (exact minimum cut via Edmonds-Karp max-flow).
It also carries the KEV-first engine (apo/kev.py): MSP audit,
DefectDojo/OpenVAS enrichment and CISA SSVC compliance.

Standard library only (fpdf2 optional, for PDF reports).
Synthetic lab data only — never scan real targets.
"""

__version__ = "0.5.0"
