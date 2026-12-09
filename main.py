#!/usr/bin/env python3
"""Attack-Path Optimiser v0.5 — entry point (fallback).

Preferred install: `pip install .` from the project root, then the
command is `apo` (console entry point, see pyproject.toml). This
file keeps working without installing:

    python3 main.py --help                 # full help, every command
    python3 main.py --version              # apo 0.5.0
    python3 main.py scan --help            # full help for scan
    python3 main.py aggressive             # everything, one command
    python3 main.py analyze --ad samples/bloodhound \
        --cloud samples/cloud/aws-iam.json \
        --nessus samples/lab-nessus.csv --data data \
        --config lab/config.json
    python3 main.py benchmark

v0.5 (2026-12-10): one tool, seven commands — scan, aggressive,
analyze, enrich, audit, ssvc, benchmark. The three KEV-engine modes
(MSP audit, DefectDojo/OpenVAS enrichment, SSVC compliance) are
merged in from kev-prioritizer v0.3; there is no `report` command
(any more — every command writes its own HTML + PDF report and
serves it on localhost). CVSS is never shown and never decides a
priority. The 10,000-node choke ranking now runs for real (adjacency
index + flow-carrying-edge shortcut). See ARCHITECTURE.md and README.md.
"""

import sys

from apo.cli import main

if __name__ == "__main__":
    sys.exit(main())
