#!/usr/bin/env python3
"""Benchmark the optimiser at ~10,000 nodes (v0.5 performance work).

Generates the synthetic estate, times each core step, and writes
output/perf-10k.json. Every step has a wall-clock timeout: a step
that does not finish in time is reported as "did not complete in
N seconds" — never faked, never projected. The choke ranking is
measured for real (the full run over all edges); the v0.4 harness
projected it from a 5-edge sample, and v0.5 replaced the projection
with a measurement.

Usage:
    python3 scripts/bench_large.py [--timeout SECONDS]

Default timeout per step: 900s.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apo.perf import generate_large_graph, measure_large_graph  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=900.0,
                        help="Seconds allowed per step (default 900)")
    args = parser.parse_args()

    print("Generating the ~10,000-node estate ...")
    t0 = time.monotonic()
    bundle = generate_large_graph()
    print(f"  generated in {time.monotonic() - t0:.1f}s: "
          f"{bundle['stats']['nodes']} nodes, "
          f"{bundle['stats']['edges']} edges "
          f"({bundle['stats']['traversable_edges']} traversable)")

    # Per-step timeouts live inside measure_large_graph (see
    # apo/perf.py): a slow step is reported as "did not complete",
    # never faked, and the other steps still run.
    t0 = time.monotonic()
    result = measure_large_graph(bundle, step_timeout=args.timeout)
    secs = time.monotonic() - t0

    print(f"\nHarness finished in {secs:.1f}s")
    for name, step in result["steps"].items():
        print(f"  {name}: {json.dumps(step)}")
    out_path = Path(__file__).resolve().parent.parent / "output" / "perf-10k.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        from apo.cli import VERSION
        json.dump({"tool": "attack-path-optimiser", "version": VERSION,
                   "timeout_seconds": args.timeout,
                   "harness_seconds": round(secs, 1), **result}, f, indent=2)
    print(f"\nWrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
