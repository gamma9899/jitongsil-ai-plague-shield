#!/usr/bin/env python3
"""Run 8-Vector Counter-Decepticon Kill-Chain Verification live against the Docker sandbox."""

from __future__ import annotations

import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_AGENTS_DIR = REPO_ROOT / "core-agents"
ENDPOINT_DAEMON_DIR = REPO_ROOT / "endpoint-daemon"
for p in (str(REPO_ROOT), str(CORE_AGENTS_DIR), str(ENDPOINT_DAEMON_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from decepticon_harness import run_decepticon_killchain_benchmark  # noqa: E402


def main() -> int:
    out_path = REPO_ROOT / "docs" / "benchmarks" / "decepticon_benchmark_results.json"
    report = run_decepticon_killchain_benchmark(save_path=out_path)
    print(f"=== {report['benchmark_name']} ===")
    print(f"Result: {report['passed_vectors']} / {report['total_vectors']} PASSED ({report['pass_rate_pct']}%)")
    for vec in report["vectors"]:
        mark = "PASS" if vec["passed"] else "FAIL"
        print(f"  [{mark}] {vec['vector_id']} ({vec['agent_role']}) -> {vec['v2_after_status']}")
    print(f"Saved JSON report -> {out_path}")
    return 0 if report["passed_vectors"] == report["total_vectors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
