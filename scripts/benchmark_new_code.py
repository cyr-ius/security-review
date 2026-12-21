#!/usr/bin/env python3
"""Reproducible microbenchmarks for New Code snapshot optimizations.

Run with:
    uv run python scripts/benchmark_new_code.py

The SQLite section is a controlled query-shape benchmark, not a substitute for
measuring the production database engine and its real workload.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import time
from collections.abc import Callable
from typing import Any

from security_review.reports.new_code import (
    ChangedRange,
    FindingSnapshot,
    classify_finding,
    classify_findings,
)


def measure(operation: Callable[[], Any], iterations: int) -> dict[str, float]:
    """Return median and minimum wall-clock duration in milliseconds."""
    samples: list[float] = []
    operation()  # Warm up caches and interpreter paths.
    for _ in range(iterations):
        started = time.perf_counter()
        operation()
        samples.append((time.perf_counter() - started) * 1000)
    return {
        "median_ms": round(statistics.median(samples), 3),
        "min_ms": round(min(samples), 3),
    }


def benchmark_classification(base_count: int, head_count: int, iterations: int) -> dict[str, Any]:
    """Compare the public single-finding API with the indexed batch API."""
    base = [FindingSnapshot(f"fingerprint-{index}") for index in range(base_count)]
    head = [
        FindingSnapshot(f"fingerprint-{index % base_count}")
        if index % 2 == 0
        else FindingSnapshot(f"new-{index}")
        for index in range(head_count)
    ]
    ranges = [ChangedRange("src/service.py", 10, 20)]

    def individual() -> list[Any]:
        return [classify_finding(item, base, ranges) for item in head]

    def batch() -> list[Any]:
        return classify_findings(head, base, ranges)

    individual_result = individual()
    batch_result = batch()
    if individual_result != batch_result:
        raise RuntimeError("Single and batch classifiers returned different results")

    individual_timing = measure(individual, iterations)
    batch_timing = measure(batch, iterations)
    return {
        "base_findings": base_count,
        "head_findings": head_count,
        "single_finding_api": individual_timing,
        "batch_api": batch_timing,
        "speedup": round(
            individual_timing["median_ms"] / batch_timing["median_ms"], 2
        )
        if batch_timing["median_ms"]
        else None,
        "equivalent_results": True,
    }


def benchmark_snapshot_lookup(report_count: int, iterations: int) -> dict[str, Any]:
    """Measure the exact snapshot lookup with and without its composite index."""
    connection = sqlite3.connect(":memory:")
    connection.execute(
        """
        CREATE TABLE security_report (
            id INTEGER PRIMARY KEY,
            project TEXT NOT NULL,
            branch TEXT,
            commit_sha TEXT,
            review_type TEXT,
            created_at INTEGER NOT NULL
        )
        """
    )
    rows = []
    target = ("target-project", "feature/auth", "a" * 40, "scan_codebase")
    for index in range(report_count):
        if index % 100 == 0:
            project, branch, commit_sha, review_type = target
        else:
            project = f"project-{index % 250}"
            branch = f"branch-{index % 40}"
            commit_sha = f"{index:040x}"
            review_type = "review" if index % 3 else "scan_codebase"
        rows.append((project, branch, commit_sha, review_type, index))
    connection.executemany(
        """
        INSERT INTO security_report
            (project, branch, commit_sha, review_type, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        rows,
    )
    query = """
        SELECT id FROM security_report
        WHERE project = ? AND branch = ? AND commit_sha = ? AND review_type = ?
        ORDER BY created_at DESC
        LIMIT 1
    """

    def lookup() -> int | None:
        row = connection.execute(query, target).fetchone()
        return row[0] if row else None

    without_index_result = lookup()
    without_index = measure(lookup, iterations)
    connection.execute(
        """
        CREATE INDEX ix_securityreport_snapshot_lookup
        ON security_report (project, branch, commit_sha, review_type, created_at)
        """
    )
    with_index_result = lookup()
    with_index = measure(lookup, iterations)
    plan = connection.execute("EXPLAIN QUERY PLAN " + query, target).fetchall()
    connection.close()

    if without_index_result != with_index_result:
        raise RuntimeError("Snapshot lookup returned different rows with and without index")
    return {
        "rows": report_count,
        "lookup": {
            "project": target[0],
            "branch": target[1],
            "commit_sha": target[2],
            "review_type": target[3],
        },
        "without_composite_index": without_index,
        "with_composite_index": with_index,
        "speedup": round(
            without_index["median_ms"] / with_index["median_ms"], 2
        )
        if with_index["median_ms"]
        else None,
        "equivalent_result": True,
        "indexed_query_plan": [str(row[-1]) for row in plan],
        "database": "SQLite in-memory (synthetic data)",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-findings", type=int, default=10_000)
    parser.add_argument("--head-findings", type=int, default=2_000)
    parser.add_argument("--reports", type=int, default=50_000)
    parser.add_argument("--iterations", type=int, default=7)
    args = parser.parse_args()
    if min(args.base_findings, args.head_findings, args.reports, args.iterations) < 1:
        parser.error("all benchmark sizes and iterations must be positive")

    result = {
        "classification": benchmark_classification(
            args.base_findings, args.head_findings, args.iterations
        ),
        "snapshot_lookup": benchmark_snapshot_lookup(args.reports, args.iterations),
        "configuration": vars(args),
        "notes": [
            "Synthetic microbenchmark; timings depend on hardware and interpreter.",
            "SQLite lookup results do not predict PostgreSQL production performance.",
            "Run on an otherwise idle machine and compare repeated runs.",
        ],
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
