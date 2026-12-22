"""Smoke tests for the standalone New Code benchmark harness."""

import importlib.util
from pathlib import Path

_BENCHMARK_PATH = Path(__file__).parents[1] / "scripts" / "benchmark_new_code.py"
_SPEC = importlib.util.spec_from_file_location("benchmark_new_code", _BENCHMARK_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_BENCHMARK = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_BENCHMARK)

benchmark_classification = _BENCHMARK.benchmark_classification
benchmark_snapshot_lookup = _BENCHMARK.benchmark_snapshot_lookup


def test_classification_benchmark_checks_equivalent_results():
    result = benchmark_classification(base_count=40, head_count=20, iterations=2)

    assert result["equivalent_results"] is True
    assert result["single_finding_api"]["median_ms"] >= 0
    assert result["batch_api"]["median_ms"] >= 0


def test_snapshot_lookup_benchmark_checks_equivalent_results_and_uses_index():
    result = benchmark_snapshot_lookup(report_count=500, iterations=2)

    assert result["equivalent_result"] is True
    assert result["with_composite_index"]["median_ms"] >= 0
    assert any("ix_securityreport_snapshot_lookup" in step for step in result["indexed_query_plan"])
