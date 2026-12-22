# New Code performance benchmarks

The benchmark script compares the optimized batch classifier with the public
single-finding API and measures the exact snapshot lookup query with and without
the composite index added for New Code snapshots.

## Run

From the repository root:

```bash
uv run python scripts/benchmark_new_code.py
```

Optional workload sizes:

```bash
uv run python scripts/benchmark_new_code.py \
  --base-findings 10000 \
  --head-findings 2000 \
  --reports 50000 \
  --iterations 7
```

The command prints JSON containing median and minimum timings, the batch speedup,
the lookup speedup, result-equivalence checks and the SQLite query plan.

## What is measured

- **Classification:** repeated calls to `classify_finding()` versus one
  `classify_findings()` call over the same base and head findings.
- **Snapshot lookup:** the exact equality predicates and descending
  `created_at` ordering used to select a snapshot, against a synthetic SQLite
  table, before and after creating
  `ix_securityreport_snapshot_lookup`.

The benchmark verifies that both implementations return equivalent results.
It does not set performance thresholds: wall-clock results vary with hardware,
Python version, database implementation and system load.

## Interpretation and limitations

The classifier benchmark measures the cost of building and reusing the
fingerprint index. The SQLite benchmark isolates the benefit of the composite
index for the query shape, but it is **not** a production database benchmark
and does not establish PostgreSQL performance. Index creation and write
overhead are not included in the lookup timings.

For a production assessment, run the script on an idle machine, keep the JSON
output with the commit SHA and Python version, and repeat the lookup benchmark
against a representative copy of the production database. Compare both query
latency and write/storage overhead before drawing conclusions.
