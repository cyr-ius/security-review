# New Code classification

This page defines the next evolution of pull-request analysis. It distinguishes the behavior
already implemented from the diff-aware classification planned for a later implementation.

## Current behavior

A whole-codebase scan reads every eligible file sent by `security-review-ci scan-codebase`.
The Controller runs the built-in scanner and, when enabled, OpenGrep. OpenGrep can perform
intra-file and inter-file taint analysis; the latter needs the repository context and must not be
replaced by scanning only changed files.

The current `security-review-ci gate --new-only` is a **finding-baseline comparison**, not a
line-level New Code analysis:

- findings on the pull-request branch are compared with findings already reported on the target
  branch or in unbranched reports;
- comparison uses the finding fingerprint, which intentionally ignores line numbers;
- a finding absent from the target baseline is new, even if its source line is outside the diff;
- a finding already known on the target is existing, even if the PR changes code relevant to its
  exploitability.

This is useful for preventing old, already-known findings from blocking every pull request. It
does not prove that a PR introduced a vulnerability, and it cannot identify a changed source or
intermediate step in a taint path when the sink itself is unchanged.

## Target behavior

Keep **analysis scope** separate from **gate scope**:

1. Analyze the complete repository snapshot at the pull-request head.
2. Preserve engine evidence, including taint paths when the engine exposes them.
3. Compute the Git change set against an explicit base commit.
4. Classify findings independently of the SAST engines.
5. Apply the project's policy to the selected classification without deleting or hiding
   existing findings from the overall project view.

The full-project scan remains the correctness reference. A changed-files-only scan must never be
used as a substitute for whole-program analysis when inter-file data flow is required.

## Classification model

The classifier should return an explicit result and a reason, not just a boolean:

| Classification | Meaning | Gate behavior |
|---|---|---|
| `new` | Evidence shows that the PR introduced the finding or changed a relevant part of its exploit path | Count in the New Code gate |
| `existing` | The same issue is present in the base snapshot and the PR did not change evidence relevant to it | Do not count in the New Code gate |
| `indeterminate` | Evidence is insufficient to establish either conclusion (missing baseline, incomplete scan, unsupported path data, etc.) | Never silently treat as existing |

The initial implementation should retain the existing fingerprint baseline as a compatibility
fallback. It must expose which classification method was used. A future strict mode may make
`indeterminate` fail the gate; until then, it must be visible in the gate result and logs so that
a missing baseline or incomplete analysis cannot be mistaken for a clean result.

### Evidence to retain

A normalized finding should retain, where available:

- engine and engine version, rule ID and ruleset identity;
- stable finding fingerprint and current source location;
- source and sink locations for taint findings;
- ordered intermediate call sites or propagation steps;
- sanitizer or validation steps when the engine reports them;
- completeness information (for example, whether inter-file analysis hit a depth or time limit).

Do not invent a propagation path when an engine only returns a sink match. Engine-specific
evidence must be optional and versioned; engines without path support continue to produce ordinary
findings.

### What makes a finding new?

A finding is new when its identity is absent from the base snapshot, or when comparison of the
base and head evidence establishes that a relevant part of its exploit path was introduced or
changed by the PR.

Examples:

| Change | Expected result |
|---|---|
| A new vulnerable sink is added | New |
| An existing source is newly connected to an existing sink | New, if the engine provides sufficient path evidence |
| A relevant intermediate function is changed so untrusted data reaches the sink | New, if the path evidence establishes the change |
| An unrelated line in the same file changes | Existing |
| The finding's line number moves but its identity and path do not change | Existing |
| The base scan is missing or incomplete | Indeterminate, not automatically existing |

A changed file alone is not enough to classify every finding in that file as new. Likewise, a
changed sink line is not the only possible signal: a taint path can become exploitable because
its source or an intermediate step changed.

## Implementation sequence

### 1. Audit and contracts

- Keep the existing whole-project scan and fingerprint-based gate behavior intact.
- Document the exact evidence currently returned by each engine.
- Define a versioned, engine-neutral representation for optional taint-path evidence.
- Define explicit behavior for missing baselines and incomplete scans.

### 2. Analysis and classification separation

- Keep Git diff and commit resolution in the CI client or a dedicated Git-aware component.
- Keep SAST engines unaware of branches and pull-request policy.
- Add a classifier service that consumes normalized findings, base/head evidence and changed
  ranges.
- Keep classification output separate from finding identity and triage status.

### 3. Diff-aware classification

- Compute a merge base and changed ranges using Git history available in CI.
- Compare base and head scan snapshots, not only the current finding list.
- Classify a finding as new when its identity is new or a relevant evidence path step changed.
- Preserve the existing fingerprint-based mode for older reports and engines without path data.
- Add classification method, reason and confidence/completeness metadata to gate results.

### 4. Validation

Build deterministic fixture repositories and test at least:

- old finding unchanged;
- new vulnerable code in an added file;
- unrelated edit in a file containing an old finding;
- new source connected to an old sink;
- changed intermediate function in a taint path;
- line movement and file rename;
- missing base report, shallow Git history and incomplete engine scan;
- inter-file depth or timeout limit.

The classifier must not label a finding `existing` merely because its fingerprint appears in an
old report when the PR has changed relevant path evidence.

### 5. Performance, after correctness

Only after the full-analysis and classification tests pass:

- cache engine results by commit, engine version and ruleset digest;
- invalidate results using an explicit dependency graph;
- recompute affected analysis units when the engine supports it;
- periodically compare incremental results with a clean full scan.

An edit to a shared function may invalidate callers in other files. Cache invalidation must follow
the dependency graph, not just the list of changed files. Full-project analysis remains the
fallback whenever cache validity cannot be established.

## Compatibility and rollout

- Do not change the meaning of existing fingerprints or triage decisions.
- Do not change the current `--new-only` behavior until the diff-aware classifier has equivalent
  or stronger test coverage.
- Introduce the new mode behind an explicit option or feature flag.
- Keep overall findings available to dashboards, reports, SARIF and project posture.
- Record the base commit, head commit, engine versions, ruleset identity and analysis completeness
  for every diff-aware gate evaluation.

The key invariant is: **analyze the whole program for context; classify the change separately;
gate only on findings that the change introduces.**
