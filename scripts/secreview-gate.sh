#!/usr/bin/env bash
set -euo pipefail

echo "Running the diff-aware gate for Security Review CI..."

# Git clients (VS Code...) do not export the repository .env: read only the two
# keys we need from it, without sourcing the file (it is never executed).
repo_root="$(git rev-parse --show-toplevel)"
# Pushed from a linked worktree, .env and .venv stay in the main working tree: the parent of
# the common git directory.
main_root="$(cd "$(git rev-parse --git-common-dir)/.." && pwd -P)"
env_file="$repo_root/.env"
if [[ ! -f "$env_file" && -f "$main_root/.env" ]]; then
  env_file="$main_root/.env"
fi
for key in SECREVIEW_CONTROLLER_URL SECREVIEW_CI_TOKEN; do
  if [[ -z "${!key:-}" && -f "$env_file" ]]; then
    value="$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}=" "$env_file" | tail -n 1 | cut -d= -f2-)" || true
    value="${value%$'\r'}"
    value="${value#\"}"; value="${value%\"}"
    value="${value#\'}"; value="${value%\'}"
    if [[ -n "$value" ]]; then
      export "$key=$value"
    fi
  fi
done

# Prefer the project virtualenv: a Git client's PATH rarely contains it.
for root in "$repo_root" "$main_root"; do
  if [[ -x "$root/.venv/bin/security-review-ci" ]]; then
    PATH="$root/.venv/bin:$PATH"
    break
  fi
done
if ! command -v security-review-ci >/dev/null 2>&1; then
  echo "security-review-ci is not installed (uv sync, or pip install security-review-ci)." >&2
  exit 2
fi

: "${SECREVIEW_CONTROLLER_URL:?SECREVIEW_CONTROLLER_URL must be defined}"
: "${SECREVIEW_CI_TOKEN:?SECREVIEW_CI_TOKEN must be defined}"

branch="$(git branch --show-current)"
if [[ -z "$branch" ]]; then
  echo "The diff-aware gate requires a current Git branch." >&2
  exit 2
fi

head_commit="$(git rev-parse HEAD)"

# In a pre-push hook, prek (like pre-commit) reads the refs Git gives on stdin and exports the
# pushed range: PRE_COMMIT_FROM_REF is what the remote already has (or the parent of the first
# new commit of a new branch), PRE_COMMIT_TO_REF the pushed commit. Every pushed commit is New
# Code, not only the last one. Outside a hook, the previous commit is the baseline.
to_ref="${PRE_COMMIT_TO_REF:-}"
from_ref="${PRE_COMMIT_FROM_REF:-}"
if [[ -n "$to_ref" ]]; then
  to_commit="$(git rev-parse --verify --quiet --end-of-options "$to_ref^{commit}" || true)"
  if [[ "$to_commit" != "$head_commit" ]]; then
    echo "The pushed commit is not the checked-out HEAD: the diff-aware gate is skipped." >&2
    exit 0
  fi
fi
base_commit=""
if [[ -n "$from_ref" ]] && from_commit="$(git rev-parse --verify --quiet --end-of-options "$from_ref^{commit}")"; then
  # After a force push, the remote commit is no ancestor: compare with the common ancestor.
  base_commit="$(git merge-base "$from_commit" "$head_commit" || true)"
fi
if [[ -z "$base_commit" ]]; then
  if ! base_commit="$(git rev-parse --verify --quiet HEAD^)"; then
    echo "The diff-aware gate requires a previous commit." >&2
    exit 2
  fi
fi
if [[ "$base_commit" == "$head_commit" ]]; then
  echo "No new commit to judge: the diff-aware gate is skipped." >&2
  exit 0
fi
# A hook may export GIT_DIR and GIT_WORK_TREE: git commands run in a scanned worktree would
# then read the repository's working tree (and its changes) instead.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
tmp_dir="$(mktemp -d)"
worktrees=()
cleanup() {
  local tree
  for tree in "${worktrees[@]}"; do
    git worktree remove --force "$tree" >/dev/null 2>&1 || true
  done
  git worktree prune >/dev/null 2>&1 || true
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

# Scan each commit in a detached worktree of its own: a clean checkout of exactly that commit,
# so that the scan is marked exact (never the current working tree under two different SHAs).
# The hooks of the repository (post-checkout...) are not run for these throwaway checkouts.
for commit in "$base_commit" "$head_commit"; do
  tree_dir="$tmp_dir/${commit:0:12}"
  git -c core.hooksPath=/dev/null worktree add --quiet --detach "$tree_dir" "$commit"
  worktrees+=("$tree_dir")
  # The gate compares the dependency snapshots of both commits too: save both scans.
  for scan in scan-codebase scan-deps; do
    excludes=(--exclude tests/)
    if [[ "$scan" == scan-codebase ]]; then
      excludes+=(--exclude src/security_review/rules/opengrep/
        --exclude src/security_review/rules/default_rules.toml)
    fi
    scan_status=0
    security-review-ci "$scan" "$tree_dir" \
      --branch "$branch" --commit "$commit" --save --skip-if-saved \
      "${excludes[@]}" || scan_status=$?
    if [[ "$scan_status" -eq 1 ]]; then
      echo "$scan found blocking findings; continuing so the diff-aware gate can classify them." >&2
    elif [[ "$scan_status" -ne 0 ]]; then
      echo "$scan of commit $commit failed with exit code $scan_status." >&2
      exit "$scan_status"
    fi
  done
done

# Without --project, security-review-ci names the project after the origin remote.
security-review-ci gate \
  --new-only --diff-aware --branch-mode --base-commit "$base_commit"
