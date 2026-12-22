#!/usr/bin/env bash
set -euo pipefail

echo "Running the diff-aware gate for Security Review CI..."

# Git clients (VS Code...) do not export the repository .env: read only the two
# keys we need from it, without sourcing the file (it is never executed).
repo_root="$(git rev-parse --show-toplevel)"
env_file="$repo_root/.env"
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
if [[ -x "$repo_root/.venv/bin/security-review-ci" ]]; then
  PATH="$repo_root/.venv/bin:$PATH"
fi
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

remote_url="$(git remote get-url origin)"
project="${remote_url##*/}"
project="${project%.git}"
if [[ -z "$project" ]]; then
  echo "Impossible to deduce the project from the Git origin remote." >&2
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
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

# Scan the exact commit trees, not the current working tree under two different SHAs.
for commit in "$base_commit" "$head_commit"; do
  tree_dir="$tmp_dir/${commit:0:12}"
  mkdir -p "$tree_dir"
  git archive "$commit" | tar -x -C "$tree_dir"
  scan_status=0
  if security-review-ci scan-codebase "$tree_dir" --no-git --project "$project" \
    --branch "$branch" --commit "$commit" --save --skip-if-saved \
    --exclude tests/ --exclude src/security_review/rules/opengrep/ \
    --exclude src/security_review/rules/default_rules.toml; then
    :
  else
    scan_status=$?
  fi
  if [[ "$scan_status" -eq 1 ]]; then
    echo "The scan found blocking findings; continuing so the diff-aware gate can classify them." >&2
  elif [[ "$scan_status" -ne 0 ]]; then
    echo "The scan of commit $commit failed with exit code $scan_status." >&2
    exit "$scan_status"
  fi
done

security-review-ci gate --project "$project" \
  --new-only --diff-aware --branch-mode --base-commit "$base_commit"
