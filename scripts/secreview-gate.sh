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

if ! git rev-parse --verify HEAD^ >/dev/null 2>&1; then
  echo "The diff-aware gate requires a previous commit." >&2
  exit 2
fi

base_commit="$(git rev-parse HEAD^)"
head_commit="$(git rev-parse HEAD)"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

# Scan the exact commit trees, not the current working tree under two different SHAs.
for commit in "$base_commit" "$head_commit"; do
  tree_dir="$tmp_dir/${commit:0:12}"
  mkdir -p "$tree_dir"
  git archive "$commit" | tar -x -C "$tree_dir"
  scan_status=0
  if security-review-ci scan-codebase "$tree_dir" --no-git --project "$project" \
    --branch "$branch" --commit "$commit" --save \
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
  --new-only --diff-aware --branch-mode
