#!/usr/bin/env bash
echo "Running the diff-aware gate for Security Review CI..."
set -euo pipefail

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
  security-review-ci scan-codebase "$tree_dir" --no-git --project "$project" \
    --branch "$branch" --commit "$commit" --save
done

security-review-ci gate --project "$project" \
  --new-only --diff-aware --branch-mode
