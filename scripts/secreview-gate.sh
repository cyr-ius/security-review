#!/usr/bin/env bash
# Git pre-push hook (scripts/install-hooks.sh), run by Git itself and not by prek: prek stashes the
# uncommitted changes while a hook runs and fails when a file changes meanwhile, but this gate
# takes minutes and other sessions work in the same directory. Everything is judged in frozen
# worktrees of the pushed commits. Run by hand, without argument, it judges HEAD against HEAD^.
set -euo pipefail

# Same variable as prek and pre-commit: SKIP=secreview-gate git push
if [[ ",${SKIP:-}," == *",secreview-gate,"* ]]; then
  echo "SKIP=secreview-gate: the diff-aware gate is skipped." >&2
  exit 0
fi

# Git gives "<local ref> <local commit> <remote ref> <remote commit>" on stdin, one line per
# pushed ref: read them all first, the commands below must not consume them.
pushed=()
if [[ $# -gt 0 ]]; then
  mapfile -t pushed
fi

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

# A hook may export GIT_DIR and GIT_WORK_TREE: git commands run in a scanned worktree would
# then read the repository's working tree (and its changes) instead.
cd "$repo_root"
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

# Commit of a ref or SHA, empty when this clone does not have it (or for the zeros of Git).
commit_of() {
  git rev-parse --verify --quiet --end-of-options "$1^{commit}" || true
}

# Scan a commit in a detached worktree of its own: a clean checkout of exactly that commit, so
# that the scan is marked exact (never the current working tree under two different SHAs).
# The hooks of the repository (post-checkout...) are not run for these throwaway checkouts.
scan_commit() {
  local branch="$1" commit="$2" tree_dir="$3" scan scan_status excludes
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
}

# judge <branch> <head commit> <commit the remote already has, or empty>: every pushed commit is
# New Code, not only the last one.
judge() {
  local branch="$1" head_commit="$2" remote_commit="$3" base_commit="" new_commits trees
  if [[ -n "$remote_commit" ]]; then
    # After a force push, the remote commit is no ancestor: compare with the common ancestor.
    base_commit="$(git merge-base "$remote_commit" "$head_commit" || true)"
  fi
  if [[ -z "$base_commit" ]]; then
    # New branch: the parent of its first commit that no remote branch has. All the remotes
    # count: a push to a URL has no remote name.
    new_commits="$(git rev-list --topo-order --reverse "$head_commit" --not --remotes)"
    if [[ -z "$new_commits" ]]; then
      base_commit="$head_commit"
    else
      base_commit="$(commit_of "${new_commits%%$'\n'*}^")"
    fi
  fi
  if [[ -z "$base_commit" ]]; then
    base_commit="$(commit_of "$head_commit^")"
  fi
  if [[ -z "$base_commit" ]]; then
    echo "The diff-aware gate requires a previous commit." >&2
    exit 2
  fi
  if [[ "$base_commit" == "$head_commit" ]]; then
    echo "No new commit to judge on $branch: the diff-aware gate is skipped." >&2
    return
  fi
  trees="$(mktemp -d "$tmp_dir/XXXXXX")"
  scan_commit "$branch" "$base_commit" "$trees/base"
  scan_commit "$branch" "$head_commit" "$trees/head"
  # Run from the frozen checkout: the gate judges the HEAD of its directory, and the one of the
  # repository moves when someone commits during the scans.
  # Without --project, security-review-ci names the project after the origin remote.
  (cd "$trees/head" && security-review-ci gate \
    --new-only --diff-aware --branch-mode --branch "$branch" --base-commit "$base_commit")
}

if [[ $# -eq 0 ]]; then
  branch="$(git branch --show-current)"
  if [[ -z "$branch" ]]; then
    echo "The diff-aware gate requires a current Git branch." >&2
    exit 2
  fi
  judge "$branch" "$(git rev-parse HEAD)" "$(commit_of HEAD^)"
fi

for line in "${pushed[@]}"; do
  read -r _ local_oid remote_ref remote_oid <<<"$line"
  # Only branches are judged: not a tag, nor a deleted branch (Git gives zeros).
  if [[ "$remote_ref" != refs/heads/* || "$local_oid" =~ ^0+$ ]]; then
    continue
  fi
  judge "${remote_ref#refs/heads/}" "$local_oid" "$(commit_of "$remote_oid")"
done
