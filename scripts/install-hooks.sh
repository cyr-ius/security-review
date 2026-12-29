#!/usr/bin/env bash
# Installs the Git hooks of this clone (run it again at any time):
# - pre-commit: the linters and formatters of .pre-commit-config.yaml, run by prek;
# - pre-push: scripts/secreview-gate.sh, run by Git itself (see the reason in that script).
set -euo pipefail

# The hooks are shared by the linked worktrees: install them from the main working tree, else prek
# registers them for the current worktree only
cd "$(git rev-parse --git-common-dir)/.."
if git config --get core.hooksPath >/dev/null; then
  echo "install-hooks: core.hooksPath is set, Git would ignore the hooks of this clone." >&2
  exit 1
fi

prek install --overwrite
# Older clones: prek ran the gate too
prek uninstall --hook-type pre-push

# Each worktree runs its own version of the script
hook=".git/hooks/pre-push"
marker="# Installed by scripts/install-hooks.sh"
if [[ -e "$hook" ]] && ! grep -qF "$marker" "$hook"; then
  echo "install-hooks: $hook exists and is not ours: remove it first." >&2
  exit 1
fi
mkdir -p "$(dirname "$hook")"
printf '#!/bin/sh\n%s\nexec scripts/secreview-gate.sh "$@"\n' "$marker" >"$hook"
chmod +x "$hook"
echo "Installed the pre-push gate in $hook"
