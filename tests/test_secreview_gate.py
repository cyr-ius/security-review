"""Pre-push gate (scripts/secreview-gate.sh), run by a real git push to a local remote."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts/secreview-gate.sh"

# Stands for security-review-ci: someone commits during the first scan, then the gate notes the
# commit of its directory, which is the one the real client judges.
FAKE_CLIENT = """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" != gate ]]; then
  if [[ ! -e "$TEST_REPO/late.txt" ]]; then
    cd "$TEST_REPO"
    echo edited >>a.txt
    echo late >late.txt
    git add late.txt
    git commit --quiet -m late -- late.txt
  fi
  exit 0
fi
echo "$(git rev-parse HEAD) $*" >>"$TEST_REPO/../judged"
exit "$GATE_EXIT"
"""


@pytest.mark.parametrize("gate_exit", [0, 1])
def test_push_judges_the_pushed_commit_while_the_branch_moves(tmp_path, monkeypatch, gate_exit):
    repo = tmp_path / "repo"
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    monkeypatch.delenv("SKIP", raising=False)
    for name, value in {
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "SECREVIEW_CONTROLLER_URL": "https://controller.example.invalid",
        "SECREVIEW_CI_TOKEN": "fake",
        "TEST_REPO": str(repo),
        "GATE_EXIT": str(gate_exit),
    }.items():
        monkeypatch.setenv(name, value)

    def git(*args: str, cwd: Path = repo, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=cwd, check=check, capture_output=True, text=True)

    def commit(name: str) -> str:
        (repo / name).write_text("content\n")
        git("add", name)
        git("commit", "--quiet", "-m", name)
        return git("rev-parse", "HEAD").stdout.strip()

    git("init", "--quiet", "--bare", "remote.git", cwd=tmp_path)
    git("init", "--quiet", "--initial-branch=dev", "repo", cwd=tmp_path)
    git("remote", "add", "origin", "../remote.git")
    (repo / "scripts").mkdir()
    shutil.copy(SCRIPT, repo / "scripts/secreview-gate.sh")
    client = repo / ".venv/bin/security-review-ci"
    client.parent.mkdir(parents=True)
    client.write_text(FAKE_CLIENT)
    client.chmod(0o755)
    base = commit("a.txt")
    git("push", "--quiet", "origin", "dev")
    hook = repo / ".git/hooks/pre-push"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text('#!/bin/sh\nexec scripts/secreview-gate.sh "$@"\n')
    hook.chmod(0o755)
    commit("b.txt")
    pushed = commit("c.txt")
    # The checked-out HEAD is not the pushed commit from the start: it is judged all the same
    commit("d.txt")

    result = git("push", "origin", f"{pushed}:refs/heads/dev", check=False)

    judged = (tmp_path / "judged").read_text().splitlines()
    assert len(judged) == 1, result.stderr
    assert judged[0].startswith(f"{pushed} gate ")
    assert judged[0].endswith(f"--branch dev --base-commit {base}")
    remote = git("rev-parse", "dev", cwd=tmp_path / "remote.git").stdout.strip()
    assert (result.returncode == 0, remote) == ((True, pushed) if gate_exit == 0 else (False, base))
    # The work of the other sessions is left alone, and the temporary worktrees are removed
    assert (repo / "a.txt").read_text() == "content\nedited\n"
    assert len(git("worktree", "list").stdout.splitlines()) == 1
