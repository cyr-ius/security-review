# Checks, reviews and releases

What runs before a change is merged, and how a version is published. CI runs every check again
(`lint.yml`, `tests.yml`, `docs.yml`, `docker.yml`, `codeql.yml`).

## Linters and formatters

```bash
uv run ruff check --fix . && uv run ruff format .           # Python
npm --prefix web exec --no -- prettier --check <files>      # web/src/, YAML and JSON
scripts/install-hooks.sh     # same checks before every commit (prek), and the gate before every push
```

The `prettier` hook formats the YAML and JSON files and the sources of `web/src/` with the
Prettier version locked by `web/package-lock.json` (the one of CI): run `npm ci` in `web/`
before the first commit. CI checks the same files (`lint.yml`, **web** job). `.prettierrc` sets
the width to 100 columns, like ruff; lock files are listed in `.prettierignore`.

### Pre-push hook

`scripts/install-hooks.sh` also installs a **pre-push** hook, `scripts/secreview-gate.sh`. For
each pushed branch, it:

1. Saves a `scan-codebase` and a `scan-deps` of the commit the remote already has, and of the
   pushed commit.
2. Runs the [diff-aware gate](../review/gate.md#diff-aware-new-code-gate) in branch mode with
   `--base-commit`: every pushed commit is New Code, not only the last one.

How the scans are made:

- Each commit is checked out in a temporary detached worktree (removed on exit), so that each scan
  is an [exact snapshot](../advanced/architecture/ci.md#exact-snapshots).
- They use the exclusions of
  [AGENTS.md](https://github.com/sec-review/security-review/blob/dev/AGENTS.md).
- `--skip-if-saved`: a commit already scanned exactly, with the same exclusions, is not scanned
  again.
- `SECREVIEW_CONTROLLER_URL` and a `ci` token in `SECREVIEW_CI_TOKEN` are read from `.env` (the one
  of the main working tree when pushed from a linked worktree).

The gate judges the
[dependencies](../advanced/architecture/ci.md#dependencies-in-the-new-code-gate) too, which needs
the `scan-deps` of both commits. Skip it once with `SKIP=secreview-gate git push`.

Git runs this hook itself, not prek: prek stashes the uncommitted changes while a hook runs, and
fails (undoing the edits made meanwhile) when a file changes. The gate takes minutes, but only
reads the frozen worktrees. You, or another agent, can keep editing and committing in the same
directory during a push; a commit made meanwhile is not part of the push.

In a clone made before this change, run `scripts/install-hooks.sh` once: it removes the pre-push
hook of prek. It stops without changing the hook when `core.hooksPath` is set or when another
pre-push hook exists.

### Checks by changed files

Run only the checks of the areas touched by the change (`git diff --stat`); CI runs them all
anyway.

| Changed files | Checks |
|---|---|
| Python (`src/**/*.py`, `tests/`, migrations), `default_rules.toml`, `pyproject.toml`, `uv.lock` | `uv run ruff check . && uv run ruff format --check .`, then `uv run pytest` |
| Angular (`web/`) | `npm --prefix web run build` and Prettier on the changed files; plus `uv run pytest tests/test_audit.py` when the catalog `web/src/app/core/i18n/messages/audit.ts` changes |
| Documentation (`docs/`, `mkdocs.yml`) | `uv run mkdocs build --strict` |
| Workflows, `docker-compose.yml`, YAML / JSON | Prettier on the changed files |

### In CI

| Workflow | What it does |
|---|---|
| `lint.yml` | ruff (**ruff** job); Prettier and the Angular build (**web** job) |
| `tests.yml` | pytest, PostgreSQL scan queue, `security-review-ci` client |
| `docs.yml` | Builds the documentation (**build** job) |
| `codeql.yml` | CodeQL analysis |

**`tests.yml`** runs pytest on Python 3.14 and 3.15 with `uv sync --locked` (run `uv lock` after a
change of dependencies), with the pinned OpenGrep release of `.devcontainer/install-opengrep.sh`
for the test of the [default OpenGrep rules](tests.md#default-opengrep-rules). It also tests the
scan queue on [PostgreSQL](tests.md#tests-on-postgresql) (**postgres** job) and builds the
`security-review-ci` client alone (**ci-client** job).

**`docs.yml`**: the **build** job runs on every pull request, because the protection of `master`
requires it. It builds the documentation (`mkdocs build --strict`) only when the pull request
changes `docs/`, `mkdocs.yml`, `examples/`, `pyproject.toml`, `scripts/mkdocs_hooks.py` or the
workflow; otherwise it passes at once. Do not filter it with `paths` in the trigger: a required
check that never runs blocks the pull request.

**`lint.yml` and `tests.yml`** run on pull requests only, not on a push to `dev`: the pull request
already checked the merge result. The `dev` → `master` pull request checks it again (the protection
of `master` requires an up-to-date branch), and `publish.yml` runs both before a release.

**`codeql.yml`** analyzes GitHub Actions, JavaScript / TypeScript and Python:

- on pushes to `dev` and `master` (the baselines pull requests are compared with), on pull requests
  into `dev`, and weekly;
- it is not a required check, so changes to `docs/`, `mkdocs.yml` or Markdown files alone skip it;
- its configuration, `.github/codeql/codeql-config.yml`, excludes `tests/opengrep_rules/`: the test
  cases of the default OpenGrep rules are deliberately vulnerable.

This workflow replaces the *default setup* of CodeQL, which must stay disabled in the repository
settings (**Settings → Code security**).

## Tests

The method, the conventions and the fixtures are in [Tests](tests.md).

## Security review

The project reviews itself with its own MCP server. When the `security-review` server is
connected, each change is reviewed before it is declared done or a pull request is opened:

1. Run the `security-review` prompt (or `dependency-review` for the dependencies), helped by
   `scan_code` and `get_review_checklist`.
2. Save one report with `save_security_report` (project `security-review-mcp`).
3. Fix the `critical` and `high` findings, with a test. Fix the others, or justify them with
   `propose_finding_status`, which a person approves in the web interface.

The full procedure is in `AGENTS.md`.

A public advisory on a dependency is fixed and released within 7 days when it is `critical`
and 30 days when it is `high`, otherwise in the next regular release. When that is not
possible, a person accepts the risk in the web interface with a reason and a short expiry date;
once it expires, the finding blocks the gate and no version is released. The policy is in
`SECURITY.md`.

An advisory on Security Review itself is published on GitHub once the fixed version is released.
The banner of the web interface relies on it: set the severity, and the **Affected versions** as
bounds separated by commas (`>= 1.0.0, <= 15.5.0`), without the fixed version.

The `scan-deps` hook runs the `security-review-ci` of the Controller server given by
`SECREVIEW_CONTROLLER_URL` ([client from the Controller server](../advanced/commit-hooks.md)),
and is skipped while it is not set. With a personal `ci` token in `SECREVIEW_CI_TOKEN`,
`scan-deps` scans the dependencies when `uv.lock`, `pyproject.toml` or `web/package*.json`
change.

## Branches

- **`dev`**: development branch, the default place to code.
- **`feat/<topic>`**: only for a large break (rework, API or schema change), created from `dev`
  and merged into `dev` by pull request.
- **`master`**: production branch, only fed by merges of `dev`.

## Releasing a version

A version is a `vX.Y.Z` tag on `master`, created by Release Please (`release-please.yml`)
from the Conventional Commits:

1. Merge `dev` into `master`.
2. Release Please opens (or updates) the release pull request: it computes the version, writes
   `CHANGELOG.md` and sets the version in `pyproject.toml` (the version the package reads from
   its installed metadata), `uv.lock`, `web/package.json` and `web/package-lock.json`
   (`release-please-config.json`).
3. Merging that pull request creates the tag and a draft GitHub release holding the changelog,
   then runs `publish.yml` on the tag:
    - lint and tests, and check that the tag matches the version;
    - publication on PyPI and of the Docker images (`docker.yml`);
    - upload of the distributions to the release, which is published only then.

    A tag created with the workflow token triggers no workflow: `release-please.yml` starts
    `publish.yml` itself, with `workflow_dispatch` on the tag.
4. `publish.yml` then starts the `announce.yml` workflow of the website
   (`sec-review/security-review.net`), which writes the version there and opens the pull request
   that publishes it. A pre-release is not announced.

The announcement takes the `WEBSITE_TOKEN` secret: a fine-grained token limited to that
repository, with the **Actions** permission (write) only. Without it, the job only gives a
warning.

### Deprecations

A deprecated feature (prompt, tool argument, `SECREVIEW_*` variable, Docker tag...) keeps
working until the next major version, with a warning or a "deprecated" description. Put the marker
`DEPRECATED(remove-in=<next major>.0.0)` in a comment next to each piece of code to remove, with
what it is.

`scripts/check_deprecations.py` lists the markers whose version `pyproject.toml` has reached and
then fails. It runs:

- in the tests (`tests/test_check_deprecations.py`, hence in `publish.yml`);
- in the `deprecations` job of `release-please.yml`, on the release pull request.

A release pull request of that major version therefore fails until these features are removed
(with their documentation).

After a release, `release-please.yml` merges `master` into `dev`, which gets the release commit
(`CHANGELOG.md` and the versions): pull `dev` before working on it again.

A tag pushed by hand (`git tag v1.3.0 && git push origin v1.3.0`) still triggers `publish.yml`.
If the publication did not start, run **Build & publish to PyPI and Docker registries** from
the **Actions** tab, on the tag, with the target `pypi`.

The tag publishes two PyPI distributions at the same version: `security-review` and
`security-review-ci`, the pipeline client alone (no dependency), whose project is written by
`scripts/build_ci_client.py` from the `ci_client/` package (copied as `security_review_ci/`), with the `requires-python` of the server. The
**ci-client** job of `tests.yml` builds it and runs the wheel alone, without the server.

### Docker image

The `.github/workflows/docker.yml` workflow builds the image (`linux/amd64`, `linux/arm64`, with
the PostgreSQL driver and the OpenGrep engine, disabled), and checks that both entry points start
and that OpenGrep scans.

| Trigger | What happens |
|---|---|
| Pull request | Builds only (the protection of `dev` and `master` requires the **image** check) |
| Version tag | Pushes the images (see [published images](../advanced/deployment/docker.md#published-images)) |
| Manual run with `push` checked | Publishes a branch image (`dev`) |

On a pull request, it builds only when an input of the image changes: `src/`, `web/`,
`pyproject.toml`, `uv.lock`, `README.md`, `scripts/docker-entrypoint.sh`, `Dockerfile`,
`.dockerignore` or the workflow. Otherwise, and for the Release Please pull request, the check
passes at once. A new push to a pull request cancels its previous build.

The images go to `ghcr.io/sec-review/security-review` and `docker.io/cyrius44/security-review`.
The manual run is **Actions → Docker image → Run workflow**.

A stable version also updates the Docker Hub page: its text is `.github/dockerhub.md` (English
only), its short description is in `docker.yml`. Update them with the README. If this step fails,
the job reports an error, but the release continues.

One-time setup: a Docker Hub access token (read, write and delete: Docker Hub requires this scope
to change the page) in the repository secret `DOCKERHUB_TOKEN`; GHCR uses the
token of the workflow. After the first publication, make the GHCR package public (**Packages → security-review → Package settings**).

### Pinned actions

Every action of the workflows is pinned to a full commit SHA, with its version in a comment
(`uses: actions/checkout@<40-character SHA> # v7.0.1`): a tag can be moved, a commit cannot.
Dependabot (`.github/dependabot.yml`) updates the SHA and the comment together. Pin any new action
the same way.

The only exception is the shared workflows of `cyr-ius/.github`, called by their `v1` tag, which
the same maintainer moves with each fix.

Dependabot does not propose a major upgrade of TypeScript (`@angular/build` accepts a single
TypeScript minor) or of the PostgreSQL image (its data volume needs a migration): make these by
hand.

## IDE extensions

The VS Code extension and the IntelliJ plugin live in their own repository,
[sec-review/security-review-ide](https://github.com/sec-review/security-review-ide), with their own
CI, versions and release (its `AGENTS.md` describes the flow). This repository only holds what
they call: the LSP server `security-review-ci lsp` and the `/api/v1/ide/*` routes, plus the
[user documentation](../getting-started/ide.md).

- A change of the LSP protocol is released here first, on PyPI; the extensions then raise their
  minimum server version (`MIN_SERVER_VERSION`). Their publication workflow refuses a minimum
  version that is not on PyPI.
- A visible change of an extension (setting, command) is documented here, in
  `docs/getting-started/ide.md` and its French version.
