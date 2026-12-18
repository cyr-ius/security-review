# Checks, reviews and releases

What runs before a change is merged, and how a version is published. CI runs every check again
(`lint.yml`, `tests.yml`, `docs.yml`, `docker.yml`, `codeql.yml`).

## Linters and formatters

```bash
uv run ruff check --fix . && uv run ruff format .           # Python
npm --prefix web exec --no -- prettier --check <files>      # web/src/, YAML and JSON
prek install         # same checks before every commit, and the dependency scan when
                     # SECREVIEW_CONTROLLER_URL is set
```

The `prettier` hook formats the YAML and JSON files and the sources of `web/src/` with the
Prettier version locked by `web/package-lock.json` (the one of CI): run `npm ci` in `web/`
before the first commit. CI checks the same files (`lint.yml`, **web** job). `.prettierrc` sets
the width to 100 columns, like ruff; lock files are listed in `.prettierignore`.

### Checks by changed files

Run only the checks of the areas touched by the change (`git diff --stat`); CI runs them all
anyway.

| Changed files | Checks |
|---|---|
| Python (`src/**/*.py`, `tests/`, migrations), `default_rules.toml`, `pyproject.toml`, `uv.lock` | `uv run ruff check . && uv run ruff format --check .`, then `uv run pytest` |
| Angular (`web/`) | `npm --prefix web run build` and Prettier on the changed files; plus `uv run pytest tests/test_audit.py` when the catalog `web/src/app/core/i18n/messages/audit.ts` changes |
| Documentation (`docs/`, `mkdocs.yml`) | `uv run mkdocs build --strict` |
| Workflows, `docker-compose.yml`, YAML / JSON | Prettier on the changed files |

In CI, `lint.yml` runs ruff (**ruff** job) and, in the **web** job, Prettier and the Angular
build; `tests.yml` runs pytest on Python 3.14 and 3.15 with `uv sync --locked` (run `uv lock`
after a change of dependencies) with the pinned OpenGrep release of
`.devcontainer/install-opengrep.sh` (for the test of the
[default OpenGrep rules](tests.md#default-opengrep-rules)), and builds the `security-review-ci`
client alone (**ci-client** job). The **build** job of `docs.yml` runs on every pull request,
because the protection of `master` requires it, but builds the documentation (`mkdocs build
--strict`) only when the pull request changes `docs/`, `mkdocs.yml`, `examples/`,
`pyproject.toml`, `scripts/mkdocs_hooks.py` or the workflow; otherwise it passes at once.
Do not filter it with `paths` in the trigger: a required check that never runs blocks the
pull request.

`codeql.yml` runs the CodeQL analysis (GitHub Actions, JavaScript / TypeScript, Python) on every
push and pull request, and weekly. Its configuration, `.github/codeql/codeql-config.yml`,
excludes `tests/opengrep_rules/`: the test cases of the default OpenGrep rules are
deliberately vulnerable. This workflow replaces the *default setup* of CodeQL, which must stay
disabled in the repository settings (**Settings → Code security**).

## Tests

The method, the conventions and the fixtures are in [Tests](tests.md).

## Security review

The project reviews itself with its own MCP server. When the `security-review` server is
connected, each change is reviewed before it is declared done or a pull request is opened: the
`security-review` prompt (or `api-security-review`, `configuration-review`,
`dependency-review` depending on the files), helped by `scan_code` and
`get_review_checklist`, then one report saved with `save_security_report` (project
`security-review-mcp`). The `critical` and `high` findings are fixed, with a test; the others
are fixed or justified with `propose_finding_status`, which a person approves in the web
interface. The full procedure is in `AGENTS.md`.

A public advisory on a dependency is fixed and released within 7 days when it is `critical`
and 30 days when it is `high`, otherwise in the next regular release. When that is not
possible, a person accepts the risk in the web interface with a reason and a short expiry date;
once it expires, the finding blocks the gate and no version is released. The policy is in
`SECURITY.md`.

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
   then runs `publish.yml` on the tag: lint and tests, check that the tag matches the version,
   publication on PyPI and of the Docker images (`docker.yml`), then upload of the
   distributions to the release, which is published only then.
   A tag created with the workflow token triggers no workflow: `release-please.yml` starts
   `publish.yml` itself, with `workflow_dispatch` on the tag.

After a release, `release-please.yml` merges `master` into `dev`, which gets the release commit
(`CHANGELOG.md` and the versions): pull `dev` before working on it again.

A tag pushed by hand (`git tag v1.3.0 && git push origin v1.3.0`) still triggers `publish.yml`.
If the publication did not start, run **Build & publish to PyPI and Docker registries** from
the **Actions** tab, on the tag, with the target `pypi`.

The tag publishes two PyPI distributions at the same version: `security-review` and
`security-review-ci`, the pipeline client alone (no dependency), whose project is written by
`scripts/build_ci_client.py` from the `ci_client/` package (copied as `security_review_ci/`), with the `requires-python` of the server. The
**ci-client** job of `tests.yml` builds it and runs the wheel alone, without the server.

The `.github/workflows/docker.yml` workflow builds the image (`linux/amd64`, `linux/arm64`,
with the PostgreSQL driver) and its `-opengrep` variant with the OpenGrep engine (target
`opengrep`), and checks that both entry points start. On every pull request
(the protection of `master` requires these checks), it only builds; on a version tag, it pushes the
images to `ghcr.io/cyr-ius/security-review` and `docker.io/cyrius44/security-review`
(see [published images](../advanced/deployment/docker.md#published-images)). A manual run (**Actions →
Docker image → Run workflow**, `push` checked) publishes a branch image (`dev`). Every
tag is also published with the `-pg` suffix (`X.Y.Z-pg`, `latest-pg`, `dev-pg`): a deprecated
alias of the same image, kept for the former PostgreSQL variant until the next major version.

One-time setup: a Docker Hub access token (read and write) in the repository secret
`DOCKERHUB_TOKEN`; GHCR uses the token of the workflow. After the first publication, make the
GHCR package public (**Packages → security-review → Package settings**).

Every action of the workflows is pinned to a full commit SHA, with its version in a comment
(`uses: actions/checkout@<40-character SHA> # v7.0.1`): a tag can be moved, a commit cannot.
Dependabot (`.github/dependabot.yml`) updates the SHA and the comment together. Pin any new
action the same way. Dependabot does not propose a major upgrade of TypeScript (`@angular/build`
accepts a single TypeScript minor) or of the PostgreSQL image (its data volume needs a migration):
make these by hand.

## IDE extensions

The VS Code extension (`ide/vscode`) and the IntelliJ plugin (`ide/intellij`) are built and
released apart from the Python package:

- `.github/workflows/ide.yml` runs on pull requests and on `dev` / `master` when `ide/` changes:
  lint, tests and package of the extension (`.vsix` artifact); `build`, `buildPlugin` and
  `verifyPlugin` of the plugin (`.zip` artifact).
- Release Please has one component per extension, each with its own version and changelog:
  `security-review-vscode` (tag `security-review-vscode-vX.Y.Z`) and `security-review-intellij`
  (tag `security-review-intellij-vX.Y.Z`; the version lives in `ide/intellij/gradle.properties`).
  The root component keeps the `vX.Y.Z` tags and ignores `ide/`, so an IDE tag never runs
  `publish.yml`. Use a `feat(ide):` or `fix(ide):` type for a change under `ide/`.
- The merge of a component release PR dispatches `.github/workflows/publish-ide.yml` on its tag
  (it can also be run by hand with the `component` and `tag` inputs). It checks that the tag
  matches the version, publishes to the marketplace, then attaches the package to the release
  and publishes it.
- Setup: a GitHub environment `ide-marketplace` (with required reviewers, deployments limited to
  the `security-review-vscode-v*` and `security-review-intellij-v*` tags) holding the secret
  `JETBRAINS_MARKETPLACE_TOKEN` (JetBrains Marketplace token; the plugin must have been uploaded
  once by hand). The VS Code extension needs no secret: it is published with Trusted Publishing
  (OIDC, `vsce publish --oidc`), allowed by a policy of the `cyr-ius` publisher that names this
  repository, the `publish-ide.yml` workflow and the `ide-marketplace` environment.
