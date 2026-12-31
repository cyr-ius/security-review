# Documentation

The documentation is written in Markdown in `docs/`, in **English and French**, and built with
[MkDocs Material](https://squidfunk.github.io/mkdocs-material/) and the
[mkdocs-static-i18n](https://ultrabug.github.io/mkdocs-static-i18n/) plugin.

```bash
uv sync --inexact --extra docs   # --inexact keeps the other extras installed
uv run mkdocs serve              # preview on http://127.0.0.1:8000, hot reload
uv run mkdocs build --strict     # what the CI does: a broken link fails the build
```

- Every page exists twice, side by side: `page.md` in English (default language, served at the
  root of the site) and `page.fr.md` in French (served under `/fr/`). Change both in the same
  commit.
- Links between pages target the English file (`../reference/cli.md`): the plugin points them
  to the French page from a French page. Anchors follow the headings of each language
  (`#report-language` in English, `#langue-des-rapports` in French).
- The menu follows the order of a set-up:
    - **Getting started** (`getting-started/`), **Security review** (`review/`) and **Application**
      (`usage/`) only hold the essentials needed to work;
    - **Connectors** (`usage/connectors/`, submenu of **Application**) has one page per built-in
      connector;
    - **Advanced** (`advanced/`) holds the details and the optional features.
- To add a page, create both files in `docs/`, declare the English one in the `nav` section of
  `mkdocs.yml`, and translate its title in `nav_translations` (French language of the `i18n`
  plugin).
- To show a file of `examples/`, include it rather than copying it:
  `--8<-- "kubernetes/postgres.yaml"` (`pymdownx.snippets`, paths relative to `examples/`). A
  missing file fails the build.
- To quote the documented version, use these markers, replaced by the hook
  `scripts/mkdocs_hooks.py` from `pyproject.toml`:
    - `\{{ release_tag }}` (`v3.0.0`) instead of `master` in a link to a file of the repository;
    - `\{{ release_version }}` (`3.0.0`) to pin the package (`security-review==3.0.0`).

## Writing rules

### Readability

Write for someone who discovers the product and looks for an answer, not for the person who wrote
the code.

- **Practice first, technique in Advanced**: outside the **Advanced** section, a page says how to do
  the daily work and keeps the essentials. Internal mechanisms, edge cases, fine tuning and API go
  to `advanced/`, with a link from the practical page. Move them, do not delete them.
- **Start with what is useful**: what the page or section is for, then an example, then the details.
- **One idea per paragraph**, three sentences at most, about 60 words. Beyond that, split it into a
  list, numbered steps or subheadings.
- **A short sentence rather than a parenthesis or an aside**: no chain of clauses separated by
  semicolons.
- **A table is skimmed**: one row per option or command, one short sentence per cell (25 words at
  most). The explanation goes below the table.
- **An admonition** (`!!! note`, `!!! warning`) for what must not be missed, one per section at
  most.
- **Plain words**: give the effect for the reader before the internal mechanism. An implementation
  detail that changes nothing for them does not belong in the page.
- **A link rather than a repetition** when another page already explains the subject.

The [Command line](../reference/cli.md) page is the model.

### Conventions

- Both versions of a page say the same thing: no section that exists in one language only. The
  examples (commands, outputs, JSON) are identical; only the text and the comments are
  translated.
- The web interface is translated (English, French, Spanish): each version quotes the labels of
  the interface in its language, as they are shown (**Tokens** in English, **Jetons** in
  French).
- The process that serves the web interface and the REST API is always named **Controller
  server** in English and **serveur Controller** in French: "Controller" keeps its English form
  and its capital C, and is never used alone. Commands, file names and identifiers
  (`security-review-controller`, `SECREVIEW_CONTROLLER_URL`) are unchanged.
- The product is named **Security Review** in the text, presented first as the **MCP server
  for AI-assisted security code review**, and `secreview` where a short technical
  name is needed (labels, directories). Commands (`security-review-mcp`,
  `security-review-controller`, `security-review-ci`) and the image `security-review` keep
  their names.
- The AI that reviews or writes the code is called an **agent** (or "AI agent"), never an
  "assistant", except in a product name (JetBrains AI Assistant).
- A view of the web interface is called a **page** (the **Tokens** page), never a "screen",
  except in "full screen".
- The examples can be copied as they are: options, variable names and outputs match the current
  code.
- A change of the code updates its documentation in the same commit. The table "Si vous
  modifiez..." of `AGENTS.md` gives the pages to update for each kind of change (MCP tool, scan
  rule, CLI option, `SECREVIEW_*` setting, REST API…).
- A screenshot of the web interface goes in `docs/assets/screenshots/`, taken in each language
  with the light theme and fictitious data: `name.png` (English) and `name.fr.png` (French).
  Both pages link to `name.png`; the i18n plugin serves the French one under `/fr/`.

## README

`README.md` (English, shown on PyPI and GitHub) and `README.fr.md` (French) are short
showcases, not a second documentation. They have the same content, translated, and only hold a
short description, the main capabilities (one line each), a minimal installation, an example of
host configuration and links to the documentation.

- Everything in the README is also in `docs/`; the reverse is not true.
- A visible capability added (tool, prompt, command, transport) gets **one line** in the README,
  with a link to its page; a capability removed or renamed is fixed there.
- Change both files together. The links target the published site:
  `https://docs.security-review.net/...` from `README.md`,
  `https://docs.security-review.net/fr/...` (French anchors) from `README.fr.md`.

## Publishing

The `.github/workflows/docs.yml` workflow:

- on a **pull request** that touches `docs/`, `mkdocs.yml`, `examples/`, `pyproject.toml` (version of
  the links) or the hook `scripts/mkdocs_hooks.py`: builds the site in `--strict`
  mode (check only);
- on a **push on `master`**: builds the site and publishes it on GitHub Pages.

One-time activation in the GitHub repository: **Settings → Pages → Build and deployment →
Source: GitHub Actions**.
