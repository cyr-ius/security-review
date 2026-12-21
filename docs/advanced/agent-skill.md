# Agent Skill for agents without MCP

Some coding agents cannot connect to an MCP server but read **Agent Skills**: a folder with a
`SKILL.md` file (instructions with a YAML header) and its references. AWS Transform custom is
one of them; GitHub Copilot, Claude Code, Codex and Kiro also read skills. For these agents, the
Controller server exports the security review as an Agent Skill: the review method, the
checklists, the list of the scan rules and the development standards, as they are in the
database (the changes of the administrators included).

The skill does not replace the [MCP server](../getting-started/host.md): it is a copy, to
regenerate when the rules change, and the agent cannot triage (see [Limits](#limits)). It
records its review with `security-review-ci report`, like `save_security_report`.

## Export the skill

| From | How | Permission |
|---|---|---|
| Web interface | **Rules** page, **Agent Skill** button, then the folder of the agent | `rules.manage` |
| Command line | `security-review-controller rules skill [--target T] [-o FILE]` | operator of the Controller server |
| REST API | `GET /api/v1/packs/skill[?target=T]` | `rules.manage` |

The export is a zip to extract at the root of a repository. `--target` (or `target`) chooses
the skills folder it holds:

| Target | Folder | Read by |
|---|---|---|
| `agents` (default) | `.agents/skills/security-review/` | Folder shared by GitHub Copilot, Claude Code, Codex and the AWS Transform CLI |
| `atx` | `.aws/atx/skills/security-review/` | AWS Transform CLI only (project skills) |
| `kiro` | `.kiro/skills/security-review/` | Kiro |
| `claude` | `.claude/skills/security-review/` | Claude Code |

```bash
security-review-controller rules skill --target atx -o security-review-skill.zip
unzip security-review-skill.zip -d /path/to/repository
```

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" -o security-review-skill.zip \
  "https://secreview.example.com/api/v1/packs/skill?target=agents"
```

## Content

| File | Content |
|---|---|
| `SKILL.md` | Name, description, setup, review method, rules of the review, report language and severity to fix (when the administrators set them), **What to Report** section (format of the report) and how to record the review (format of `security-report.json`) |
| `scripts/secreview-ci.sh` | Runs [`security-review-ci`](architecture/ci.md), downloaded from the Controller server with `uvx`, at the version of the server |
| `references/checklists/<domain>.md` | One file per checklist (`all-languages.md` for `*`) |
| `references/rules.md` | Identifier, severity, CWE, languages and title of each active rule (without its pattern: the Controller server runs the scan) |
| `references/standards/` | `index.md` and one file per enabled development standard, when there are some |

## Use the skill

1. Extract the zip at the root of the repository (or in the skills folder of your user account).
2. Set `SECREVIEW_CONTROLLER_URL` and a personal `ci` token in `SECREVIEW_CI_TOKEN` in the
   environment of the agent ([tokens](../usage/tokens.md#personal-mcp-and-ci-tokens)). Without
   them, the agent reviews without the scans and says so in its report.
3. Ask the agent for a security review: it scans with `scripts/secreview-ci.sh scan-codebase` and
   `scan-deps`, walks through the checklists, writes its report in `SECURITY_REPORT.md` and
   records it ([Recording the review](#recording-the-review)).

With **AWS Transform custom**, the agent reads a client skill only when the transformation
definition tells it to: create a custom analysis whose instructions say to follow the
`security-review` skill, or use `SKILL.md` as the transformation definition itself (its
**What to Report** section is the one AWS Transform expects for an analysis).

## Recording the review

The agent writes its review in `security-report.json` (the fields of `save_security_report`:
`summary`, `scope`, `review_type`, `findings`, `checklist_results`, `scan_rules`,
`files_reviewed`...) and sends it with
[`security-review-ci report`](architecture/ci.md#commands):

```bash
scripts/secreview-ci.sh report security-report.json --project shop-api \
  --branch feat/login --commit 3f2a9c1
```

The Controller server stores it like a review of the MCP server: the user of the personal `ci`
token is the author, the checklist results are checked against the active checklists (the
command prints the items without a result and the unknown identifiers), the secrets are masked
and the gate, the posture and the trends count it. `--fail-on SEV` exits with `1` when the
review holds a finding of that severity or above. The route, `POST /api/v1/ci/reports`, needs
a `ci` or `admin` token that may write reports on the project (`reports.write`).

## Limits

- **Snapshot**: the skill holds a copy of the checklists, rules and standards. Export it again
  after a change on the **Rules**, **Checklists** or **Standards** pages.
- **No project request**: the token must already reach the project (`request_project` exists
  only on the MCP server).
- **No triage**: an agent with the skill cannot propose a status or an OpenGrep rule
  (`propose_finding_status`, `propose_opengrep_rule` exist only on the MCP server).

## Security

- The zip holds no URL and no secret: the script reads the URL of the Controller server and the
  token in the environment of the agent.
- The export needs `rules.manage`: it copies the checklists, rules and standards of the company
  out of the Controller server. It writes nothing on the server, and the Controller server logs
  who exported it.
