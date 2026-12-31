# Web interface

The web interface is where you follow the security of your projects: you browse the reports
saved by the agents and the pipelines, see the open findings and decide what to do with them
(the [triage](triage.md)). It is optional and provided by the Controller server
(`security-review-controller`).

## Signing in

Open the address of the Controller server followed by `/ui/` (for example
`https://secreview.example.com/ui/`) and sign in with your [user account](user-accounts.md):
a user name and a password, or your company login (OIDC) when it is configured. A token never
opens the interface: tokens are for the agents and the pipelines.

A page is missing? You do not hold its permission: ask an administrator (see
[permissions](access-control.md#permissions)).

## Finding your way

- The **sidebar** groups the pages in four sections: **Supervision** (projects),
  **Review** (findings, proposals and accepted risks, vulnerabilities, with `reports.read`), **Reference** (rules,
  checklists, standards, OSV database) and **Administration**. You only see the pages your
  permissions allow. **Findings** shows the number of open findings in the projects you read and,
  with an hourglass, the risk acceptances expired or about to expire.
- **Backspace** goes up the breadcrumb: from a finding to the findings of its project, then to the
  project, then to the projects. It does nothing while you type or fill in a form.
- The **search field** in the middle of the top bar is the only one, and adapts to the page. On a
  page with a list (findings, reports, rules, projects, users...), Ctrl+K (⌘K on a Mac) searches
  this page: the text filters the list. The magnifier above the list leads to the field too, and is
  highlighted while a text filters the list; on a page with several lists, each magnifier searches its
  own. Ctrl+Shift+K (⌘⇧K) searches the whole site; if your browser
  keeps this shortcut for itself, press Ctrl+K a second time or click **Page** in the field, which
  then shows **Whole site**. The field goes back to the page when you leave it. On a page without a
  list, it always searches the whole site.

    The search of the whole site looks in the findings and the reports in your projects, and offers
    the projects whose name contains the text (open the project, its findings or its reports). While
    you type, the list shows the first open findings (5) and the latest reports (3) found, with the
    number of matching findings; Enter opens the first suggestion:

    | Type | To |
    |---|---|
    | `sql injection` | Search the findings (title, rule, CWE, file, description, project, branch, token of the report, and its author for a manager of the users or tokens), the reports, the rules, the checklists or the standards for the text (the last three without filter, according to your permissions) |
    | `#R12`, `#report:12` | Open report 12 (the interface numbers the reports `R12` and the findings `F34`) |
    | `xss #R12`, `xss #report:12` | Open report 12, its findings searched for "xss" |
    | `#F34`, `#finding:34` | Open finding 34 among the findings of its project, whatever its status |
    | `#5` | Offer finding F5 and report R5 |
    | `#PY-004`, `#PY-01` | Offer the rule, the checklist item and the findings of that id (the rules and checklists need `rules.read`) |
    | `scan code #GEN-007`, `xss #F12`, `#R12 #PY-004` | The words in the findings of that rule, of that number or of that report (a rule id needs a digit or `*`: `#include` stays text) |
    | `#F1*`, `#R2*`, `#AI*` | The findings or reports whose number starts with 1 or 2, the rules, checklist items and findings whose id starts with `AI` (`*` after any `#`) |
    | `#report:text`, `xss #F*` | Search only the reports, or only the findings |
    | `#R*`, `#F*`, `*` (or `#report:*`, `#finding:*`) | List every report, every finding, or offer both |
    | `sql project:shop` | Only in project `shop` |
    | `date:2026-11`, `date:>=2026-11-01`, `date:<2026` | Only the reports and findings of that day, month or year (UTC), or after (`>`, `>=`) or before (`<`, `<=`) it; two of them make a range |
    | `author:alice`, `xss author:ali*` | Only the reports and findings of that author, or of the authors starting with `ali` (for a manager of the users or tokens; for anyone else, searched as text) |
    | `severity:high,critical` (or `sev:`) | Only these severities (risk level of the reports) |
    | `status:accepted` | Findings with this status (`open`, `unread`, `fixed`, `accepted`, `false_positive`, `acknowledged`) instead of every status (without it, the search finds the findings whatever their status) |
    | `CVE-2021-44228`, `lodash@4.17.20`, `vuln:lodash` | An advisory or a package in the vulnerability database, with the [projects affected](vulnerabilities.md) |
    | `rule:PY-004`, `cwe:89` | Searched as text |

    Filters and text combine in any order: `sql project:shop sev:high #F*`. One
    `#report:` or `#finding:` (`#R`, `#F`) per search; the rest of the text is searched. An unknown filter
    value (`sev:urgent`) is searched as text. A project name typed in full comes first. The
    findings need `reports.read`.
- At the bottom of the menu, always visible: **About** (version, links, status of the Controller server; the documentation opens in French for a French interface, else in English). Your name,
  at the right of the top bar, opens **My account** and **Log out**. **My account** holds the password, the personal tokens and the **Display** card: language (English,
  French, Spanish), visual identity (**Cobalt**, the default, or **Classic**: palette, fonts and
  logo) and theme (automatic, light, dark). The language only changes the interface: the language
  of the reports is set in **Activity**. Your account keeps the theme for every browser; the
  browser remembers the language and the visual identity, which the login page also offers.
- A yellow banner at the top of every page asks the administrators (`settings.manage`) to update
  quickly when a newer version fixes a critical or high vulnerability of the running one, with links
  to the version and the security advisory. It needs
  [`SECREVIEW_UPDATE_CHECK_ENABLED=true`](../reference/configuration.md) and disappears once the
  server is updated.
- Click a column header to sort a table; the browser remembers the sort.
- A long list scrolls in its table: the title, the filters, the column headers and **Load more**
  stay in view. In a small window, the whole page scrolls.
- **Projects**, **Findings**, **Reports** and **Audit log** read their data again when you come
  back to the browser tab, so that the reviews saved meanwhile show up (not after **Load more**,
  nor on **Findings** once a finding was triaged on the page: **Refresh**, the circular arrow at the top of the page, does it then). The
  pages of settings and reference data, only changed on the page itself, have no **Refresh**.
- The circled question mark next to a title opens the page of this documentation that explains
  the page (in French for a French interface, else in English).
- If the Controller server stops answering, the **Backend unavailable** page opens: it checks again
  on its own (after 5 s, then with a delay doubled after each failure, up to 60 s, paused while the
  tab is hidden) or when you click **Retry**, and brings you back to your page once it answers again.

![The page of a project: open findings by severity, trend, open findings](../assets/screenshots/project-overview.png)

## Pages

**Supervision**

| Page | What for |
|---|---|
| **Projects** | Every project with its open findings by severity: a tile opens the open findings of that severity in every project, a count of the table those of the project, the number of reports its reports. The up and down arrows move from one project to the next, also from the search field, and Enter opens the highlighted one. The starting point: open a project, approve the **Pending projects** requested by the agents |
| **Project** | Open findings by severity (a tile opens those of the project), security gate (the icon at the bottom right of its card downloads the [SARIF export](../advanced/reports/sarif.md)), trend, most frequent CWEs as a labeled pie, age of the oldest open findings, findings that block the gate (the 20 worst, in a card folded when none blocks it; the [advisories of one vulnerable dependency](../review/analysis/dependencies.md#reading-the-result) folded in one row), **Security frameworks** button to the [summary by framework](projects.md#security-frameworks) (OWASP Top 10, CRA), the [estimated risk](projects.md#estimated-risk) and the PDF report. When the page opens, Enter goes to **Review open findings** |

**Review**: **Findings** and **Vulnerabilities** for the users holding `reports.read` (on the projects they read); **Reports** for every user (on the projects they read), opened from the search field (`#report:*`) or **All reports** on the **Findings** page

| Page | What for |
|---|---|
| **Findings** | The findings of a project or of every project, once each, in [four views](triage.md#the-findings-page): **Code** (the open ones of the code, worst first), **Dependencies (SCA)** (the open ones of the dependencies), **Proposals** (a status proposed by an agent) and **Accepted risks** (with their expiry date). **All reports**, next to the refresh button, opens the reports of the listed projects. This is where you triage: click a row to fold or unfold its details (a finding also opens at [`/ui/findings/<id>`](triage.md#opening-a-finding-directly)). The search field (title, rule, CWE, file path, description, project, branch, token of the report, and its author for a manager of the users or tokens, `#report:<number>` for the findings of one report, as in the global search, `#R<number>` for the same, `#F<number>` alone for one finding, `#PY-004` alone for the findings of one rule, a `*` at the end for the numbers or ids starting so (`#F1*`, `#AI*`), and the filters `project:`, `sev:`, `status:` (which replaces the status filter), `date:` and `author:`, as the findings listed on the page of a project link to it) narrows the list; the tabs [separate the code findings from the dependency vulnerabilities](triage.md#code-and-dependencies); the project, status, severity and review type filters accept several values. The [advisories of one vulnerable dependency](../review/analysis/dependencies.md#reading-the-result) are folded in one row, whose box selects them all for a bulk decision; when an agent proposes the same status with the same reason for all of them, the unfolded row shows that proposal, applied or rejected once for the whole group |
| **Vulnerabilities** | The known vulnerabilities that affect your projects, and the search of a package or a CVE in the whole OSV database ([vulnerabilities](vulnerabilities.md)) |
| **Reports**, **Report** | Every saved review, filtered by one or several projects and risk levels (the search also reads `#R12`, `#R1*`, `project:`, `sev:`, `date:` and `author:`), and its detail: summary, [duration](../reference/prompts-tools.md#duration-of-a-report), [review coverage](../reference/prompts-tools.md#review-coverage), related reports of a codebase review, scanned files of a [code](../review/analysis/scan-codebase.md) or [dependency](../review/analysis/dependencies.md) scan, the New Code evaluation of the [diff-aware gate](../review/gate.md#diff-aware-new-code-gate) for the commit of the report (verdict, classification of each finding, merge base of a fallback, files of the diff a scan skipped), findings (searched by text, filtered by severity and status, the advisories of one vulnerable dependency grouped), Markdown and SARIF download |

**Reference**, edited by the administrators (**Export** and **Import** exchange the rules, checklists and standards as TOML files)

| Page | What for |
|---|---|
| **Security policies** | The [security policies](../review/policies.md) the gate applies (code and dependencies) and the findings the agent must fix, with `policies.manage` |
| **Rules** | The rules of the code scan, one tab per engine: **Pattern rules** ([rules](../review/rules.md)) and **OpenGrep rules**, with the rules proposed by the agents ([OpenGrep](../review/analysis/opengrep.md#managing-rules-from-the-web-interface)) |
| **Checklists** | The check items followed by the agents ([checklists](../review/checklists.md)) |
| **Standards** | The development standards given to the AI assistants, and the [guidance](../review/standards.md#agent-guidance) they already get ([standards](../review/standards.md)) |
| **OSV database** | State and update of the vulnerability database, automatic download (on/off, interval), choice of the downloaded ecosystems ([dependencies](../review/analysis/dependencies.md#automatic-update-by-the-controller-server)) (`settings.manage`) |

In the edit form, the long text fields (content of a standard, advice of a rule, checkpoint of a
checklist item) have a full screen button: the text opens in a large editor, next to its
Markdown preview (**Edit**, **Side by side** or **Preview**); side by side, both panes scroll
together. The changes go to the form, which still saves or cancels them.

**Administration**

| Page | What for |
|---|---|
| **General** | Controller server address and outgoing proxy (OSV download and OIDC login); while the address is unknown, a banner at the top of every page links to it |
| **Activity** | What runs now, the delegation of `scan_code` and `scan_codebase` to the Controller server, the settings of the agents, and the scan engines with their revocation (`settings.manage`): see [Activity](#activity) |
| **Users** | One tab each: **Accounts**, with their roles and their projects ([user accounts](user-accounts.md)), **Roles** ([roles and permissions](access-control.md)) and **OIDC sign-in**, the company login ([OIDC login](sso.md)) (`users.manage`) |
| **Tokens** | The tokens of the agents and the pipelines ([tokens](tokens.md)) |
| **MCP clients** | The MCP clients that log in through the browser ([OAuth login](../advanced/mcp-oauth.md#administration)): turning the login on or off, registered applications with their users, revocation (`tokens.manage`) |
| **Connectors** | Sending the findings to Jira, ServiceNow..., import from Artifactory ([connectors](connectors/index.md)) |
| **Audit log** | Who did what: triage decisions, tokens, project requests ([audit log](audit-metrics.md)); opened by the **Audit log** button of **Activity**, in the menu only for the accounts that hold `audit.read` without `settings.manage` |

### Activity

The **Activity** page (`settings.manage`) shows what runs now: the activity diagram, the
delegation of the code scans, the settings of the agents and the scan engines. See [Activity](activity.md).

## Points to watch

- **An agent never closes a finding.** A blinking robot icon in the **Proposal** column marks a
  status proposed by an agent: a person with the triage permission applies or rejects it. On the
  row of a vulnerable dependency, the icon opens it on the **Findings** page. At the top of the page
  of a project, the **Proposals to review** button counts all its pending proposals and opens them;
  it is hidden when there are none.
- **An accepted risk expires.** Past its date, the finding counts as open again (gate, trends):
  check the **Accepted risks** view of **Findings** regularly.
- **The secret of a token is shown only once.** Copy it at once. If it is lost or leaked,
  **Rotate** it (the previous secret can keep working during a grace period) or revoke it.
- **Deleting a project deletes all its reports and findings**, with no way back.
- **A pending project expires**: a request not approved in time is deleted.
- **Default rules and checklist items** can be edited or disabled, not deleted; a change
  applies at once to the next reviews.
- **A locked field** in the settings is set by an environment variable, which always takes
  precedence ([settings stored in the database](../advanced/architecture/controller.md#settings-stored-in-the-database)).
- **A deleted OIDC account** is not created again at its next login, until an administrator
  clicks **Allow again** in **Users**.

## See also

- [Triage of findings](triage.md): decisions on the findings, severity, risk acceptances;
- [Tokens](tokens.md): roles of the tokens, API tokens, personal MCP and CI tokens;
- [User accounts](user-accounts.md): local and OIDC accounts, password policy.
