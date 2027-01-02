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

## What do you want to do?

| To... | Go to |
|---|---|
| See the state of a project | **Projects**, then click the project |
| Decide on a finding | **Findings** ([triage](triage.md)) |
| Approve a project asked by an agent | **Pending projects** on **Projects** |
| Know which packages to upgrade, or which projects a CVE affects | **Vulnerabilities** ([vulnerabilities](vulnerabilities.md)) |
| Create a token for a pipeline | **Tokens** ([tokens](tokens.md)) |
| Give someone access | **Users** ([user accounts](user-accounts.md)) |

## Finding your way

### Menu

The **sidebar** groups the pages in four sections. You only see the pages your permissions
allow.

- **Supervision**: projects.
- **Review**

**Findings** and **Vulnerabilities** need `reports.read`. **Reports** is open to every user.
Each shows only the projects you read. Open **Reports** from the search field (`report:*`) or
with **All reports** on **Findings**.

**Findings** shows the number of open findings in your projects. An hourglass counts the risk
acceptances expired or about to expire.

Press **Backspace** to go up one level: finding, project, then projects. It does nothing while
you type.

### Searching

The **search field** in the top bar adapts to the page.

- On a page with a list, press **Ctrl+K** (⌘K on a Mac): the text filters the list.
- Press **Ctrl+Shift+K** (⌘⇧K) to search the whole site. If your browser keeps this shortcut,
  press Ctrl+K a second time, or click **Page** in the field, which then shows **Whole site**.
- On a page without a list, the field always searches the whole site.

The magnifier above a list leads to the field too, and is highlighted while a filter applies.
With several lists on a page, each magnifier searches its own. The field goes back to the page
when you leave it.

A search of the whole site looks in the findings and reports of your projects, and offers the
projects whose name contains the text. It shows the first 5 open findings and the latest 3
reports. **Enter** opens the first suggestion.

| Type | To |
|---|---|
| `sql injection` | Find both words, in any order, in findings, reports, rules, checklists and standards |
| `"sql injection"` | Find this exact text |
| `xss OR csrf` | Find one of the words, or both (`OR` in capitals) |
| `R12`, `report:12` | Open report 12 |
| `xss R12`, `xss report:12` | Open report 12 and search "xss" in its findings |
| `F34`, `finding:34` | Open finding 34 among those of its project, whatever its status |
| `5` | Offer finding F5 and report R5, then search the text |
| `PY-004`, `PY-01` | Open the rule or checklist item of that id, or search the text |
| `rule:PY-004` | Offer only the rule, checklist item and findings of that id |
| `scan code rule:GEN-007`, `xss finding:12`, `report:12 rule:PY-004` | Search these words in the findings of that rule, number or report |
| `F1*`, `R2*`, `rule:AI*` | Find numbers or ids starting with `1`, `2` or `AI` |
| `report:text`, `xss F*` | Search only the reports, or only the findings |
| `R*`, `F*`, `*` (or `report:*`, `finding:*`) | List every report, every finding, or offer both |
| `sql project:shop` | Search only in project `shop` |
| `date:2026-11`, `date:>=2026-11-01`, `date:<2026` | Filter by day, month or year (UTC), after (`>`, `>=`) or before (`<`, `<=`) |
| `author:alice`, `xss author:ali*` | Filter by author, or authors starting with `ali` |
| `severity:high,critical` (or `sev:`) | Keep these severities (risk level for reports) |
| `status:accepted` | Keep findings of this status |
| `CVE-2021-44228`, `lodash@4.17.20`, `vuln:lodash` | Find an advisory or package, with the [projects affected](vulnerabilities.md) |
| `cwe:89` | Search this as plain text |

Good to know:

- The text search covers title, rule, CWE, file, description, project, branch and token of the
  report. Managers of users or tokens can also search the author; `author:` is plain text for
  others.
- Rules, checklists and standards are searched without filter, according to your permissions.
  Rules and checklists need `rules.read`; findings need `reports.read`.
- Upper and lower case are the same.
- Each word or filter you add narrows the search. `OR` links only the two words around it:
  `xss OR csrf login` finds "login" with "xss" or "csrf".
- Double quotes always mean text: `"F5"` does not open finding 5. They also work in the search of
  a list.
- Reports are numbered `R12` and findings `F34`, as on the pages. Such a word can also be text
  (`F5`, `R2`): both are searched. Type `finding:5` or `report:2` for the number only.
- `rule:` finds the exact id, the ids starting with the text (`rule:AI*`) or, without a digit,
  those containing it (`rule:sql`).
- Links saved with the former `#` syntax (`#F34`) still work until the next major version.
- Statuses are `open`, `unread`, `fixed`, `accepted`, `false_positive`, `acknowledged`. Without
  `status:`, every status is found. Two `date:` filters make a range.
- Filters and text combine in any order: `sql project:shop sev:high F*`. Use one `report:` or
  `finding:` per search.
- An unknown filter value (`sev:urgent`) is searched as text. A project name typed in full comes
  first.

### Notifications

The **bell** in the top bar lists what needs your attention, and its number is red when something
is urgent. Click a line to open the page that settles it: the line disappears once it is done.

You only see what your permissions let you settle:

| Notification | Permission |
|---|---|
| Critical vulnerabilities that an update of the OSV database reveals in your projects | `reports.read` |
| Vulnerabilities known to be exploited ([to be turned on](vulnerabilities.md#which-ones-to-fix-first)) that an update reveals in your projects | `reports.read` |
| New version of Security Review (needs [`SECREVIEW_UPDATE_CHECK_ENABLED=true`](../reference/configuration.md)) | `settings.manage` |
| OSV database update failed or incomplete, or database older than 30 days | `settings.manage` |
| No scan engine online, although they are in use | `settings.manage` |
| Findings a connector could not send in the last 7 days, notifications not sent | `settings.manage` |
| Delivered applications requested | `settings.manage` |
| Tokens that expire within 14 days | `tokens.manage` |
| Projects requested by the agents | `projects.create` |
| Scan rules proposed by the agents | `rules.manage` |
| Statuses proposed by the agents, risk acceptances expired or to renew | `findings.triage` |

The new critical vulnerabilities stay until you click **Mark as read** (for you only) or until they
no longer affect the project ([details](vulnerabilities.md#being-told-of-a-new-critical-vulnerability)).

An administrator can also send these notifications to
[Slack, Mattermost, Teams, an e-mail address or a webhook](connectors/notifications.md).

### Your account and the display

Your name, at the right of the top bar, opens **My account** and **Log out**. **My account**
holds your password, your personal tokens and the **Display** card:

- language: English, French, Spanish;
- visual identity: **Cobalt** (default) or **Classic**;
- theme: automatic, light, dark.

The language only changes the interface: the language of reports is set in **Activity**. Your
account keeps the theme everywhere; the browser remembers the language and identity, also
offered on the login page.

**About**, at the bottom of the menu, shows the version, links and the state of the Controller
server. The documentation opens in French for a French interface, else in English.

The question mark next to a title opens the documentation of the page.

### Tables, updates and outages

- Click a column header to sort; the browser remembers it.
- A long list scrolls in its table, with title, filters, headers and **Load more** still visible.
  In a small window, the whole page scrolls.
- **Projects**, **Findings**, **Reports** and **Audit log** reload when you come back to the
  browser tab. Not after **Load more**, nor on **Findings** once you triaged there: use
  **Refresh** (circular arrow). Settings and reference pages have no **Refresh**.
- The bell, the numbers on the menu and on the **Findings** tabs are read again when you change page or tab,
  or come back to the browser tab; **Findings** also reads those of its tabs each time its list
  loads.
- If the Controller server stops answering, **Backend unavailable** opens. It retries after 5 s,
  then up to every 60 s (paused while hidden), or when you click **Retry**, and brings you back.

A yellow banner asks administrators (`settings.manage`) to update when a newer version fixes a
critical or high vulnerability. It links to the version and the advisory, and disappears after
the update. It needs
[`SECREVIEW_UPDATE_CHECK_ENABLED=true`](../reference/configuration.md).

![The page of a project: open findings by severity, trend, open findings](../assets/screenshots/project-overview.png)

## Pages

**Supervision**

| Page | What for |
|---|---|
| **Projects** | Every project with its open findings by severity. Start here |
| **Project** | State of one project: findings, gate, trend |

**Projects**: click a severity tile to list those findings in every project, a count in the
table for one project, the number of reports for its reports. Approve the **Pending projects**
here. Up and down arrows move between projects, also from the search field; **Enter** opens the
highlighted one.

**Project** shows:

- open findings by severity; a tile opens those of the project;
- the security gate, with the [SARIF export](../advanced/reports/sarif.md) icon at the bottom
  right of its card;
- the trend, a labeled pie of the most frequent CWEs, the age of the oldest open findings;
- the 20 worst findings that block the gate, in a card folded when none does (the
  [advisories of one vulnerable dependency](../review/analysis/dependencies.md#reading-the-result)
  on one row);
- **Security frameworks** ([OWASP Top 10, CRA](projects.md#security-frameworks)), with the
  [estimated risk](projects.md#estimated-risk) and the PDF report.

When the page opens, **Enter** goes to **Review open findings**.

**Review**: **Findings** and **Vulnerabilities** for the users holding `reports.read` (on the projects they read); **Reports** for every user (on the projects they read), opened from the search field (`report:*`) or **All reports** on the **Findings** page

| Page | What for |
|---|---|
| **Findings** | Triage, in [four views](triage.md#the-findings-page) |
| **Vulnerabilities** | Vulnerable [packages](vulnerabilities.md) of your projects and the version to upgrade to, and the OSV database search |
| **Reports**, **Report** | Every saved review and its detail |

**Findings** shows each finding once, for one project or all, in **Code**, **Dependencies (SCA)**,
**Proposals** and **Accepted risks**. Click a row to fold or unfold it. **All reports** opens the
reports of the listed projects.

- Narrow the list with the search field (same syntax as [above](#searching)) and the project,
  status, severity and review type filters, which accept several values.
- `status:` replaces the status filter.
- On this page, `report:<number>` lists the findings of that report, `finding:<number>` shows
  one finding and `rule:PY-004` the findings of one rule.
- [Code and dependencies](triage.md#code-and-dependencies) are on separate tabs.
- The advisories of one vulnerable dependency are folded in one row, whose box selects them all.
  When an agent proposes the same status and reason for all, apply or reject it once.
- A finding also opens at [`/ui/findings/<id>`](triage.md#opening-a-finding-directly).

**Reports** filters by project and risk level (its search also reads `R12`, `R1*`,
`project:`, `sev:`, `date:` and `author:`). A **Report** shows:

- summary, [duration](../reference/prompts-tools.md#duration-of-a-report),
  [review coverage](../reference/prompts-tools.md#review-coverage) and related reports of a
  codebase review;
- files scanned by a [code](../review/analysis/scan-codebase.md) or
  [dependency](../review/analysis/dependencies.md) scan;
- the New Code result of the
  [diff-aware gate](../review/gate.md#diff-aware-new-code-gate) for its commit: verdict,
  classification of each finding, merge base of a fallback, diff files skipped;
- findings, searchable and filtered by severity and status;
- Markdown and SARIF downloads.

**Reference**, edited by the administrators (**Export** and **Import** exchange the rules, checklists and standards as TOML files)

| Page | What for |
|---|---|
| **Security policies** | The [security policies](../review/policies.md) the gate applies (code and dependencies) and the findings the agent must fix, with `policies.manage` |
| **Rules** | The rules of the code scan, one tab per engine: **Pattern rules** ([rules](../review/rules.md)) and **OpenGrep rules**, with the rules proposed by the agents ([OpenGrep](../review/analysis/opengrep.md#managing-rules-from-the-web-interface)) |
| **Checklists** | The check items followed by the agents ([checklists](../review/checklists.md)) |
| **Standards** | The development standards given to the AI agents, and the [guidance](../review/standards.md#agent-guidance) they already get ([standards](../review/standards.md)) |
| **OSV database** | State and update of the vulnerability database, automatic download (on/off, interval, exploitation data), choice of the downloaded ecosystems ([dependencies](../review/analysis/dependencies.md#automatic-update-by-the-controller-server)) (`settings.manage`) |

In the edit form, long text fields (standard content, rule advice, checklist point) have a
full screen button. It opens a large editor with a Markdown preview: **Edit**, **Side by side**
or **Preview**. The form still saves or cancels the changes.

**Administration**

| Page | What for |
|---|---|
| **General** | Controller server address and outgoing proxy (OSV download and OIDC login); while the address is unknown, a banner at the top of every page links to it |
| **Activity** | What runs now, the delegation of `scan_code` and `scan_codebase` to the Controller server, the settings of the agents, and the scan engines with their revocation (`settings.manage`): see [Activity](#activity) |
| **Users** | One tab each: **Accounts**, with their roles and their projects ([user accounts](user-accounts.md)), **Roles** ([roles and permissions](access-control.md)) and **OIDC sign-in**, the company login ([OIDC login](sso.md)) (`users.manage`) |
| **Tokens** | The tokens of the agents and the pipelines ([tokens](tokens.md)) |
| **MCP clients** | The MCP clients that log in through the browser ([OAuth login](../advanced/mcp-oauth.md#administration)): turning the login on or off, registered applications with their users, revocation (`tokens.manage`) |
| **Connectors** | Sending the findings to Jira, ServiceNow..., import from Artifactory or Harbor ([connectors](connectors/index.md)) |
| **Audit log** | Who did what: triage decisions, tokens, project requests ([audit log](audit-metrics.md)); opened by the **Audit log** button of **Activity**, in the menu only for the accounts that hold `audit.read` without `settings.manage` |

### Activity

The **Activity** page (`settings.manage`) shows what runs now: the activity diagram, the
delegation of the code scans, the settings of the agents and the scan engines. See [Activity](activity.md).

## Points to watch

- **An agent never closes a finding.** A blinking robot icon in the **Proposal** column marks a
  status it proposes: a person with the triage permission applies or rejects it.
    - On a vulnerable dependency row, the icon opens it on **Findings**.
    - On a project page, **Proposals to review** counts and opens them; it is hidden when there
      are none.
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
