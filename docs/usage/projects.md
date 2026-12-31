# Projects

A **project** gathers everything about one application, usually one repository: its reports,
findings, trend and gate, and who may read or triage it. Every review is saved in a project.

This page shows how to do the daily tasks. The detailed rules are in
[Projects in detail](../advanced/projects.md), the REST API in
[Access control through the REST API](../advanced/access-control-api.md#projects).

## Name of a project

The name is **normalized**: `Mobile App`, `mobile_app` and
`git@github.com:acme/mobile-app.git` all give `mobile-app`. The members of a team then reach the
same project whatever they type ([rules](../advanced/projects.md#name-normalisation)).

## How a project appears

| Way | Who | Result |
|---|---|---|
| **New project** button of the **Projects** page | A person with `projects.create` | Created at once ([creating a project](#creating-a-project)) |
| A developer's agent asks for it before a review | A developer with a [personal MCP token](tokens.md#personal-mcp-and-ci-tokens) | Created at once, or waiting in **Pending projects** |
| First report saved for it | A token that reaches it (pipeline, token for **All projects**) | The project appears with this report |

The agent's request creates the project at once when the developer may create projects. The
developer then reads it. Otherwise an administrator approves it
([enrollment](../advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests)).

A project without a report shows **No report yet** until its first review.

When requests wait for a decision, the **Projects** entry of the menu shows their number, for
the users who may approve them (`projects.create`).

![The Projects page with a project requested by the agent of a developer](../assets/screenshots/projects-pending.png)

## Members

The **members** of a project are the accounts that may use it. Each one has its own rights
there: reading, writing, triage.

To manage them (permission `users.manage`):

1. Open the project and unfold the **Members** section at the bottom of the page. The people
   button of its row on the **Projects** page opens it too.
2. Type a name and choose the account in the list. It is added with the reading.
3. Choose its rights. Tick **Write the reports** if its agent saves reviews.

Each change is saved at once. Remove a member from the same list.

You can also give a project from **Users**
([roles and projects of an account](access-control.md#roles-and-projects-of-an-account)), or
approve the **Access request** filed by an agent in **Projects**.

The creator of a project, or the developer whose request was approved, gets its reading and
writing, never its triage.

Accounts that have every project are listed apart, under **Inherited from "All projects"**.
This list is read only: change their rights in **Users** or in the
[OIDC mapping](sso.md#oidc-mappings).

![The members of a project](../assets/screenshots/project-members.png)

## Gate of a project

The [gate](../review/gate.md) says whether the project passes or blocks a pipeline.

- On the **Projects** page, the **Gate** column shows the state and the number of blocking
  findings. You can sort and filter it.
- On a project page, the **Security gate** card names the policy that judges it and lists every
  rule the open findings break.
- A green (passed) or red (blocked) dot next to the project name repeats the state.

It is the gate the pipeline gets without `--fail-on`.

A rule can be: a severity threshold, too many open findings, a deadline to fix exceeded, or a
blocked category, CWE or rule. The severity threshold is the
[findings to fix](../review/policies.md#findings-to-fix) of the policy, whatever their age.
Without a policy, set it in the **Findings to fix without a policy** card of the **Security
policies** page.

## Security frameworks

The **Security frameworks** button of a project page shows where its
[default branch](#default-branch) stands, one tab per framework:

- **OWASP Top 10:2025**: the ten categories;
- **CRA (Annex I, Part I)**: the requirements of the Cyber Resilience Act on the product,
  points (2)(a) to (m).

Each requirement shows its open findings, their worst severity, the frequent CWEs, the accepted
risks and a state. Click a CWE to list its findings, on every branch.

| State | Meaning |
|---|---|
| **Open findings** | At least one open finding breaks the requirement |
| **Checked, nothing open** | No open finding, and the latest full review judged every linked checklist item |
| **Partly checked** | No open finding, but some items were not covered or could not be verified |
| **Not checked** | Nothing checked it: run a [full codebase review](#full-codebase-review) |
| **To assess by hand** | A code review cannot judge it (security updates, removal of data by the user...) |

How findings are classified and which scans count as checks:
[Security frameworks in detail](../advanced/projects.md#security-frameworks-classification).

!!! warning "Not a proof of conformity"
    The page guides the reviews. It certifies nothing: a requirement without any open finding is
    not necessarily met. The CRA also covers the risk assessment, the documentation and the
    handling of the vulnerabilities.

### Estimated risk

The top of the page rates the application from **Low** to **Critical**:

- **inherent risk**: how exposed it is, times what a compromise would cost;
- **residual risk**: the same, lowered only by what is proved.

To lower the residual risk:

1. Keep a recent full codebase review and dependency scan.
2. Fix the critical and high findings.
3. Confirm the authentication and the WAF on the [identity card](#identity-card).

Accepting a finding does not lower the risk. **Not assessable** means that a value must be
confirmed on the card: the page names which one.

The estimate changes neither the gate nor the findings, and does not replace a risk
assessment. Exact conditions: [risk computation](../advanced/projects.md#risk-computation).

### PDF report for an external auditor

To give a dated report to an auditor:

1. Click **PDF report** at the top of the **Security frameworks** page.
2. Optionally enter the recipient and the author.
3. Tick the list of findings and accepted risks, or the application URLs, only if needed.

The report is written in the language of the interface. Your browser builds it: nothing is sent
elsewhere nor kept by the Controller server.

!!! warning "Check before sending"
    Read the titles of the findings first: they may describe a flaw still open. The file is
    neither signed nor encrypted: send it through a channel that protects it.

What the report contains: [PDF report in detail](../advanced/projects.md#pdf-report-content).

## Security policy

To choose the [security policy](../review/policies.md) of a project (permission
`policies.manage`):

1. Open the project page and unfold the **Security policy** card.
2. Choose the policy in the list. The gate then applies it.

Without one, the project follows the default policy, if there is one. The card lists the rules,
including the **Findings to fix**, which also fail the gate.

To change rules for this project only, click **Override for this project**. The changed rules
show **Overridden**; the policy and its other projects keep theirs. **Back to the policy**
drops the changes, as does choosing another policy.

## Creating a project

With `projects.create`, click **New project** on the **Projects** page. The project is added to
your projects with its reading and writing, so your agent can save its reviews there.

## Renaming a project

With `projects.delete`, click the pencil on its row of the **Projects** page. The new name must
not be used yet.

Reports, findings and their triage, members, OIDC mappings, tokens and connector destinations
follow the new name.

!!! warning "Update your pipelines and agents"
    They must use the new name: the tokens no longer reach the old one.

Details: [renaming](../advanced/projects.md#renaming-and-deleting).

## Deleting a project

With `projects.delete`, click the trash on its row of the **Projects** page and confirm.

The deletion **cannot be undone**. It removes:

- its reports, findings and comments;
- the project from the users and the OIDC mappings;
- the project from the tokens.

A token that reached only this project is **revoked**: the pipeline that used it stops. The
audit log keeps the events of the project.

## Joining a project

A developer's agent may ask to join an existing project. The request waits in **Pending
projects** on the **Projects** page.

To approve it, you need `projects.create` and `users.manage`. With `users.manage` alone, you
can also give the project from [members](#members).

With `projects.autojoin`, a developer **joins at once**, without any request, with reading and
writing but never triage.
[When the request is still needed](../advanced/projects.md#joining-and-autojoin).

## Blocking the autojoin

For a sensitive project, click the lock on its row of the **Projects** page (permission
`users.manage`). Developers then file a request that waits for approval.

The project shows **Autojoin blocked**. The open lock allows it again. People who already joined
keep their access: remove them from the [members](#members) if needed.

## Identity card

The **Identity card** says what the application is and how it is reached: description, kind,
**exposure**, URLs, authentication, sensitive data and protections (WAF, CDN, API gateway).

**The agent fills it, you confirm it.** To confirm (permission `findings.triage`):

1. Open the project page and unfold the card. It is already unfolded when something waits.
2. Correct what is wrong. Add the **internal reference** and the **business criticality**,
   which only a person can give.
3. Click **Confirm the card**.

A confirmed value wins: the agent never changes it. A field left empty is not confirmed.
**None** means you checked and there is none.

**To confirm** marks the values that still come from the agent only. The **Projects** page
shows a card icon for them.

A project **exposed on the Internet** gets a badge and a filter on the **Projects** page, and
the card gives WAF recommendations. Field rules and safeguards:
[identity card rules](../advanced/projects.md#identity-card-rules).

### WAF recommendations

For an API or web application exposed on the Internet, the card lists what to put in front of
it: WAF, traffic limits, protection of administration routes... It also names the
[OWASP Core Rule Set](https://coreruleset.org/) families that filter the **open findings**.

Without a ticked **WAF**, the card strongly recommends one. **A WAF fixes nothing**: findings and
gate stay the same. Vulnerable dependencies must be upgraded.

## Full codebase review

The project page shows the **Latest full review**, the **Applied interval** with the next date,
and the [default branch](#default-branch).

To ask for a review of the whole repository (after an incident or a new rule, for instance):

1. Click the **flag** next to these values, or next to **Refresh** (permission
   `findings.triage`).
2. The agent is told at its next review and offers it to the developer.
3. To cancel, click the flag again.

**Due** shows when the periodic review is late, and the **Projects** page shows a clock. The
period comes from the [security policy](../review/policies.md#periodic-full-codebase-review);
[override the policy](#security-policy) to change it for one project.

The request is a reminder: the [gate](../review/gate.md) does not depend on it. What counts as
a full review: [full review in detail](../advanced/projects.md#full-codebase-review-rules).

### Default branch

The default branch is the one of the repository. The MCP agent reports it at the start of each
review; the [identity card](#identity-card) shows it.

To fix another branch (permission `findings.triage`), type it on the card and click **Pin**. The
agent then never changes it. Unpin it first to pin another one.

On a project that no agent reviews, such as one only scanned in CI/CD, pin it yourself.
[How it works](../advanced/projects.md#default-branch-rules).

## Points to watch

- **A pending request expires** after 7 days by default: the agent has to ask again.
- **Approving an access request** to an existing project also needs `users.manage`.
- **Deleting a project revokes its dedicated tokens**: warn the teams that use them.
- **`projects.autojoin` opens every unblocked project** and reveals which projects exist: block
  the sensitive ones.
- **A name is normalized**: `My.App` and `my-app` are the same project.
