# Connectors

A **connector** sends the findings to another tool of your teams: a ticket in **Jira**,
**ServiceNow**, **GitHub**, **GitLab** or **Azure DevOps**, an entry in a vulnerability register, an item in an internal tracker... What the
connector creates in that tool is the **record** of the finding.

| Connector | Record | Page |
|---|---|---|
| Jira (Cloud or Data Center) | Issue | [Jira](jira.md) |
| ServiceNow | Incident (or a record of another table) | [ServiceNow](servicenow.md) |
| GitHub (github.com or Enterprise Server) | Issue | [GitHub](github.md) |
| GitLab (gitlab.com or self-managed) | Confidential issue | [GitLab](gitlab.md) |
| Azure DevOps (Services or Server) | Azure Boards work item | [Azure DevOps](azure-devops.md) |
| Third party | Whatever the connector creates | [Third-party connectors](third-party.md) |

The [**Slack / Mattermost**, **Microsoft Teams**, **E-mail** and **Webhook**](notifications.md) connectors send notifications instead of
findings.

The [**Artifactory**](artifactory.md) and [**Harbor**](harbor.md) connectors go the other way: they import the dependencies of the
applications already delivered. The rest of this page is about sending findings.

The variables, the guarantees and the REST API are in
[Connectors in detail](../../advanced/connectors.md).

![The Connectors page: Jira switched on, ServiceNow to configure](../../assets/screenshots/connectors-list.png)

## Enabling

The **Connectors** page (Administration) shows one card per connector, with its state
(**Inactive**, **To configure**, **Active**), its number of projects, a **switch** and a
**gear** for its settings:

1. **Connection** tab: the address of the tool and the account to use, then **Test the
   connection**;
2. **Projects** tab: for each project, its **destination** in the tool (a Jira project key, a
   ServiceNow assignment group...) and its **Automatic sending** (**By hand only**, or from a
   severity: **high and above**...);
3. the switch enables the connector.

Every connector is **off by default**: nothing leaves until an administrator enables it.

## Sending a finding

- **By hand**: a person who may triage the project sees a **Send to Jira** button (one per
  connector) on each finding of a project that has a destination. Once the record exists, the
  finding shows its key, linked to the record.
- **Automatically**: the findings of the project at or above its severity are sent every few
  minutes, the most severe first.

A finding reported again by a later report reuses the record of the first occurrence: no
duplicate is created.

## When a ticket is closed

By default, nothing happens in Security Review. In the **Connection** tab, **When a ticket is closed**
may be set to **Propose the finding as fixed**: the Controller server then reads the tickets again every
hour, and a closed one leaves a **proposal** on its finding.

A person [applies or rejects it](../triage.md), as for the proposal of an agent: a closed ticket does not
prove that the code is fixed. A rejected proposal only comes back if the ticket is reopened, then closed
again.

## Points to watch

- **The record never decides**: closing it changes no status, it may only
  [propose one](#when-a-ticket-is-closed).
- **Use an account with few rights** in the tool: creating records is enough.
- **The secrets are never shown again** (`***`): leave `***` to keep the stored one. Changing
  the address of the tool asks for its secrets again.
- **A failure** (refused credentials, unknown project...) is shown on the finding with its
  reason; the automatic sending retries a few times.
- **Only the Controller server** connects to these tools; the operator may lock every connector off.
