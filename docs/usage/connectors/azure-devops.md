# Azure DevOps

The **Azure DevOps** connector creates an **Azure Boards work item** for each finding sent, on Azure
DevOps Services or Server. The variables are in
[Connectors in detail](../../advanced/connectors.md#azure-devops).

## Connection

| Field | Value |
|---|---|
| URL | The address of the organization, in HTTPS (`https://dev.azure.com/acme`), or of the collection of a server |
| **Personal access token** | A token with the *Work Items (read and write)* scope |
| **Work item type** | `Bug` by default; `Issue` with the *Basic* process, which has no *Bug* |

The account of the token only needs to create work items in the projects used. A token expires: when it
does, the sending fails and the bell says so.

## Destination

The destination of a project is the **name of the Azure DevOps project** (`Shop`), as in its address.

## Content of a work item

- **Title**: `[HIGH] shop-api: SQL injection`;
- **Description** (and **Repro Steps** of a *Bug*): the project, severity, location, rule, CWE, branch,
  commit and a link to the report, then the description, evidence and recommendation of the finding;
- **Tags**: `security-review` and `severity-<severity>`.

The texts written by the agents are shown as is: never as HTML (links, images).
