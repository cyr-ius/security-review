# Notifications (Slack, Teams, e-mail, webhook)

A **notification connector** sends the [notifications of the bell](../index.md#notifications) to a
channel of your teams: a failed OSV update, a new critical vulnerability... It never sends a finding.

| Connector | Receives |
|---|---|
| **Slack / Mattermost** | A message in the channel of an incoming webhook |
| **Microsoft Teams** | A card in the channel of a workflow |
| **E-mail** | A plain text e-mail, through your SMTP server |
| **Webhook** | A JSON document, for your own tool |

## Connection

1. Create the webhook of the channel and copy its address:
    - Slack or Mattermost: an **incoming webhook**;
    - Teams: in the **Workflows** app, a workflow that posts to a channel **when a webhook request is
      received**, open to anyone who has its address.
2. On the **Connectors** page, open the settings of the connector and paste it in **URL**.
3. Choose the **Lowest level sent**: **Urgent** (default), **Warnings and above** or **Everything**.
4. Click **Send a test message**, save, then switch the connector on.

The address of a webhook is a **secret**: whoever has it can write in the channel. It is never shown
again (`***`).

| Level | Examples |
|---|---|
| **Urgent** | New critical or exploited vulnerabilities, security update of Security Review, failed OSV update |
| **Warnings and above** | Tokens about to expire, findings a connector could not send |
| **Everything** | New version, proposals of the agents awaiting a decision |

## E-mail

| Field | Value |
|---|---|
| **URL** | `smtp://smtp.acme.example` (STARTTLS, port 587) or `smtps://smtp.acme.example` (TLS, port 465) |
| **Username**, **Password** | The sending account; both empty if the server asks for none |
| **Sender** | The address the e-mails come from |
| **Recipients** | One or more addresses, separated by commas; prefer a team mailbox |

The server must offer encryption: nothing is ever sent in clear.

## A channel for a project

By default, every message goes to the destination of the connection. In the **Projects** tab, give a
project its own webhook, or its own recipients: its new critical vulnerabilities go there instead.

## What a message says

```text
🚨 New critical vulnerabilities in shop-api: 2
Open Security Review
```

A message holds what happened, a number, the names of the projects and a link. It never names a
vulnerability nor quotes code: sign in to read the details. The messages are in English.

Each notification is sent **once**, within a few minutes. It is sent again only if the problem comes
back after it was settled.

## If a message is not sent

The card of the connector shows the reason, and the bell tells the administrators. The Controller
server retries a few times; saving the connection or a destination starts again at once.

The signature of the JSON document, the variables and the limits are in
[Connectors in detail](../../advanced/connectors.md#notifications).
