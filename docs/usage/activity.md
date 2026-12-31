# Activity

The **Activity** page (permission `settings.manage`) shows what runs now and reloads itself every
2 seconds while it is visible. It has four sections: the activity diagram, the delegation of the
code scans, the settings of the agents and the scan engines, after an alert when no scan engine is online.

![Activity diagram: agents, pipelines, MCP servers, Controller servers and scan engines](../assets/screenshots/activity-diagram.png)

The **Audit log** button, next to **Refresh**, opens the [audit log](audit-metrics.md)
(`audit.read`). The former address `/ui/scan-engines` leads to this page.

## No scan engine online

When the engines are on (`SECREVIEW_SCAN_ENGINE_TOKEN`) but none is active, the page opens with
an alert, the ring of the Controller server node and its fallback label turn red or yellow, and
the **Activity** entry of the menu shows a warning badge, on every page:

- **red**, fallback `refuse` (default): the code scans of the pipelines, of the agents
  (`scan_codebase`) and the delegated `scan_code` are refused (503); the agents fall back to
  the rules of the MCP server, without OpenGrep. Start a scan engine, or turn on the fallback
  (switch of the [Scan engines](#scan-engines) section, marked by a yellow triangle that blinks
  for 5 seconds);
- **yellow**, fallback `local`: the Controller server runs the code scans itself.

To be alerted outside the web interface, watch the `unavailable` outcome of
[`secreview_scan_engine_requests_total`](../reference/metrics.md).

## Activity diagram

The **Activity diagram** shows the code scans running now. It also shows without any engine.
Read it from left to right:

| Column | Shows |
|---|---|
| Left | Pipelines and agents, with the occupied **slots** |
| Next | The MCP servers the agents go through |
| Middle | One circle per running Controller server process |
| Right | One circle per scan engine |

To read it:

- moving dots are scans running now;
- rings show the occupied slots; a full engine ring means a busy engine, which refuses new scans;
- a dimmed engine, or **No heartbeat**, means it is down;
- a dashed link with **Local scan** means the MCP server scans `scan_code` fragments itself;
- hover a circle to see its details.

Every element is described in
[Activity diagram in detail](../advanced/projects.md#activity-diagram-in-detail).

![Tooltip of an MCP server: its requests by family since its previous heartbeat](../assets/screenshots/activity-tooltip.png)

A legend in the top right corner gives the blue of the icons of the nodes running OpenGrep; the
other colors of the diagram are:

| Color | Means |
|---|---|
| Blue | Scans sent by the pipelines (`security-review-ci`, codebase reviews) |
| Orange | Fragments sent by `scan_code`, and the code scans of the agents (`scan_code`, `scan_diff`, `scan_changes`, `scan_codebase`) |
| Aqua | Dependency scans (`scan_dependencies`, a codebase dependency scan) |
| Violet | Reports and triage (`save_security_report`, `propose_finding_status`, `propose_opengrep_rule`, `request_project`) |
| Grey | Reads (the other tools, the prompts and the resources) |
| Yellow | An MCP server and its heartbeat (every 5 s, at once when a request of an agent starts or ends) |
| Purple | Heartbeat of the Controller server (every 5 s) |
| Green | Heartbeat of an engine (every 5 s while it scans, 30 s when idle) |
| Light green | An engine connected and idle |
| Grey (dimmed) | An engine without a recent heartbeat |

Moving dots are scans running now; rings show the occupied slots.

## Delegation of code scans

The switch **The MCP server delegates code analysis to the Controller server** sends the
fragments given to `scan_code` by the MCP servers to the Controller server address of the
**General** page ([fragment scans](../review/analysis/opengrep.md#fragment-scans-scan_code)), and
lets `scan_codebase` ask it for a
[scan ticket](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase).
It is locked while `SECREVIEW_SCANCODE_DELEGATED` is set, and needs a known Controller server
address.

## Settings of the agents

Three settings tell the agents how to scan and to write their reports:

- **The agents can run security-review-ci on the workstations** (on by default): turn it off when
  the workstations cannot run it. `scan_changes` and `scan_codebase` are withdrawn, and the agents
  scan a change with `scan_code` or `scan_diff`
  ([what changes](../review/analysis/scan-codebase.md#workstations-without-security-review-ci));
- **Largest file scanned with scan_code (lines)** (300 by default): size of the single changed file
  an agent scans with `scan_code`
  ([scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff));
- **Report language** (chosen by the agent by default): language of the replies and of the saved
  reports ([report language](../reference/prompts-tools.md#report-language)).

A change applies without restart, to the next connection, prompt or tool call. An agent already
connected keeps its instructions and its list of tools until it reconnects; a withdrawn tool then
answers with an error that sends it to `scan_diff`. Each change of the first
two is recorded in the [audit log](audit-metrics.md) (`agent_scans.changed`).

`SECREVIEW_AGENT_CI_CLIENT_ENABLED`, `SECREVIEW_SCAN_CODE_MAX_LINES` and
`SECREVIEW_REPORT_LANGUAGE` win over the page. Set them
on both servers: set on the MCP server alone, they apply but the page does not show it.

## Scan engines

The section lists the [scan engines](../advanced/architecture/scan-engine.md) enrolled with the
Controller server: name, version, state (active while its heartbeat is recent), URL, free slots,
enrollment date and last activity, never a secret.

While the engines are on, the **The Controller server scans the code itself. Turns on the
Fallback mode** switch decides what happens when no engine answers:

- **off** (default): code scans are refused (`503`), so the Controller server stays unloaded;
- **on**: the Controller server scans the code itself.

Each change is recorded in the [audit log](audit-metrics.md) (`scan_engine_fallback.changed`).
When `SECREVIEW_SCAN_ENGINE_FALLBACK` is set, it wins and the switch is locked.

**Revoke** cuts an engine at once: it receives no more scans, and enrolls again only when it
restarts. An engine that stops normally leaves by itself: there is nothing to revoke. Details:
[Scan engines: administration](../advanced/architecture/scan-engine.md#administration).
