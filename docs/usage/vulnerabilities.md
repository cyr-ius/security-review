# Vulnerabilities

The **Vulnerabilities** page (`reports.read`) answers two questions:

- a new vulnerability has just been published: **which of our projects are affected?**
- is this package, or this version of it, **known to be vulnerable?**

It compares the [OSV database](../review/analysis/dependencies.md#offline-vulnerability-database-osv-format)
of the Controller server with the components of the last dependency scan of each project. A
vulnerability published after this scan is found **without scanning again**, as soon as the
database is updated.

## Vulnerable packages

The page opens on the **Packages** view: one row per package version that your projects use and that
is vulnerable.

| Column | Meaning |
|---|---|
| **Severity** | The worst of its advisories; the filter compares this one |
| **Exploitation** | Exploited vulnerability, or the highest EPSS |
| **Upgrade to** | The lowest version found without any known vulnerability that has a fix |
| **Advisories**, **Projects** | How many affect it, how many projects use it |

The exploited packages come first, then the worst severities. Unfold a row to see the projects, their
files and each advisory. When some advisories have no fix, the row says how many remain after the
upgrade.

An upgrade may change the major version: read the release notes of the package first.

## Projects affected

The **Advisories** view starts from the vulnerability. Without a search, it lists the advisories that
affect at least one of your projects, the latest published first. Click a row to unfold the projects
affected: for each one, the vulnerable version, the file, the version to upgrade to and the scan it comes from. The button in the header
of the last column unfolds or folds every advisory of the page.

The **Project** filter keeps the advisories that affect one of the projects chosen, also with a
search. The address of the page keeps it, to share or bookmark the vulnerabilities of a project.

The CVSS v3 score is shown next to the severity. An advisory without one takes the highest score
of its aliases; none is shown when they have none either (only a CVSS v4 vector, for example).

You only see the projects you may read. The status of the findings is not taken into account: a
project whose risk was accepted stays listed.

## Being told of a new critical vulnerability

After each update of the OSV database, the [bell](index.md#notifications) names the projects where
it reveals a **critical** vulnerability: a new advisory, or one that became critical.

- Only what the update changes is announced: neither the vulnerabilities already known, nor those
  of a project scanned for the first time, nor the first import of the database.
- The line disappears when you click **Mark as read**, or at the first update after the project no
  longer uses a vulnerable version.
- An update interrupted by a restart of the Controller server announces nothing: this page always
  shows the whole state.

## Which ones to fix first

Two public sources tell how likely a vulnerability is to be used against you. They are **off by
default**: on the **OSV database** page, an administrator turns on **Also download the exploitation data
(CISA KEV, EPSS)**, then clicks **Update** or waits for the next update.

| Shown | Meaning |
|---|---|
| **Exploited** | Attackers already use it: it is in the KEV catalog of the CISA |
| **EPSS 94%** | Probability that it is exploited in the next 30 days |

Fix the **Exploited** ones first, whatever their severity, then sort by **Exploitation**. A filter keeps
only the exploited ones. The bell announces them too, even for a vulnerability already known.

No badge does not mean no risk: many exploited vulnerabilities are not in the catalog. Details and
offline import: [exploitation data](../advanced/scans.md#exploitation-data-kev-and-epss).

## Searching a package or a CVE

Type in the field of the top bar: on the page itself, or from any other page after Ctrl+Shift+K,
where a CVE, a GHSA or `package@version` first offers the vulnerability database.

The **Packages** view only searches what your projects use: no result there does not mean that a version
is safe. The link under the filters runs the same search in the **Advisories** view, on the whole
database. A CVE or GHSA id opens that view directly.

In the **Advisories** view:

| Input | To |
|---|---|
| `lodash` | List the advisories of the packages whose name contains it, the exact name first |
| `lodash@4.17.20`, `log4j-core@2.14.1` | List only the advisories that affect this version (the group of a Maven artifact and the scope of an npm package may be left out) |
| `CVE-2021-44228`, `GHSA-jfh8-c2jp-5v3q` | Find an advisory by its id or one of its aliases |
| `vuln:lodash` | From any page, offer the vulnerability database only |

This search covers the whole database, including the advisories that affect none of your projects.
The view sorts by severity, exploitation or publication date and filters on the severity.

## CSV export

**Export CSV** downloads every result of the search and the filters, not only the page shown, with
one row per vulnerable component of a project. From the **Packages** view, the file has the version to
upgrade to (`upgrade`) and the advisories that remain (`unresolved`). The `status` column tells the rows apart:

| `status` | Row |
|---|---|
| `affected` | A project uses a vulnerable version of the package |
| `none_known` | The advisory was found by the search but affects no project checked |
| `not_checked` | The dependencies of the project are unknown: it may be affected |

The file is in UTF-8, separated by commas: if your spreadsheet shows a single column, import it
and choose this separator. A text a spreadsheet would run as a formula starts with an apostrophe
(`'@scope/package`). Above 5,000 advisories or 50,000 rows the export is cut, and the page says so.

## Projects not checked

A project whose dependencies are unknown **may be affected**: the page counts and names these
projects instead of presenting them as safe. To have a project checked, save its dependency scan
from its pipeline, on each change of the default branch:

```bash
security-review-ci scan-deps uv.lock web/package-lock.json --project my-project --save
```

- Only the scans saved by [`security-review-ci`](../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps)
  keep the components (up to `SECREVIEW_MAX_DEPENDENCY_INVENTORY`), not a review saved by an
  agent.
- The page reads the last scan of the default branch of the project, or of any branch when the
  default branch is unknown or was never scanned. Several scans of the same commit are added up.
- Only the exact versions are compared: scan the lockfile or an SBOM, since a range
  (`requests>=2`) has no version.
- The [purge](../advanced/database.md#retention-of-reports-without-findings) keeps these scans,
  even without findings.
- An application already in production, without a pipeline, can be checked
  from Artifactory, in the [web interface](connectors/artifactory.md) or with a
  [script](../advanced/delivered-images.md).

The publication date (**Published**) and the CVSS score are empty for the advisories imported
before version 15.15, until the next update of the database.

## REST API

A script can read the same data, for instance to watch the new advisories: see
[Vulnerabilities API](../advanced/reports/triage-api.md#vulnerabilities-api).
