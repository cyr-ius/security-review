# Harbor

The **Harbor** connector sends nothing: like [Artifactory](artifactory.md), it **imports the dependencies
of the images already delivered**. A project without a pipeline then gets an inventory, which the
[**Vulnerabilities**](../vulnerabilities.md) page compares with every new advisory.

It reads the SBOM that Harbor generated for each image (Harbor 2.11 or later). The image itself is never
downloaded.

## Before you start

In each Harbor project that receives the images put into production:

1. tick **SBOM generation** in the **Configuration** tab: the images pushed from then on get their SBOM;
2. for an image already there, select it and click **Generate SBOM**;
3. create a **robot account** with the *read* permissions on repositories, artifacts and artifact
   additions (*list* too for the first two).

## Connection

An administrator fills in the **Connection** tab of the card, clicks **Test the connection**, then
switches the connector on:

| Field | Value |
|---|---|
| URL | The address of Harbor, over HTTPS (`https://harbor.acme.example`) |
| **Robot account** | Its full name, prefix included (`robot$secreview`) |
| **Secret** | The secret shown when the account was created |
| **Harbor projects** | The projects to read, separated by commas (`prod, shared`), 20 at most. No other one is read |

## Linking the applications

It works [as for Artifactory](artifactory.md#linking-the-applications): in the **Projects** tab, an
administrator links each project to its applications, one by one or many at once, and decides the requests
of the members.

An application is a repository with its Harbor project, a version is a tag:

| Application | Version |
|---|---|
| `prod/acme/orders` | `1.4.2` |

**Version in production** may be:

| Choice | When to use it |
|---|---|
| **Chosen by hand** (default) | Harbor does not tell which version runs |
| **Last version delivered** | The project only receives the images put into production |
| **Label…** | The pipeline adds a label of Harbor to the image in production (`production`). The last image that has it wins |

Only the last 100 tagged images of an application are read.

## Importing the version in production

On the page of the project, as
[for Artifactory](artifactory.md#importing-the-version-in-production). A project may have applications of
both: they are imported together.

- For an image built for several platforms, the one for `linux/amd64` is read, else the first one.
- The system packages are left out.
- The image of a compiled front end (Angular...) holds no npm package any more: its import is refused. Scan
  its lockfile with [`security-review-ci scan-deps`](../../advanced/architecture/ci.md).

## When it fails

| Message | Cause |
|---|---|
| `not_indexed` | Harbor has no SBOM of this image: generate it, then import again |
| `no_dependency` | No application dependency in this image |
| `not_listed` | The Harbor project is not in the list of the connection |
| `auth` | The secret is wrong or expired, or the robot account lacks a permission |

The variables and the limits are in [Connectors in detail](../../advanced/connectors.md#harbor).
