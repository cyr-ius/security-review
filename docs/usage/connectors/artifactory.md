# Artifactory

The **Artifactory** connector works the other way round: it sends nothing, it **imports the
dependencies of the applications already delivered**. A project without a pipeline then gets an
inventory, which the [**Vulnerabilities**](../vulnerabilities.md) page compares with every new
advisory.

It reads Artifactory and **JFrog Xray**, which generates the SBOM of a version on request: no SBOM
has to be stored, and nothing is downloaded but this SBOM. Without Xray, or for hundreds of
applications at once, use the
[import script](../../advanced/delivered-images.md).

## Connection

An administrator fills in the **Connection** tab of the card, then **Test the connection**, which
checks both Artifactory and Xray:

| Field | Value |
|---|---|
| URL | The address of the JFrog platform, over HTTPS (`https://acme.jfrog.io`), without `/artifactory` nor `/xray` |
| **Access token** | A token with the *Read* permission on the repositories below and on the builds. No other right is needed |
| **Repositories** | The repositories of the versions put into production, separated by commas (`docker-prod-local, libs-release-local`), 20 at most. No other one is read. They must be indexed by Xray |

Then switch the connector on.

## Linking the applications

In the **Projects** tab, an administrator links each project to the applications it delivers (10 at
most): search part of the path (`acme/orders`), choose the application, then the project.
When the project does not exist yet, choose **+ New project…** (`projects.create` permission) and give
it the name of its Git repository: its next reviews then reach the same project.

An application is the folder that holds its versions:

| Delivery | Application | Version |
|---|---|---|
| Image | `docker-prod-local/acme/orders` | `1.4.2` |
| war, ear or jar in the Maven layout | `libs-release-local/com/acme/orders` | `1.4.2` |

Only administrators search the repositories: the members of a project see nothing of Artifactory
but the versions of its own applications.

## Importing the version in production

The page of the project then shows the **Delivered applications** card. A member who may save
reports (`reports.write`):

1. clicks **Choose the versions**;
2. chooses the version in production of **each** application;
3. clicks **Import**.

The import saves one dependency scan of the project, on the branch `production`, which becomes its
inventory. Import again after each delivery: Artifactory does not know which version runs, so
nothing is imported on its own.

- **All or nothing**: when the dependencies of one application cannot be read, nothing is saved. A
  partial inventory would look like a safe project.
- **The system packages** of an image (rpm, deb...) are left out: Security Review does not check
  them.
- **The last dependency scan of a project is its inventory**, whatever its source. Once the project
  has a pipeline that runs `scan-deps`, stop importing, or use a separate project.

## Compiled front ends (Angular...)

The image of a compiled front end holds no npm package any more. The import then reads them from
the **build-info** of the image, when its pipeline published one with its npm module.

Otherwise, the import is refused, with the Git repository and commit when the build-info has them:
scan this commit with [`security-review-ci scan-deps`](../../advanced/architecture/ci.md).

## When it fails

| Message | Cause |
|---|---|
| `not_indexed` | Xray has not indexed this version: index its repository, or the version is too old for the retention of Xray |
| `no_dependency` | No application dependency in this version, nor in its build-info |
| `in_progress` | Another import is running: try again in a moment |
| `disabled`, `not_configured` | The connector is switched off, or its connection is incomplete |
| `not_listed` | The repository is not in the list of the connection |

The variables, the limits and the REST API are in
[Connectors in detail](../../advanced/connectors.md#artifactory).
