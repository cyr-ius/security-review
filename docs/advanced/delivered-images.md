# Applications already delivered

An application delivered before Security Review was set up has no pipeline that scans it. The
example script
[`import_images.py`](https://github.com/sec-review/security-review/blob/master/examples/delivered-images/import_images.py)
gives it a dependency inventory from what was delivered (image, war...), without its pipeline: the
[**Vulnerabilities**](../usage/vulnerabilities.md) page then tells which of these applications a new
vulnerability affects.

**No SBOM has to be stored**, the script gets the one of each image from:

- **JFrog Xray**, which generates it on request from its index, without downloading the image;
- **[Syft](https://github.com/anchore/syft)**, which downloads the image and analyzes it, whatever
  its registry (Harbor, Nexus, GitLab, Artifactory without Xray...).

It is a script to run yourself: use it without Xray, or for many applications at once. With
Artifactory and Xray, the [Artifactory connector](../usage/connectors/artifactory.md) imports the
versions in production of a project from the web interface; so does the
[Harbor connector](../usage/connectors/harbor.md) with the SBOMs of Harbor.

## What an image tells

| Application | In the image | To do |
|---|---|---|
| Java (executable jar, war) | The dependencies, transitive ones included | Import the image or the war |
| Angular, compiled and served by a web server (nginx, httpd...) | Compiled JavaScript: **no npm package can be identified** | Import the image: the script looks for the packages in its build-info ([see below](#angular-applications)) |

- The system packages (rpm, deb...) are left out: Security Review does not check them. Keep
  following them with your image scanner.
- An SBOM lists dependencies, not code: a review of the code needs the repository.

## Prerequisites

- Python 3.11 or later, `security-review-ci` ([installation](architecture/ci.md#installation)).
- One of the two:
    - Artifactory and Xray: the repositories indexed, and an access token with the **Read**
      permission on the repositories and the builds;
    - Syft: the `syft` command, and read access to the registry (`docker login`).
- A [`ci` token](architecture/ci.md#ci-token-and-visible-projects) allowed on **all** the projects to
  import. Creating the token creates the missing projects.
- An [advisory database](../review/analysis/dependencies.md#offline-vulnerability-database-osv-format)
  with the `Maven` and `npm` ecosystems.

## 1. List the applications

### From Artifactory

No access to the cluster is needed:

```bash
export XRAY_URL=https://company.jfrog.io XRAY_TOKEN=<token>
python3 import_images.py --list docker-prod-local --list libs-release-local > images.txt
```

The list has the last version delivered of each image, war and ear. **Read it before the import**:
Artifactory does not know which version runs.

- Give the repository that receives the versions put into production, not the one of every build.
- Correct the version of a line if an older one is in production, and remove what is no longer used.
- The jars are not listed, most of them being libraries: add the line of an executable jar.

### From the cluster

With access to Kubernetes, the list is exact. `oc` takes the same arguments:

```bash
kubectl get pods -n my-namespace \
  -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}' \
  | sort -u > images.txt
```

`imageID` holds the digest of the image that really runs, which a tag does not guarantee.

### Name of the project

The project is the name of the image, or the folder above the version. Add another name at the end of
the line if the repository is called differently:

```text
docker-prod-local/acme/orders/1.4.2/manifest.json
libs-release-local/com/acme/billing-war/2.0.1/billing-war-2.0.1.war billing
registry.example.com/docker-prod/acme/stock-img@sha256:<digest> stock
```

Use the name of the Git repository: the pipeline will later continue the same project. Several images
of one project are saved in a single scan.

## 2. Import

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com SECREVIEW_CI_TOKEN=<ci token>

python3 import_images.py images.txt --dry-run   # reads the SBOMs, saves nothing
python3 import_images.py images.txt
python3 import_images.py images.txt --syft      # without Xray: unset both XRAY_ variables
# exit code: 0 = every image imported, 2 = at least one was not (listed as NOT IMPORTED)
```

| Option | Effect |
|---|---|
| `--list` | Print the last versions of an Artifactory repository, import nothing; repeat the option |
| `--branch` | Branch of the reports (`production` by default) |
| `--syft` | Analyze with Syft every image without `XRAY_URL`, else only those for which Xray gives no SBOM |
| `--cafile` | CA that signed the certificate of Xray |
| `--dry-run` | Count the dependencies found, save nothing |

- **Not indexed by Xray**: index the repository in Xray, or add `--syft`. Syft only reads the lines of
  images with their digest (`@sha256:`), not the paths of Artifactory.
- **Image without any application dependency**: it is reported and not saved, since an empty
  inventory would look like a safe application.
- The findings count in the [gate](../review/gate.md) of the project, like those of any saved scan.
- Run the import again after each delivery, until the pipeline of the application
  [scans its dependencies](architecture/ci.md): the scans of the default branch, when it is known,
  then replace those of `production`.

## Angular applications

The npm packages are not in the image, but the build-info its pipeline published in Artifactory may
have them. The script finds it with the `build.name` and `build.number` properties of the image:

| Build-info | Result |
|---|---|
| With an npm module (`jf npm ci` in the build) | The packages are imported, `package-lock.json` is not needed |
| With the Git revision only (`jf rt build-add-git`) | `NOT IMPORTED`, with the repository and the commit to scan |
| None | `NOT IMPORTED`: find the tag delivered in the repository |

The build-info must be in the default repository, not in the one of a JFrog project.

In the last two cases, take the `package-lock.json` at the commit or the tag delivered, without
installing anything:

```bash
git -C orders-web show v1.4.2:package-lock.json > package-lock.json
security-review-ci scan-deps package-lock.json --project orders-web \
  --branch production --no-git --save --require-database
```

If the front end and the back end share a project, send their files in **one** `scan-deps` command:
two scans without a commit are not added up, only the last one is the inventory of the project.

An image that runs Node.js also contains the packages of `npm` itself: the script finds
dependencies there, but not those compiled into the Angular application.
