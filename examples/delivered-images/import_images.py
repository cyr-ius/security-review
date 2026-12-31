#!/usr/bin/env python3
"""Import the dependencies of applications already delivered, with Artifactory, Xray or Syft.

Reads a list of images and files, gets the CycloneDX SBOM of each one, and saves one dependency scan
per project with ``security-review-ci scan-deps``. A line is one of:

- ``registry/name@sha256:... [project]``: an image, as the ``imageID`` of the Kubernetes pods;
- ``repository/path/manifest.json [project]``: an image in Artifactory (Xray only);
- ``repository/path/app-1.4.2.war [project]``: a war, ear or jar in Artifactory (Xray only).

``--list REPOSITORY`` writes this list from Artifactory, without any access to a cluster.

Nobody has to have stored an SBOM: Xray generates it from its index, or Syft (``--syft``) from the
image, whatever its registry. With both, Syft only analyzes the images for which Xray gives no SBOM.
A compiled front end keeps no trace of its npm packages: they are read from the build-info of its
image, which otherwise tells the Git commit to scan.

Environment: ``XRAY_URL`` (``https://company.jfrog.io``, the address of Artifactory and Xray) and
``XRAY_TOKEN`` to use them, and those of ``security-review-ci`` (``SECREVIEW_CONTROLLER_URL``,
``SECREVIEW_CI_TOKEN``).

Exit code: 0 = every image imported, 2 = at least one was not (see the summary).
"""

import argparse
import hashlib
import io
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

IMAGE = re.compile(r"[a-z0-9][A-Za-z0-9._:/-]*@sha256:([0-9a-f]{64})")
# No segment starts with a dot: neither ".." nor a hidden file
FILE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]*(?:/[A-Za-z0-9_][A-Za-z0-9._+:-]*)*"
    r"/(?:manifest\.json|[A-Za-z0-9_][A-Za-z0-9._+-]*\.(?:jar|war|ear))"
)
PROJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
# The components Security Review checks: the system packages of the image (rpm, deb...) are left out
APPLICATION_PURLS = tuple(
    f"pkg:{kind}/" for kind in "maven npm pypi golang cargo nuget composer gem pub hex".split()
)
COMPONENT_FIELDS = ("type", "name", "version", "purl", "scope")
MAX_BYTES = 200 * 1024 * 1024  # answer of Xray, and SBOM once unzipped
TIMEOUT = 300
SECRETS = ("XRAY_TOKEN", "SECREVIEW_CI_TOKEN")

# Calls a route of the JFrog platform: POST with a body (JSON, or the text of a query), else GET
Call = Callable[[str, dict | str | None], bytes]


class ImportFailure(Exception):
    """An image or a project that could not be imported: the others go on."""


class NoDependency(ImportFailure):
    """An SBOM without any application dependency."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse the redirects: urllib would send the token to the other host."""

    def redirect_request(self, *args: object) -> None:
        """Return no request: the redirect is raised as an HTTPError."""


def jfrog_client(url: str, token: str, cafile: str | None) -> Call:
    """Return a function that calls Xray or Artifactory and returns the bounded answer."""
    if not url.startswith("https://"):
        raise ValueError("XRAY_URL must be an https:// URL")
    base = url.rstrip("/").removesuffix("/xray") + "/"
    context = ssl.create_default_context(cafile=cafile)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )

    def call(route: str, body: dict | str | None) -> bytes:
        text = body if body is None or isinstance(body, str) else json.dumps(body)
        kind = "text/plain" if isinstance(body, str) else "application/json"
        request = urllib.request.Request(
            base + route,
            data=None if text is None else text.encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": kind},
        )
        try:
            with opener.open(request, timeout=TIMEOUT) as response:
                content = response.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise ImportFailure(f"HTTP {exc.code} from {route}") from None
        except OSError as exc:
            raise ImportFailure(f"{base} is unreachable: {exc}") from None
        if len(content) > MAX_BYTES:
            raise ImportFailure(f"the answer of {route} is too large")
        return content

    return call


def read_images(lines: Iterable[str]) -> dict[str, str]:
    """Return the project of each image or file: the one given on its line, else the name of the
    image, or the folder above the version (``.../orders/1.4.2/orders-1.4.2.war``).

    Raises:
        ValueError: If a line is neither an image with its digest (a tag may have been moved) nor
            a file, or if it needs a project.
    """
    images: dict[str, str] = {}
    for number, line in enumerate(lines, 1):
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        image = fields[0].split("://", 1)[-1]  # docker-pullable://registry/...
        segments = image.split("@")[0].split("/")
        default = segments[-1] if "@" in image else "".join(segments[-3:-2])
        project = fields[1] if len(fields) > 1 else default
        known = IMAGE.fullmatch(image) or FILE.fullmatch(image)
        if len(fields) > 2 or not known or not PROJECT.fullmatch(project):
            raise ValueError(
                f"Line {number}: expected 'registry/name@sha256:<digest> [project]' "
                "or 'repository/path/file.war (or manifest.json) [project]'"
            )
        images[image] = project.lower()
    return images


def list_delivered(call: Call, repository: str) -> list[str]:
    """Return the last version of each image, war and ear of a repository of Artifactory.

    The jars are left out: most of them are libraries, not applications.
    """
    names = [
        {"name": "manifest.json"},
        {"name": {"$match": "*.war"}},
        {"name": {"$match": "*.ear"}},
    ]
    query = json.dumps({"repo": repository, "$or": names})
    query = f'items.find({query}).include("repo","path","name","created")'
    latest: dict[str, tuple[str, str]] = {}
    for item in _json(call("artifactory/api/search/aql", query)).get("results") or []:
        path = f"{item.get('repo')}/{item.get('path')}/{item.get('name')}"
        if not FILE.fullmatch(path) or path.count("/") < 3:
            print(f"ignored, unexpected path: {ascii(path)}", file=sys.stderr)
            continue
        # .../orders/<version>/<file>: the versions of an application share the folder above
        application = path.rsplit("/", 2)[0]
        latest[application] = max(
            latest.get(application, ("", "")), (str(item.get("created")), path)
        )
    if not latest:
        raise ImportFailure(f"no image, war nor ear to read in {repository}")
    return sorted(path for _, path in latest.values())


def xray_artifacts(call: Call, image: str) -> list[dict]:
    """Return what Xray knows of an image (found by its digest) or a file (by its path)."""
    found = IMAGE.fullmatch(image)
    body = {"checksums": [found[1]]} if found else {"paths": [f"default/{image}"]}
    summary = _json(call("xray/api/v1/summary/artifact", body))
    artifacts = [artifact.get("general") or {} for artifact in summary.get("artifacts") or []]
    if not artifacts:
        raise ImportFailure("not indexed by Xray")
    return [
        artifact | {"path": str(artifact.get("path", "")).removeprefix("default/")}
        for artifact in artifacts
    ]


def xray_sbom(call: Call, artifacts: list[dict]) -> dict:
    """Return the CycloneDX SBOM Xray generates for an artifact."""
    failure = ImportFailure("not indexed by Xray")
    # The same image may be in several repositories, not all of them indexed or readable
    for artifact in artifacts:
        body = {
            "package_type": str(artifact.get("pkg_type", "")).lower(),
            "component_name": artifact.get("name"),
            "path": artifact["path"],
            "cyclonedx": True,
            "cyclonedx_format": "json",
        }
        try:
            return _unzip_sbom(call("xray/api/v2/component/exportDetails", body))
        except ImportFailure as exc:
            failure = exc
    raise failure


def build_sbom(call: Call, artifacts: list[dict]) -> dict:
    """Return the npm packages listed by the build-info of an image, as an SBOM.

    Raises:
        ImportFailure: If there is none, with the Git commit to scan when the build-info has it.
    """
    failure = ImportFailure("no application dependency in the image, and no build-info")
    for artifact in artifacts:
        try:
            build = _build_info(call, artifact["path"])
        except ImportFailure as exc:
            failure = ImportFailure(f"{failure.args[0].split(' (')[0]} ({exc})")
            continue
        packages = [
            _npm_component(dependency)
            for module in build.get("modules") or []
            if module.get("type") == "npm"
            for dependency in module.get("dependencies") or []
        ]
        if packages:
            return {"components": packages}
        source = "of its repository"
        for vcs in build.get("vcs") or []:
            # The URL may hold the credentials of the pipeline
            url = re.sub(r"//[^/]*@", "//", str(vcs.get("url", "")))
            source = ascii(f"of {url} at commit {vcs.get('revision')}").strip("'\"")
        raise ImportFailure(
            f"no npm package in the image or its build-info: scan the lockfile {source}"
        )
    raise failure


def _build_info(call: Call, path: str) -> dict:
    """Return the build-info of the build that published an artifact, from its properties."""
    storage = f"artifactory/api/storage/{urllib.parse.quote(path)}"
    properties = _json(call(f"{storage}?properties=build.name,build.number", None))
    values = properties.get("properties") or {}
    try:
        name, number = values["build.name"][0], values["build.number"][0]
    except LookupError:
        raise ImportFailure("no build.name and build.number properties") from None
    build = "/".join(urllib.parse.quote(str(value), safe="") for value in (name, number))
    return _json(call(f"artifactory/api/build/{build}", None)).get("buildInfo") or {}


def _npm_component(dependency: dict) -> dict:
    """Return the component of a dependency of a build-info (``@angular/core:17.0.0``)."""
    name, _, version = str(dependency.get("id", "")).rpartition(":")
    purl = f"pkg:npm/{urllib.parse.quote(name)}@{urllib.parse.quote(version)}"
    component = {"type": "library", "name": name, "version": version, "purl": purl}
    scopes = dependency.get("scopes") or []
    return component | ({"scope": "excluded"} if "dev" in scopes and "prod" not in scopes else {})


def _json(content: bytes) -> dict:
    """Parse a JSON object."""
    try:
        document = json.loads(content)
    except ValueError:
        document = None
    if not isinstance(document, dict):
        raise ImportFailure("unexpected answer: not a JSON object")
    return document


def _unzip_sbom(content: bytes) -> dict:
    """Return the CycloneDX document of the archive, read in memory (nothing is extracted)."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            for member in archive.infolist():
                if member.filename.endswith(".json") and member.file_size <= MAX_BYTES:
                    document = _json(archive.read(member))
                    if document.get("bomFormat") == "CycloneDX":
                        return document
    except zipfile.BadZipFile:
        raise ImportFailure("unexpected export of Xray: not a ZIP archive") from None
    raise ImportFailure("the export of Xray has no CycloneDX SBOM")


def syft_sbom(image: str) -> dict:
    """Return the SBOM of an image pulled and analyzed by Syft (after a ``docker login``)."""
    environment = {name: value for name, value in os.environ.items() if name not in SECRETS}
    command = ["syft", "scan", f"registry:{image}", "--quiet", "--output", "cyclonedx-json"]
    try:
        done = subprocess.run(command, env=environment, stdout=subprocess.PIPE, timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ImportFailure(f"Syft could not run: {type(exc).__name__}") from None
    if done.returncode:
        raise ImportFailure("Syft could not analyze the image (see its message above)")
    return _json(done.stdout)


def _components(items: object) -> Iterator[dict]:
    """Yield the components of an SBOM, nested ones included."""
    pending = list(items) if isinstance(items, list) else []
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            yield item
            nested = item.get("components")
            pending.extend(nested if isinstance(nested, list) else [])


def application_sbom(sbom: dict) -> dict:
    """Keep the application dependencies of an SBOM, and only the fields read by scan-deps: an SBOM
    of a whole image easily exceeds SECREVIEW_MAX_DEPENDENCY_CHARS.

    Raises:
        NoDependency: If there is none. Saving an empty inventory would look like a safe project.
    """
    kept = {
        item["purl"]: {key: item[key] for key in COMPONENT_FIELDS if key in item}
        for item in _components(sbom.get("components"))
        if str(item.get("purl", "")).startswith(APPLICATION_PURLS)
    }
    if not kept:
        raise NoDependency(
            "no application dependency (compiled front end?): scan the lockfile of its repository"
        )
    components = [kept[purl] for purl in sorted(kept)]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}


def save_scan(project: str, files: list[Path], branch: str) -> None:
    """Save one dependency scan with all the images of a project: the last scan is its inventory."""
    environment = {name: value for name, value in os.environ.items() if name != "XRAY_TOKEN"}
    command = ["security-review-ci", "scan-deps", *map(str, files), "--project", project]
    command += ["--branch", branch, "--no-git", "--save", "--require-database"]
    # 1 = saved, with blocking findings: expected here
    if subprocess.run(command, env=environment).returncode not in (0, 1):
        raise ImportFailure("security-review-ci refused the scan (see its message above)")


def dependencies(image: str, call: Call | None, syft: bool) -> dict:
    """Return the application dependencies of an image or a file, from the first source that has
    them: Xray, Syft, then the build-info for a compiled front end."""
    artifacts: list[dict] = []
    is_image = "@" in image
    if not call and not is_image:
        raise ImportFailure("a path of Artifactory needs Xray")
    try:
        if call:
            artifacts = xray_artifacts(call, image)
        sbom = xray_sbom(call, artifacts) if call else syft_sbom(image)
    except ImportFailure as exc:
        if not (call and syft and is_image):
            raise
        print(f"{image}: {exc}, trying Syft", file=sys.stderr)
        sbom = syft_sbom(image)
    try:
        return application_sbom(sbom)
    except NoDependency:
        if not (call and artifacts):
            raise
        return application_sbom(build_sbom(call, artifacts))


def import_images(
    images: dict[str, str],
    call: Call | None,
    branch: str,
    syft: bool = False,
    dry_run: bool = False,
) -> list[str]:
    """Import the images project by project and return what could not be imported.

    ``call`` is the client of the JFrog platform, None to analyze every image with Syft.
    """
    failures: list[str] = []
    projects: dict[str, dict[str, dict]] = {}
    incomplete: set[str] = set()
    for image, project in images.items():
        try:
            document = dependencies(image, call, syft)
        except ImportFailure as exc:
            failures.append(f"{project}: {image}: {exc}")
            incomplete.add(project)
            continue
        print(f"{project}: {image}: {len(document['components'])} dependencies")
        name = re.sub(r"[^A-Za-z0-9._-]", "-", image.split("@")[0].rsplit("/", 1)[-1])
        found = IMAGE.fullmatch(image)
        digest = found[1] if found else hashlib.sha256(image.encode()).hexdigest()
        projects.setdefault(project, {})[f"{name}-{digest[:12]}.cdx.json"] = document
    if dry_run:
        return failures
    for project, documents in sorted(projects.items()):
        with tempfile.TemporaryDirectory() as directory:
            files = [Path(directory, name) for name in documents]
            for file in files:
                file.write_text(json.dumps(documents[file.name]), encoding="utf-8")
            try:
                save_scan(project, files, branch)
            except ImportFailure as exc:
                failures.append(f"{project}: {exc}")
                continue
        if project in incomplete:
            print(f"{project}: saved without the images listed below", file=sys.stderr)
    return failures


def main(argv: list[str] | None = None) -> int:
    """Run the import and return the exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("images", nargs="?", help="list of images and files (-: stdin)")
    parser.add_argument(
        "--list",
        action="append",
        metavar="REPOSITORY",
        help="print the last version of each image and war of an Artifactory repository, and stop",
    )
    parser.add_argument("--branch", default="production", help="branch of the reports")
    parser.add_argument("--cafile", help="CA bundle used to verify the certificate of Xray")
    parser.add_argument(
        "--syft", action="store_true", help="use Syft without Xray, or when it has no SBOM"
    )
    parser.add_argument("--dry-run", action="store_true", help="read the SBOMs, save nothing")
    args = parser.parse_args(argv)
    try:
        url, token = os.environ.get("XRAY_URL"), os.environ.get("XRAY_TOKEN")
        if bool(url) != bool(token):
            raise ValueError("Xray needs both XRAY_URL and XRAY_TOKEN")
        if not url and not (args.syft or args.list):
            raise ValueError("Set XRAY_URL and XRAY_TOKEN to use Xray, or give --syft")
        call = jfrog_client(url, token, args.cafile) if url and token else None
        if args.list:
            if not call or args.images:
                raise ValueError("--list needs XRAY_URL and XRAY_TOKEN, and no list of images")
            for repository in args.list:
                print("\n".join(list_delivered(call, repository)))
            return 0
        if not args.images:
            raise ValueError("Give the list of images, or --list REPOSITORY to write it")
        source = sys.stdin.read() if args.images == "-" else Path(args.images).read_text("utf-8")
        images = read_images(source.splitlines())
        if not images:
            raise ValueError("The list of images is empty")
    except (ImportFailure, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    failures = import_images(images, call, args.branch, args.syft, args.dry_run)
    for failure in failures:
        print(f"NOT IMPORTED {failure}", file=sys.stderr)
    return 2 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
