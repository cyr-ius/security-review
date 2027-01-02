"""Import of the delivered applications from Artifactory and Harbor, against fake registries."""

import base64
import io
import json
import urllib.error
import zipfile
from urllib.parse import unquote, urlsplit

import pytest
from conftest import known_projects, make_user
from starlette.testclient import TestClient
from test_advisories import osv
from test_depscan import load
from test_web_api import USER_PASSWORD, auth, secured, ui_dir, web_sessions  # noqa: F401

from security_review.connectors import imports, registry, transport
from security_review.deps import exposure

TOKEN = "jfrog-test-token-not-real"
CONNECTION = {
    "url": "https://jfrog.acme.example",
    "token": TOKEN,
    "repositories": "docker-prod, libs-release",
}
ORDERS = "docker-prod/acme/orders"
BILLING = "libs-release/com/acme/billing"
WEB = "docker-prod/acme/web"
OLD_WEB = "docker-prod/acme/old-web"


def _maven(name: str, version: str) -> dict:
    return {"name": name, "version": version, "purl": f"pkg:maven/org.acme/{name}@{version}"}


class JFrog:
    """Answers of Artifactory and Xray, as their documentation describes them."""

    files = {
        f"{ORDERS}/1.9.0/manifest.json": [_maven("core", "1.0")],
        f"{ORDERS}/1.10.0/manifest.json": [_maven("core", "2.0")],
        f"{BILLING}/3.1/billing-3.1.war": [_maven("util", "1.0")],
        f"{WEB}/5/manifest.json": [],
        f"{OLD_WEB}/4/manifest.json": [],
    }

    # Promoted to production, among the properties of the files
    production = (f"{ORDERS}/1.9.0/manifest.json",)

    def __init__(self) -> None:
        self.requests: list = []

    def open(self, request, timeout):
        self.requests.append(request)
        assert request.get_header("Authorization") == f"Bearer {TOKEN}"
        parts = urlsplit(request.full_url)
        assert parts.netloc == "jfrog.acme.example"
        answer = self.answer(unquote(parts.path), request.data)
        if answer is None:
            raise urllib.error.HTTPError(request.full_url, 404, "", {}, io.BytesIO(b"{}"))
        return io.BytesIO(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    def answer(self, path, data):
        if path == "/artifactory/api/search/aql":
            rows = [
                dict(zip(("repo", "path"), file.split("/", 1), strict=True)) for file in self.files
            ]
            for day, row in enumerate(rows):
                row["path"], row["name"] = row["path"].rsplit("/", 1)
                row["created"] = f"2025-01-0{day + 1}T00:00:00.000Z"
            # The filter of the path is the one of the query, the rest is checked by the caller
            query = json.loads(data.decode().split("items.find(")[1].split(").include")[0])
            wanted = [c["path"]["$match"].strip("*") for c in query["$and"] if "path" in c]
            found = [r for r in rows if all(w in r["path"] + "/" for w in wanted)]
            if any(c.get("@env") == {"$eq": "prod"} for c in query["$and"]):
                paths = [f"{r['repo']}/{r['path']}/{r['name']}" for r in found]
                found = [r for r, p in zip(found, paths, strict=True) if p in self.production]
            return {"results": found[::-1]}
        if path == "/xray/api/v1/system/version":
            return {"xray_version": "3.140.0"}
        if path == "/xray/api/v1/summary/artifact":
            [name] = json.loads(data)["paths"]
            general = {"name": "x:1", "pkg_type": "Docker", "path": name}
            return {"artifacts": [{"general": general}]}
        if path == "/xray/api/v2/component/exportDetails":
            system = {"name": "bash", "purl": "pkg:rpm/redhat/bash@5.1"}
            jar = {"name": "app.jar", "components": self.files[json.loads(data)["path"]]}
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as content:
                sbom = {"bomFormat": "CycloneDX", "components": [system, jar]}
                content.writestr("sbom.json", json.dumps(sbom))
            return archive.getvalue()
        if path.startswith("/artifactory/api/storage/"):
            number = path.split("/")[-2]
            return {"properties": {"build.name": ["acme web"], "build.number": [number]}}
        if path.startswith("/artifactory/api/build/acme web/"):
            packages = [
                {"id": "@angular/core:17.0.0", "scopes": ["prod"]},
                {"id": "vite:5.0.0", "scopes": ["dev"]},
            ]
            modules = [{"type": "npm", "dependencies": packages}] if path.endswith("/5") else []
            vcs = [{"url": "https://ci:s3cret@git.acme.example/web.git", "revision": "abc123"}]
            return {"buildInfo": {"modules": modules, "vcs": vcs}}
        return None


@pytest.fixture
def jfrog(monkeypatch) -> JFrog:
    """The fake platform, reached by the client of the connection."""
    platform = JFrog()
    monkeypatch.setattr(transport, "_opener", lambda settings: platform)
    imports._status_cache.clear()
    return platform


@pytest.fixture
def client(web_sessions, jfrog, tmp_path) -> TestClient:  # noqa: F811
    """The controller with the source configured and switched on, and two projects."""
    load(
        osv("GHSA-core", ecosystem="Maven", package="org.acme:core", fixed="2.0"),
        osv("GHSA-vite", ecosystem="npm", package="vite", fixed="5.1.0"),
        tmp_path=tmp_path,
    )
    source = "/api/v1/settings/connectors/artifactory"
    admin = auth("admin")
    assert web_sessions.put(source, headers=admin, json=CONNECTION).status_code == 200
    assert web_sessions.post(f"{source}/test", headers=admin, json={}).json()["ok"] is True
    # Off until an administrator switches it on
    search = "/api/v1/artifacts/applications?search=orders"
    assert web_sessions.get(search, headers=admin).status_code == 409
    switched = web_sessions.put(f"{source}/enabled", headers=admin, json={"enabled": True})
    assert switched.status_code == 200
    known_projects("shop", "secret", "web", "old-web")
    return web_sessions


def link(client, project: str, application: str):
    body = {"application": application}
    return client.post(f"/api/v1/projects/{project}/artifacts", headers=auth("admin"), json=body)


def member(client, *projects: str) -> dict[str, str]:
    """Session of a user who may save reports on these projects only."""
    make_user("dev", USER_PASSWORD, "reviewer", projects=list(projects))
    body = {"username": "dev", "password": USER_PASSWORD}
    session = client.post("/api/v1/auth/login", json=body).json()["session"]
    return {"Authorization": f"Bearer {session}"}


def test_a_member_imports_the_versions_in_production_of_its_project(client):
    admin = auth("admin")
    found = client.get("/api/v1/artifacts/applications?search=orders", headers=admin).json()
    assert [(item["application"], item["latest"]) for item in found] == [(ORDERS, "1.10.0")]
    assert link(client, "shpo", ORDERS).status_code == 404  # mistyped: no project is made up
    orders, billing = link(client, "shop", ORDERS), link(client, "shop", BILLING)
    assert (orders.status_code, billing.status_code) == (201, 201)
    assert link(client, "shop", ORDERS).status_code == 422  # already linked
    dev = member(client, "shop")
    url = "/api/v1/projects/shop/artifacts"
    assert client.get(url, headers=dev).json()["importable"] is True
    listed = client.get(f"{url}/{orders.json()['id']}/versions", headers=dev).json()
    assert [item["version"] for item in listed] == ["1.10.0", "1.9.0"]

    # Every application at once: the last scan alone is the inventory of the project
    old = f"{ORDERS}/1.9.0/manifest.json"
    war = f"{BILLING}/3.1/billing-3.1.war"
    assert client.post(f"{url}/import", headers=dev, json={"versions": [old]}).status_code == 422
    saved = client.post(f"{url}/import", headers=dev, json={"versions": [old, war]})
    assert saved.status_code == 201, saved.text
    assert (saved.json()["components"], saved.json()["vulnerabilities"]) == (2, 1)
    report = client.get(f"/api/v1/reports/{saved.json()['report_id']}", headers=dev).json()
    assert (report["review_type"], report["branch"]) == ("dependency-scan", "production")
    assert report["findings"][0]["file_path"] == f"{ORDERS}/bom.json"
    [advisory] = exposure.list_vulnerabilities({"shop"})["advisories"]
    assert advisory["advisory_id"] == "GHSA-core"
    applications = client.get(url, headers=dev).json()["applications"]
    assert {item["imported_path"] for item in applications} == {old, war}


def test_a_member_only_reaches_the_applications_of_its_projects(client, jfrog):
    link(client, "shop", ORDERS)
    other = link(client, "secret", BILLING).json()["id"]
    dev = member(client, "shop")
    sent = len(jfrog.requests)

    assert client.get("/api/v1/projects/secret/artifacts", headers=dev).status_code == 404
    for project in ("shop", "secret"):  # its own project does not give the link of another one
        path = f"/api/v1/projects/{project}/artifacts/{other}/versions"
        assert client.get(path, headers=dev).status_code == 404
    body = {"versions": [f"{BILLING}/3.1/billing-3.1.war"]}
    refused = client.post("/api/v1/projects/shop/artifacts/import", headers=dev, json=body)
    assert refused.status_code == 422
    assert client.get("/api/v1/artifacts/links", headers=dev).status_code == 403
    path = "/api/v1/artifacts/applications?search=acme"
    assert client.get(path, headers=dev).status_code == 403
    assert (
        client.post(
            "/api/v1/projects/shop/artifacts", headers=dev, json={"application": BILLING}
        ).status_code
        == 403
    )
    # A reader sees the applications but imports nothing
    reader = auth("reader")
    assert (
        client.get("/api/v1/projects/shop/artifacts", headers=reader).json()["importable"] is False
    )
    path = "/api/v1/projects/shop/artifacts/import"
    assert client.post(path, headers=reader, json=body).status_code == 403
    # A repository the connection does not list is never read, even by an administrator
    assert link(client, "shop", "hr-private/acme/payroll").status_code == 422
    assert len(jfrog.requests) == sent


def test_a_compiled_front_end_is_read_from_its_build_info_or_not_at_all(client):
    link(client, "web", WEB)
    link(client, "old-web", OLD_WEB)
    dev = member(client, "web", "old-web")

    def run(project, path):
        url = f"/api/v1/projects/{project}/artifacts/import"
        return client.post(url, headers=dev, json={"versions": [path]})

    saved = run("web", f"{WEB}/5/manifest.json")
    assert saved.status_code == 201, saved.text
    assert (saved.json()["components"], saved.json()["vulnerabilities"]) == (2, 1)

    # An empty inventory would look like a safe project: the commit to scan is given instead
    refused = run("old-web", f"{OLD_WEB}/4/manifest.json")
    assert refused.status_code == 422
    assert "https://git.acme.example/web.git at commit abc123" in refused.json()["detail"]
    assert "s3cret" not in refused.text
    assert exposure.list_vulnerabilities({"old-web"})["projects_unchecked"] == ["old-web"]


def test_nothing_is_ever_sent_to_a_source():
    assert "artifactory" not in registry.connectors()
    with pytest.raises(LookupError):
        registry.get("artifactory")


def test_the_project_is_told_when_another_version_is_in_production(client, jfrog):
    admin, dev = auth("admin"), member(client, "shop")
    url = "/api/v1/projects/shop/artifacts"
    linked = link(client, "shop", ORDERS).json()["id"]

    def state():
        [found] = client.get(f"{url}/status", headers=dev).json()
        return found["outdated"], found["production"] and found["production"]["version"]

    assert state() == (False, None)  # nothing imported yet
    path = f"{ORDERS}/1.9.0/manifest.json"
    saved = client.post(f"{url}/import", headers=dev, json={"versions": [path]})
    assert saved.status_code == 201, saved.text
    sent = len(jfrog.requests)
    assert state() == (True, None)  # 1.10.0 was delivered since
    assert len(jfrog.requests) == sent  # the page of a project does not query it at each visit

    # The property says 1.9.0 still runs, whatever was delivered since
    rule = {"production_rule": "env=prod"}
    assert client.put(f"{url}/{linked}", headers=dev, json=rule).status_code == 403
    assert client.put(f"{url}/{linked}", headers=admin, json=rule).status_code == 200
    assert state() == (False, "1.9.0")
    listed = client.get(f"{url}/{linked}/versions", headers=dev).json()
    assert [item["version"] for item in listed if item["production"]] == ["1.9.0"]
    bad = {"production_rule": 'env=prod"}'}
    assert client.put(f"{url}/{linked}", headers=admin, json=bad).status_code == 422


def test_the_applications_without_a_project_are_listed_with_a_name(client):
    admin = auth("admin")
    link(client, "shop", ORDERS)
    found = client.get("/api/v1/artifacts/unlinked", headers=admin).json()
    names = {item["application"]: item["suggested_project"] for item in found["applications"]}
    assert names == {BILLING: "billing", WEB: "web", OLD_WEB: "old-web"}
    paths = [f"{WEB}/5/manifest.json", f"{BILLING}/3.1/billing-3.1.war"]
    url = "/api/v1/artifacts/repository-names"
    named = client.post(url, headers=admin, json={"versions": paths}).json()
    # The build-info names the Git repository, without the credentials of its URL
    assert [item["repository"] for item in named] == ["web", "web"]
    dev = member(client, "shop")
    assert client.get("/api/v1/artifacts/unlinked", headers=dev).status_code == 403
    assert client.post(url, headers=dev, json={"versions": paths}).status_code == 403


def test_a_member_requests_an_application_and_an_administrator_decides(client, jfrog):
    admin, dev = auth("admin"), member(client, "shop")
    url, requests = "/api/v1/projects/shop/artifacts", "/api/v1/artifacts/requests"

    def ask(application, project="shop"):
        body = {"application": application}
        return client.post(f"/api/v1/projects/{project}/artifacts/requests", headers=dev, json=body)

    sent = len(jfrog.requests)
    assert ask(ORDERS).status_code == 201
    assert ask(ORDERS).status_code == 422  # once
    unknown = ask("docker-prod/acme/unknown")  # the member is not told that it does not exist
    assert unknown.status_code == 201
    assert ask(BILLING, project="secret").status_code == 404
    assert len(jfrog.requests) == sent
    # A request gives nothing by itself, and the member does not decide
    assert client.get(url, headers=dev).json()["applications"] == []
    [first, second] = client.get(requests, headers=admin).json()
    approve = f"{requests}/{first['id']}/approve"
    assert client.get(requests, headers=dev).status_code == 403
    assert client.post(approve, headers=dev).status_code == 403
    assert client.delete(f"{requests}/{first['id']}", headers=dev).status_code == 403

    assert client.post(approve, headers=admin).json()["application"] == ORDERS
    refused = client.post(f"{requests}/{second['id']}/approve", headers=admin)
    assert refused.status_code == 422 and "check its path" in refused.json()["detail"]
    assert client.delete(f"{requests}/{second['id']}", headers=admin).status_code == 204
    shown = client.get(url, headers=dev).json()
    assert [item["application"] for item in shown["applications"]] == [ORDERS]
    assert shown["requests"] == []


PAY = "prod/acme/pay"
AMD64, ARM64 = (f"sha256:{digit * 64}" for digit in "ab")


class Harbor:
    """Answers of Harbor, as its OpenAPI document describes them."""

    sbom: dict | None = None

    def open(self, request, timeout):
        expected = base64.b64encode(b"robot$reader:harbor-secret").decode()
        assert request.get_header("Authorization") == f"Basic {expected}"
        parts = urlsplit(request.full_url)
        assert parts.netloc == "harbor.acme.example"
        answer = self.answer(parts.path.removeprefix("/api/v2.0/projects/"))
        if answer is None:
            raise urllib.error.HTTPError(request.full_url, 404, "", {}, io.BytesIO(b"{}"))
        return io.BytesIO(json.dumps(answer).encode())

    def answer(self, path):
        # The slashes of the name of a repository are encoded twice
        artifacts = "prod/repositories/acme%252Fpay/artifacts"
        if path == "prod/repositories":
            names = (PAY, "prod/acme/other", "elsewhere/acme/pay")
            return [{"name": n, "update_time": "2026-12-30T00:00:00Z"} for n in names]
        if path == artifacts:
            return [
                {
                    "type": "IMAGE",
                    "tags": [{"name": "2.0", "push_time": "2026-12-30T00:00:00Z"}],
                    "labels": None,
                },
                {
                    "type": "IMAGE",
                    "tags": [{"name": "1.9", "push_time": "2026-12-01T00:00:00Z"}],
                    "labels": [{"name": "live"}],
                },
            ]
        if path == f"{artifacts}/1.9":
            platforms = ((ARM64, "arm64"), (AMD64, "amd64"))
            return {
                "digest": "sha256:" + "c" * 64,
                "references": [
                    {"child_digest": d, "platform": {"os": "linux", "architecture": a}}
                    for d, a in platforms
                ],
            }
        if path == f"{artifacts}/{AMD64}/additions/sbom":
            return self.sbom
        return None


def test_the_images_of_harbor_are_imported_from_their_sbom(client, jfrog, monkeypatch):
    admin = auth("admin")
    harbor = Harbor()
    monkeypatch.setattr(transport, "_opener", lambda settings: harbor)
    settings = "/api/v1/settings/connectors/harbor"
    values = {
        "url": "https://harbor.acme.example",
        "username": "robot$reader",
        "password": "harbor-secret",
        "projects": "prod",
    }
    assert client.put(settings, headers=admin, json=values).status_code == 200
    assert client.post(f"{settings}/test", headers=admin, json={}).json()["ok"] is True
    body = {"application": PAY, "source": "harbor"}
    url = "/api/v1/projects/shop/artifacts"
    assert client.post(url, headers=admin, json=body).status_code == 409  # switched off
    client.put(f"{settings}/enabled", headers=admin, json={"enabled": True})

    search = "/api/v1/artifacts/applications?search=pay&source=harbor"
    found = client.get(search, headers=admin).json()
    assert [item["application"] for item in found] == [PAY]
    outside = {"application": "secret/acme/pay", "source": "harbor"}
    assert client.post(url, headers=admin, json=outside).status_code == 422
    linked = client.post(url, headers=admin, json=body).json()
    assert linked["source"] == "harbor"

    rule = f"{url}/{linked['id']}"
    assert client.put(rule, headers=admin, json={"production_rule": "a=b"}).status_code == 422
    labelled = client.put(rule, headers=admin, json={"production_rule": "label=live"})
    assert labelled.status_code == 200
    dev = member(client, "shop")
    listed = client.get(f"{rule}/versions", headers=dev).json()
    assert [(v["version"], v["production"]) for v in listed] == [("2.0", False), ("1.9", True)]

    # Without an SBOM, or with one that lists no application dependency, nothing is saved
    chosen = {"versions": [listed[1]["path"]]}
    refused = client.post(f"{url}/import", headers=dev, json=chosen)
    assert refused.status_code == 422 and "not_indexed" in refused.text

    def package(name, version, purl):
        reference = {"referenceType": "purl", "referenceLocator": purl}
        return {"name": name, "versionInfo": version, "externalRefs": [reference]}

    system = package("bash", "5.1", "pkg:deb/debian/bash@5.1")
    harbor.sbom = {"spdxVersion": "SPDX-2.3", "packages": [system]}
    refused = client.post(f"{url}/import", headers=dev, json=chosen)
    assert refused.status_code == 422 and "no_dependency" in refused.text
    core = package("org.acme:core", "1.0", "pkg:maven/org.acme/core@1.0")
    harbor.sbom = {"spdxVersion": "SPDX-2.3", "packages": [system, core]}
    saved = client.post(f"{url}/import", headers=dev, json=chosen)
    assert saved.status_code == 201, saved.text
    assert (saved.json()["components"], saved.json()["vulnerabilities"]) == (1, 1)
