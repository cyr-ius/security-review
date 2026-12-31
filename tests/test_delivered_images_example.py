"""Example import of the images running in a cluster, with the SBOMs of Xray or Syft."""

import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

from security_review.deps.dependencies import parse_dependency_file

SCRIPT = Path(__file__).resolve().parent.parent / "examples/delivered-images/import_images.py"
API, JOB, WEB, OLD_WEB, LOST = (
    f"registry.test/acme/{n}@sha256:{n[0] * 64}" for n in ("api", "b", "c", "e", "d")
)
WAR = "libs-release/com/acme/billing/1.4.2/billing-1.4.2.war"


@pytest.fixture
def module():
    spec = importlib.util.spec_from_file_location("import_images", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _call(route, body):
    """Stand for the JFrog platform: Java (an image, a job, a war), two compiled Angular images,
    one with its npm packages in its build-info, and an unknown image."""
    if route == "xray/api/v1/summary/artifact":
        name = body["checksums"][0][0] if "checksums" in body else "war"
        assert name != "war" or body == {"paths": [f"default/{WAR}"]}
        general = {"pkg_type": "Docker", "name": name, "path": f"default/docker/{name}"}
        return json.dumps({"artifacts": [] if name == "d" else [{"general": general}]}).encode()
    if route.startswith("artifactory/api/storage/docker/"):
        assert body is None
        number = route.removeprefix("artifactory/api/storage/docker/")[0]
        properties = {"build.name": ["acme web"], "build.number": [number]}
        return json.dumps({"properties": properties}).encode()
    if route.startswith("artifactory/api/build/acme%20web/"):
        packages = [
            {"id": "@angular/core:17.0.0", "scopes": ["prod"]},
            {"id": "vite:5.0.0", "scopes": ["dev"]},
        ]
        modules = [{"type": "npm", "dependencies": packages}] if route.endswith("/c") else []
        vcs = [{"url": "https://ci:s3cret@git.test/acme/web.git", "revision": "abc123"}]
        return json.dumps({"buildInfo": {"modules": modules, "vcs": vcs}}).encode()
    assert (route, body["path"][:7]) == ("xray/api/v2/component/exportDetails", "docker/")
    components = [{"type": "library", "name": "bash", "purl": "pkg:rpm/redhat/bash@5.1"}]
    if body["component_name"] not in ("c", "e"):
        jar = {"name": "log4j-core", "version": "2.14.1"}
        jar["purl"] = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        components.append({"name": "app.jar", "components": [jar]})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as content:
        content.writestr(
            "sbom.json", json.dumps({"bomFormat": "CycloneDX", "components": components})
        )
    return archive.getvalue()


def test_images_of_a_project_are_saved_together_and_the_others_reported(module, monkeypatch):
    saved = {}

    def save_scan(project, files, branch):
        parsed = [parse_dependency_file(file.read_text(), file.name) for file in files]
        saved[project] = [[(c.name, c.version, c.dev) for c in p.components] for p in parsed]

    monkeypatch.setattr(module, "save_scan", save_scan)
    images = module.read_images(
        [API, f"docker-pullable://{JOB} api", f"{WEB} web", f"{OLD_WEB} old-web", LOST, WAR, ""]
    )

    failures = module.import_images(images, _call, "production")

    # One scan for both images, without the system packages; the npm packages of the build-info
    # for a compiled front end; an empty inventory is never saved
    log4j = [("org.apache.logging.log4j:log4j-core", "2.14.1", False)]
    npm = [("@angular/core", "17.0.0", False), ("vite", "5.0.0", True)]
    assert saved == {"api": [log4j, log4j], "billing": [log4j], "web": [npm]}
    assert [failure.split(":")[0] for failure in failures] == ["old-web", "d"]
    assert "https://git.test/acme/web.git at commit abc123" in failures[0]
    assert "s3cret" not in failures[0]
    assert "not indexed" in failures[1]


@pytest.mark.parametrize(
    "line",
    [
        "registry.test/acme/api:1.4.2",
        f"{API} --save",
        f"-x{API}",
        "libs/../a/b/c.war",
        "libs/app.war",
    ],
)
def test_a_moving_tag_or_an_option_is_refused(module, line):
    with pytest.raises(ValueError, match="Line 1"):
        module.read_images([line])


def test_the_xray_token_only_goes_to_xray(module, monkeypatch):
    with pytest.raises(ValueError, match="https"):
        module.jfrog_client("http://xray.test", "token", None)
    assert module._NoRedirect().redirect_request() is None
    environments = []

    def run(command, env, **_):
        environments.append(env)
        return module.subprocess.CompletedProcess(command, 1, stdout=b"{}")

    monkeypatch.setenv("XRAY_TOKEN", "fake")
    monkeypatch.setattr(module.subprocess, "run", run)
    module.save_scan("api", [], "production")  # exit code 1: saved, with blocking findings
    with pytest.raises(module.ImportFailure):
        module.syft_sbom(API)
    assert len(environments) == 2 and not any("XRAY_TOKEN" in env for env in environments)


def test_syft_alone_replaces_xray_only_when_asked(module, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("XRAY_URL", raising=False)
    monkeypatch.delenv("XRAY_TOKEN", raising=False)
    images = tmp_path / "images.txt"
    images.write_text(API)
    jar = {"name": "a", "version": "1", "purl": "pkg:maven/org.acme/a@1"}
    analyzed = []
    monkeypatch.setattr(
        module, "syft_sbom", lambda image: analyzed.append(image) or {"components": [jar]}
    )

    assert module.main([str(images), "--dry-run"]) == 2
    assert "--syft" in capsys.readouterr().err and not analyzed
    assert module.main([str(images), "--dry-run", "--syft"]) == 0
    assert analyzed == [API]
    monkeypatch.setenv("XRAY_TOKEN", "fake")  # half a configuration is not "no Xray"
    assert module.main([str(images), "--dry-run", "--syft"]) == 2


def test_the_list_keeps_the_last_version_of_each_application(module, monkeypatch, capsys):
    def call(route, body):
        assert route == "artifactory/api/search/aql" and body.startswith("items.find({")
        rows = [
            ("acme/orders/1.9.0", "manifest.json", "2025-01-01T00:00:00.000Z"),
            ("acme/orders/1.10.0", "manifest.json", "2025-06-01T00:00:00.000Z"),
            ("com/acme/billing/1.4.2", "billing-1.4.2.war", "2024-01-01T00:00:00.000Z"),
            ("acme/bad\nname/1", "manifest.json", "2025-01-01T00:00:00.000Z"),
        ]
        fields = ("path", "name", "created")
        items = [dict(zip(fields, row, strict=True)) | {"repo": "prod"} for row in rows]
        return json.dumps({"results": items}).encode()

    monkeypatch.setenv("XRAY_URL", "https://jfrog.test")
    monkeypatch.setenv("XRAY_TOKEN", "fake")
    monkeypatch.setattr(module, "jfrog_client", lambda *_: call)

    assert module.main(["--list", "prod"]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert module.read_images(listed) == {
        "prod/acme/orders/1.10.0/manifest.json": "orders",
        "prod/com/acme/billing/1.4.2/billing-1.4.2.war": "billing",
    }
