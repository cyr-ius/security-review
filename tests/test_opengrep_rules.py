import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from security_review import cli
from security_review.rules import opengrep_rule_store

CASES_DIR = Path(__file__).parent / "opengrep_rules"

RULE = """rules:
  - id: python.test.safe-eval
    message: Avoid dynamic evaluation
    languages: [python]
    severity: WARNING
    pattern: eval($VALUE)
"""


@pytest.fixture
def configured_store(tmp_path, monkeypatch):
    settings = SimpleNamespace(
        opengrep_rules_dir=str(tmp_path),
        opengrep_binary="opengrep",
        opengrep_timeout_seconds=10,
    )
    monkeypatch.setattr(opengrep_rule_store, "get_settings", lambda: settings)
    monkeypatch.setattr(opengrep_rule_store.shutil, "which", lambda _: "/usr/bin/opengrep")
    monkeypatch.setattr(
        opengrep_rule_store.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="Configuration is valid", stderr=""
        ),
    )
    return tmp_path


def test_create_list_read_delete(configured_store):
    saved = opengrep_rule_store.save_rule("python.test.safe-eval", RULE, create=True)
    assert saved["content"] == RULE
    assert opengrep_rule_store.list_rules()[0]["id"] == "python.test.safe-eval"
    assert opengrep_rule_store.get_rule("python.test.safe-eval")["content"] == RULE
    opengrep_rule_store.delete_rule("python.test.safe-eval")
    assert opengrep_rule_store.list_rules() == []


def test_reject_mismatched_rule_id():
    with pytest.raises(ValueError, match="must match"):
        opengrep_rule_store.validate_rule("python.test.other", RULE)


def test_reject_path_traversal(configured_store):
    with pytest.raises(ValueError, match="identifier"):
        opengrep_rule_store.get_rule("../outside")


def test_reject_duplicate_rule(configured_store):
    opengrep_rule_store.save_rule("python.test.safe-eval", RULE, create=True)
    with pytest.raises(FileExistsError):
        opengrep_rule_store.save_rule("python.test.safe-eval", RULE, create=True)


def test_reject_invalid_rule(configured_store, monkeypatch):
    monkeypatch.setattr(
        opengrep_rule_store.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=2, stdout="", stderr="invalid pattern"),
    )
    with pytest.raises(ValueError, match="invalid pattern"):
        opengrep_rule_store.validate_rule("python.test.safe-eval", RULE)


def test_rule_id_check_is_linear_on_blank_lines(configured_store):
    # Regression: the former pattern (\s* spanning lines) took minutes on this input (ReDoS)
    with pytest.raises(ValueError, match="one rule"):
        opengrep_rule_store.validate_rule("python.test.safe-eval", "\n" * 262_000 + "x")


def test_install_bundled_rules_keeps_local_edits(configured_store, capsys):
    python_rules = opengrep_rule_store.bundled_rules(["python"])["python"]
    assert cli.run(["opengrep", "install", "--language", "python"]) == cli.EXIT_PASSED
    installed = json.loads(capsys.readouterr().out)["installed"]
    assert sorted(installed) == sorted(path.stem for path in python_rules)
    # Stored in the database, one rule per id: the web page and the scans read them as-is
    assert {rule["id"] for rule in opengrep_rule_store.list_rules()} == set(installed)

    edited = installed[0]
    _edit(edited)
    assert opengrep_rule_store.install_bundled(["python"])["skipped"] == sorted(installed)
    assert opengrep_rule_store.get_rule(edited)["content"].endswith("# local edit\n")
    assert len(opengrep_rule_store.install_bundled(["python"], overwrite=True)["replaced"]) == len(
        installed
    )
    assert not opengrep_rule_store.get_rule(edited)["content"].endswith("# local edit\n")

    assert cli.run(["opengrep", "install", "--language", "cobol"]) == cli.EXIT_ERROR
    assert "cobol" in json.loads(capsys.readouterr().err)["error"]


_ANNOTATION = re.compile(r"(?:#|//)\s*(ruleid|ok):\s*([\w.,\s-]+?)\s*$")


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="OpenGrep is not installed")
def test_bundled_rules_match_their_test_cases(tmp_path):
    """Every bundled rule flags its "ruleid:" lines and none of its "ok:" lines.

    Cases are in tests/opengrep_rules: an annotation applies to the next code line.
    """
    cases = tmp_path / "cases"  # OpenGrep skips the paths under tests/ by default
    shutil.copytree(CASES_DIR, cases)
    expected: set[tuple[str, int, str]] = set()
    allowed: set[tuple[str, int, str]] = set()
    for path in cases.rglob("*"):
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, 1):
            if not (match := _ANNOTATION.search(line.strip())):
                continue
            target = number + 1
            while _ANNOTATION.search(lines[target - 1].strip()):
                target += 1
            for rule_id in match.group(2).split(","):
                key = (path.relative_to(tmp_path).as_posix(), target, rule_id.strip())
                (expected if match.group(1) == "ruleid" else allowed).add(key)
    process = subprocess.run(
        ["opengrep", "scan", "--json", "--config", str(opengrep_rule_store.BUNDLED_DIR), "cases"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    payload = json.loads(process.stdout)
    assert payload["errors"] == []
    bundled = {
        path.stem for files in opengrep_rule_store.bundled_rules().values() for path in files
    }
    # The rule id is prefixed with the dotted path of the --config directory
    found = {
        (item["path"], item["start"]["line"], rule_id)
        for item in payload["results"]
        for rule_id in bundled
        if item["check_id"].endswith("." + rule_id)
    }
    assert expected - found == set(), "rules missing their expected matches"
    assert allowed & found == set(), "rules matching safe code"
    assert bundled - {key[2] for key in expected} == set(), "bundled rules without a test case"


# Taint rules whose sources differ on purpose from those of the taint-sql rule of their language
_OWN_SOURCES = {
    "secreview.php.taint-response-header": "plain PHP and request-object sources for attacker-controlled response headers",  # noqa: E501
    "secreview.js.taint-dom-xss": "browser data: location, referrer, the Angular route",
    "secreview.js.taint-mass-assignment": "a whole request body, not one of its fields",
    "secreview.kotlin.taint-intent-redirection": "an intent sent by another application",
    "secreview.php.taint-mass-assignment": "a whole request body, not one of its fields",
    "secreview.ruby.taint-mass-assignment": "parameters without strong parameters",
    "secreview.js.taint-nosql-injection": "labels: a request object can carry an operator",
    "secreview.python.taint-mass-assignment": "a whole request body, not one of its fields",
    "secreview.python.taint-nosql-injection": "labels: a request object can carry an operator",
    "secreview.python.taint-open-redirect": "the URL of the current page stays on the site",
    "secreview.python.taint-trust-boundary": "a socket or a serverless event has no session",
    "secreview.python.taint-xss-markup": "a socket or a serverless event renders no HTML",
    "secreview.python.taint-xss-response": "a socket or a serverless event renders no HTML",
    # The host of the request only: the other request data is expected in an e-mail
    **{
        f"secreview.{prefix}.taint-host-header": "the Host header of the request"
        for prefix in ("csharp", "go", "java", "js", "kotlin", "php", "python", "ruby")
    },
}


def _taint_block(text: str, key: str) -> str:
    """Block of a taint rule (sources, propagators), without its comments."""
    match = re.search(rf"\n    pattern-{key}:\n(.*?)(?=\n    pattern-|\Z)", text, re.S)
    block = match.group(1) if match else ""
    return "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))


def test_taint_rules_of_a_language_share_their_sources_and_propagators():
    """A source or a propagator added to a language reaches all its taint rules."""
    checked = 0
    for language, paths in opengrep_rule_store.bundled_rules().items():
        rules = {path.stem: path.read_text(encoding="utf-8") for path in paths}
        rules = {rule_id: text for rule_id, text in rules.items() if "mode: taint" in text}
        if not rules:
            continue
        reference = next(text for rule_id, text in rules.items() if rule_id.endswith(".taint-sql"))
        for rule_id, text in rules.items():
            assert _taint_block(text, "propagators") == _taint_block(reference, "propagators"), (
                f"{rule_id}: propagators differ from the taint-sql rule of {language}"
            )
            if rule_id not in _OWN_SOURCES:
                assert _taint_block(text, "sources") == _taint_block(reference, "sources"), (
                    f"{rule_id}: sources differ from the taint-sql rule of {language}"
                )
            checked += 1
    assert set(_OWN_SOURCES) <= {
        path.stem for paths in opengrep_rule_store.bundled_rules().values() for path in paths
    }
    assert checked > 80


def _bundle(directory, **rules):
    """Write a bundled rule pack: one python/<id>.yaml file per rule, message as content."""
    language = directory / "python"
    language.mkdir(parents=True, exist_ok=True)
    for rule_id, message in rules.items():
        rule_id = rule_id.replace("_", "-")
        (language / f"python.test.{rule_id}.yaml").write_text(
            RULE.replace("python.test.safe-eval", f"python.test.{rule_id}").replace(
                "Avoid dynamic evaluation", message
            ),
            encoding="utf-8",
        )


def _edit(rule_id):
    content = opengrep_rule_store.get_rule(rule_id)["content"] + "# local edit\n"
    opengrep_rule_store.save_rule(rule_id, content, create=False)


def test_seed_defaults_keeps_administrator_edits_and_deletions(configured_store, monkeypatch):
    bundle = configured_store / "bundle"
    monkeypatch.setattr(opengrep_rule_store, "BUNDLED_DIR", bundle)
    _bundle(bundle, edited="v1", deleted="v1", untouched="v1", retired="v1")
    assert sorted(opengrep_rule_store.seed_defaults()["installed"]) == [
        "python.test.deleted",
        "python.test.edited",
        "python.test.retired",
        "python.test.untouched",
    ]

    _edit("python.test.edited")
    opengrep_rule_store.delete_rule("python.test.deleted")
    # A new version of the package changes every rule, adds one and retires one
    shutil.rmtree(bundle)
    _bundle(bundle, edited="v2", deleted="v2", untouched="v2", added="v2")
    changes = opengrep_rule_store.seed_defaults()

    assert changes == {
        "imported": [],
        "installed": ["python.test.added"],
        "updated": ["python.test.untouched"],
        "kept": ["python.test.edited"],
        "removed": ["python.test.retired"],
    }
    rules = opengrep_rule_store.installed_rules()
    assert rules["python.test.edited"].endswith("# local edit\n")
    assert "v2" in rules["python.test.untouched"]
    assert {"python.test.deleted", "python.test.retired"}.isdisjoint(rules)
    # Up to date: nothing changes at the next start
    assert not any(opengrep_rule_store.seed_defaults().values())


def test_seed_defaults_imports_the_rule_files_of_a_previous_version_once(
    configured_store, monkeypatch
):
    bundle = configured_store / "bundle"
    monkeypatch.setattr(opengrep_rule_store, "BUNDLED_DIR", bundle)
    _bundle(bundle, edited="v1", deleted="v1", untouched="v1")
    defaults = {path.stem: path.read_text(encoding="utf-8") for path in bundle.rglob("*.yaml")}
    # The rules directory of a previous version: two defaults installed (one edited since, the
    # other deleted), one left as installed, and a rule of the administrator
    (configured_store / "python.test.untouched.yaml").write_text(
        defaults["python.test.untouched"], encoding="utf-8"
    )
    (configured_store / "python.test.edited.yaml").write_text(
        defaults["python.test.edited"] + "# local edit\n", encoding="utf-8"
    )
    (configured_store / "python.test.safe-eval.yml").write_text(RULE, encoding="utf-8")
    (configured_store / opengrep_rule_store.LEGACY_MANIFEST_NAME).write_text(
        json.dumps({rule_id: _sha(content) for rule_id, content in defaults.items()}),
        encoding="utf-8",
    )

    _bundle(bundle, edited="v2", deleted="v2", untouched="v2")
    changes = opengrep_rule_store.seed_defaults()

    assert changes["imported"] == [
        "python.test.edited",
        "python.test.safe-eval",
        "python.test.untouched",
    ]
    assert changes["updated"] == ["python.test.untouched"]
    rules = opengrep_rule_store.installed_rules()
    assert rules["python.test.safe-eval"] == RULE
    assert rules["python.test.edited"].endswith("# local edit\n")
    assert "python.test.deleted" not in rules
    # Imported once: a rule deleted afterwards does not come back from its file
    opengrep_rule_store.delete_rule("python.test.safe-eval")
    assert not any(opengrep_rule_store.seed_defaults().values())
    assert "python.test.safe-eval" not in opengrep_rule_store.installed_rules()


def _sha(content):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
