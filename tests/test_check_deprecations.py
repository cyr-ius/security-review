"""Deprecation markers: a release never ships a deprecation due for removal."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "check_deprecations", ROOT / "scripts/check_deprecations.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_deprecation_is_due_in_the_current_version():
    # Fails on the Release Please pull request of the version that must remove them
    assert _load().expired_markers(ROOT) == []
    # The known deprecations are marked (the -pg and -opengrep tags, the merged prompts)
    assert any("docker.yml" in where for _, where in _load().find_markers(ROOT))


def test_a_marker_is_due_once_the_version_reaches_it(tmp_path, capsys):
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "15.0.0"\n')
    marker = "DEPRECATED(remove-in="
    (tmp_path / "old.py").write_text(f"# {marker}15.0.0): old prompt\n# {marker}16.0.0): later\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(f"// {marker}1.0.0): vendored\n")
    module = _load()
    assert module.main([str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "old.py:1:" in err and "later" not in err and "vendored" not in err
