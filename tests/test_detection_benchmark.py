"""Detection benchmark: a published score must follow the method of the OWASP Benchmark."""

import importlib
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


@pytest.fixture
def benchmark(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return importlib.import_module("detection_benchmark")


def test_score_averages_tpr_minus_fpr_over_the_categories(benchmark, tmp_path):
    expected = tmp_path / "expectedresults-0.csv"
    expected.write_text(
        "# test name, category, real vulnerability, cwe, Benchmark version: 0\n"
        "Case1,sqli,true,89\nCase2,sqli,true,89\nCase3,sqli,false,89\nCase4,sqli,false,89\n"
        "Case5,weakrand,true,330\nCase6,weakrand,false,330\n"
    )
    found = {
        "Case1": {"CWE-89"},
        "Case2": {"CWE-79"},  # another weakness: the case stays missed
        "Case3": {"CWE-89", "CWE-79"},
        "Case5": {"CWE-338"},  # a child CWE flags the case
        "Case6": {"CWE-89"},
    }
    result = benchmark.score(benchmark.read_expected(expected), found)
    sqli, weakrand = result["categories"]["sqli"], result["categories"]["weakrand"]
    assert (sqli["tpr"], sqli["fpr"], sqli["score"]) == (0.5, 0.5, 0.0)
    assert (weakrand["tpr"], weakrand["fpr"], weakrand["score"]) == (1.0, 0.0, 1.0)
    # The average of the categories, not of the cases
    assert (result["tpr"], result["fpr"], result["score"]) == (0.75, 0.25, 0.5)


def test_untrusted_projects_are_never_cloned_into_this_repository(benchmark, capsys):
    workdir = SCRIPTS.parent / "bench"
    assert benchmark.main(["owasp", "--workdir", str(workdir)]) == 2
    assert "outside" in capsys.readouterr().err
    assert not workdir.exists()
