"""Test of a proposed OpenGrep rule on its test code (rules/opengrep_rule_tests.py)."""

import shutil

import pytest

from security_review.engines import opengrep
from security_review.rules import opengrep_rule_tests

RULE_ID = "acme.python.eval"
RULE = f"""rules:
  - id: {RULE_ID}
    message: Dynamic evaluation
    languages: [python]
    severity: ERROR
    pattern: eval($X)
"""
TEST_CODE = f"# ruleid: {RULE_ID}\neval(a)\n# ok: {RULE_ID}\nint(a)\n"


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv("SECREVIEW_OPENGREP_ENABLED", "true")
    opengrep_rule_tests.get_settings.cache_clear()
    yield
    opengrep_rule_tests.get_settings.cache_clear()


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="OpenGrep is not installed")
@pytest.mark.parametrize(
    ("content", "status", "detail"),
    [
        (RULE, "passed", "1 `ruleid:` and 1 `ok:`"),
        # The paths of the rule do not decide the result: the file name is not the agent's
        (RULE + "    paths:\n      include: ['src/**/views.py']\n", "passed", "1 `ruleid:`"),
        (RULE.replace("eval($X)", "exec($X)"), "failed", "no match on the `ruleid:` line(s) 2"),
        (RULE.replace("eval($X)", "$F(a)"), "failed", "match on the `ok:` line(s) 4"),
        (RULE.replace("eval($X)", '"eval((("'), "failed", "Invalid pattern"),
    ],
)
def test_a_rule_is_run_on_its_cases(enabled, content, status, detail):
    result = opengrep_rule_tests.run_test(RULE_ID, content, TEST_CODE)
    assert result["status"] == status, result
    assert detail in result["detail"]
    assert "/tmp" not in result["detail"]


@pytest.mark.parametrize(
    ("content", "test_code", "status", "detail"),
    [
        # Not read by a person yet: a mode that loads other rules, or aliases, never runs
        (RULE + "    mode: join\n    join: {refs: []}\n", TEST_CODE, "untested", "modes"),
        (RULE + "    metadata: {a: &a [x], b: *a}\n", TEST_CODE, "untested", "aliases"),
        (RULE.replace("[python]", "[cobol]"), TEST_CODE, "untested", "language"),
        (RULE.replace(RULE_ID, "acme.other"), TEST_CODE, "failed", "must match"),
        (RULE, TEST_CODE.split("# ok")[0], "failed", "at least one"),
    ],
)
def test_a_rule_that_must_not_run_never_reaches_opengrep(
    enabled, monkeypatch, content, test_code, status, detail
):
    monkeypatch.setattr(opengrep_rule_tests, "_matched_lines", lambda *_: pytest.fail("run"))
    result = opengrep_rule_tests.run_test(RULE_ID, content, test_code)
    assert result["status"] == status
    assert detail in result["detail"]


def test_one_rule_is_tested_at_a_time(enabled, monkeypatch):
    def nested(*_):
        with pytest.raises(opengrep.OpenGrepBusyError):
            opengrep_rule_tests.run_test(RULE_ID, RULE, TEST_CODE)
        return {2}

    monkeypatch.setattr(opengrep_rule_tests, "_matched_lines", nested)
    # Released afterwards, also for the next test
    for _ in range(2):
        assert opengrep_rule_tests.run_test(RULE_ID, RULE, TEST_CODE)["status"] == "passed"
