"""Tests for the scan of a git diff (rules/diff_scan and the scan_diff tool)."""

import json

import pytest
from mcp.client import Client

from security_review.rules import diff_scan
from security_review.server import mcp

DIFF = """\
diff --git a/app/views.py b/app/views.py
index 111..222 100644
--- a/app/views.py
+++ b/app/views.py
@@ -10,3 +10,4 @@ def run(cmd):
 import subprocess
-subprocess.run(["ls"])
+subprocess.run(cmd, shell=True)
+--- not a header

@@ -40,2 +41,2 @@ def old():
 subprocess.run(old, shell=True)
-a = 1
+a = 2
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-subprocess.run(cmd, shell=True)
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-a
+b
"""


@pytest.mark.anyio
async def test_scan_diff_gives_the_lines_of_the_files_and_says_which_are_added():
    async with Client(mcp) as client:
        answer = await client.call_tool("scan_diff", {"diff": DIFF})
        cut = await client.call_tool("scan_diff", {"diff": DIFF[:200]})
    result = json.loads(answer.content[0].text)
    [entry] = result["files"]
    assert entry["file"] == "app/views.py"
    leads = [(m["rule_id"], m["line"], m["added"]) for m in entry["matches"]]
    assert leads == [("PY-004", 11, True), ("PY-004", 41, False)]
    assert result["files_scanned"] == 1 and result["not_scanned"] == ["README.md"]
    assert "save_security_report" in result["note"]
    # Never a partial scan taken for a whole one
    assert cut.is_error and "Truncated or altered diff" in cut.content[0].text


def test_a_diff_has_a_bounded_number_of_files():
    one = "diff --git a/{0} b/{0}\n--- a/{0}\n+++ b/{0}\n@@ -0,0 +999999999 @@\n+x\n"
    # A line number is a label: it never sizes the scanned text
    [entry] = diff_scan.parse(one.format("a.py"))
    assert entry.content == "x\n" and entry.locate({"line": 1})["line"] == 999999999
    many = "".join(one.format(f"{i}.py") for i in range(diff_scan.MAX_DIFF_FILES + 1))
    with pytest.raises(ValueError, match="Too many files"):
        diff_scan.parse(many)
    with pytest.raises(ValueError, match="Not a unified diff"):
        diff_scan.parse("print('hello')")
