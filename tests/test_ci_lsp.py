"""Tests of the language server of the IDE integration (``security-review-ci lsp``)."""

import http.client
import http.server
import io
import json
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from security_review import ci_client
from security_review.ci_client import lsp

TOKEN = "sr_test_secret_token_value"
URL = "http://127.0.0.1"


def frame(message: dict) -> bytes:
    """Frame a JSON-RPC message."""
    body = json.dumps(message).encode()
    return b"Content-Length: %d\r\n\r\n" % len(body) + body


def parse(data: bytes) -> list[dict]:
    """Decode the framed messages written by the server."""
    stream, out = io.BytesIO(data), []
    while (message := lsp.read_message(stream)) is not None:
        out.append(message)
    return out


def test_document_path_refuses_internal_symlink(tmp_path):
    """A symlink is refused before path resolution, including when it stays in the workspace."""
    target = tmp_path / "target.py"
    target.write_text("print('ok')\n")
    link = tmp_path / "link.py"
    link.symlink_to(target)

    server = lsp.LspServer(io.BytesIO(), io.BytesIO())
    with server._lock:
        server._root = tmp_path

    assert server._document_path(link.as_uri()) is None


class FakeTimer(lsp.Cancelable):
    """A scheduled call that the test runs by hand."""

    def __init__(self, delay: float, function) -> None:
        self.delay, self.function, self.cancelled = delay, function, False

    def cancel(self) -> None:
        self.cancelled = True


class Session:
    """A server driven in memory: inline background work, hand-run timers, fake controller."""

    def __init__(
        self, tmp_path, answers, git_answers=None, options=None, token=TOKEN, env=None, out=None
    ):
        self.requests: list[tuple[str, str, bytes | None]] = []
        self.auth: list[str] = []
        self.answers = answers
        self.timers: list[FakeTimer] = []
        self.out = out or io.BytesIO()
        self.root = tmp_path.resolve()
        git_answers = git_answers or {}

        def git(args):
            return git_answers.get(tuple(args), (1, ""))

        def fetch(method, url, headers, body):
            self.requests.append((method, url, body))
            self.auth.append(headers.get("Authorization", ""))
            path = url.split("?")[0].removeprefix(URL)
            route = path.removeprefix("/api/v1/").removeprefix("ci/").lstrip("/")
            query = url.split("?")[1] if "?" in url else ""
            return self.answers(route, query)

        def timer(delay, function):
            self.timers.append(FakeTimer(delay, function))
            return self.timers[-1]

        env = {
            lsp.URL_VARIABLE: URL,
            **({lsp.TOKEN_VARIABLE: token} if token else {}),
            **(env or {}),
        }
        self.server = lsp.LspServer(
            io.BytesIO(),
            self.out,
            fetch=fetch,
            timer=timer,
            spawn=lambda function: function(),
            git=git,
            environ=env,
        )
        self.options = {"project": "shop", "scanOnSave": True, **(options or {})}

    def send(self, method: str, params: dict, request_id: int | None = None) -> None:
        message = {"method": method, "params": params}
        if request_id is not None:
            message["id"] = request_id
        self.server._dispatch(message)

    def start(self) -> None:
        self.send(
            "initialize",
            {"rootUri": self.root.as_uri(), "initializationOptions": self.options},
            1,
        )
        self.send("initialized", {})

    def sent(self, method: str) -> list[dict]:
        return [m["params"] for m in parse(self.out.getvalue()) if m.get("method") == method]

    def diagnostics(self, path) -> list[dict]:
        uri = path.resolve().as_uri()
        published = [p for p in self.sent("textDocument/publishDiagnostics") if p["uri"] == uri]
        return published[-1]["diagnostics"] if published else []


def sarif(branch_results: list[dict], commit: str | None = None) -> bytes:
    run: dict = {"results": branch_results}
    if commit:
        run["versionControlProvenance"] = [{"revisionId": commit}]
    return json.dumps({"runs": [run]}).encode()


def result(
    path: str, line: int, finding_id: int = 7, severity: str = "high", category: str = "code"
) -> dict:
    return {
        "ruleId": "PY-012",
        "level": "error",
        "message": {"text": "Command injection"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": line},
                }
            }
        ],
        "properties": {
            "severity": severity,
            "findingId": finding_id,
            "reportId": 3,
            "cwe": "CWE-78",
            "category": category,
        },
    }


def ok(body: bytes) -> tuple[int, str, bytes, str | None]:
    return 200, "application/json", body, None


GATE = json.dumps({"passed": False, "fail_on": "high", "blocking_findings": 2}).encode()


def test_initialize_announces_capabilities(tmp_path):
    """The wrappers rely on the capabilities, the five commands and the server version."""
    session = Session(tmp_path, lambda route, query: ok(b"{}"))
    session.send("initialize", {"rootUri": tmp_path.as_uri()}, 1)
    reply = parse(session.out.getvalue())[0]["result"]
    assert reply["serverInfo"] == {"name": "security-review-ci", "version": ci_client._version()}
    assert reply["capabilities"]["textDocumentSync"]["change"] == 1  # full
    assert reply["capabilities"]["executeCommandProvider"]["commands"] == list(lsp.COMMANDS)
    assert "codeActionProvider" in reply["capabilities"]
    assert reply["capabilities"]["hoverProvider"] is True


@pytest.mark.parametrize("argv", [["lsp"], ["lsp", "--stdio"]])
def test_lsp_command_accepts_stdio_flag(monkeypatch, argv):
    """Language clients append --stdio by convention: refusing it made the extension crash."""
    monkeypatch.setattr(lsp, "run", lambda fetch: 0)
    assert ci_client.main(argv) == 0


def test_refresh_merges_fallback_branch_and_sends_status(tmp_path):
    """The findings of the fallbackBranch option are inherited: shown with those of the current
    branch and of the reports without a branch, each once, and the status says so."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")
    unbranched = result("requirements.txt", 1, finding_id=9)
    unbranched["properties"]["branch"] = None

    def answers(route, query):
        if route == "gate":
            return ok(GATE)
        if "branch=feat" in query:
            return ok(sarif([unbranched]))
        return ok(sarif([result("app.py", 2), result("gone.py", 1, finding_id=8)], "abcdef1234"))

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n"),
        ("diff", "--quiet", "abcdef1234", "--", "app.py"): (1, ""),
    }
    session = Session(tmp_path, answers, git, options={"fallbackBranch": "dev"})
    session.start()
    status = session.sent("secreview/status")[-1]
    assert status == {
        "project": "shop",
        "branch": "feat",
        "shownBranch": "feat",
        "baseBranch": "dev",
        "baseSource": "setting",
        "findings": 1,
        "inheritedFindings": 1,
        "fixedOnBranch": 0,
        "hiddenFindings": None,  # counted by the ide route only
        "gate": {"passed": False, "failOn": "high", "blocking": 2},
        "authenticated": True,
        "error": None,
        "codebaseReview": None,  # read with the OAuth token only
        "newCode": None,  # read with the OAuth token only
        # Every open finding counts, gone.py (missing locally) and the unbranched one included
        "summary": {
            "code": {"info": 0, "low": 0, "medium": 0, "high": 3, "critical": 0},
            "dependency": {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0},
        },
    }
    # Each branch is read once, with the reports without a branch
    findings_urls = [url for _, url, _ in session.requests if "/sarif" in url]
    assert len(findings_urls) == 2 and "branch=dev" in findings_urls[0]
    assert "branch=feat" in findings_urls[1] and "unbranched=include" in findings_urls[1]
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
    # A result without the branch property (older Controller server): the branch it was read for
    assert "Report of branch dev (inherited)" in diagnostic["message"]
    assert diagnostic["source"] == "secreview" and diagnostic["code"] == "PY-012"
    assert diagnostic["range"]["start"]["line"] == 1
    assert diagnostic["codeDescription"]["href"] == f"{URL}/ui/findings/7"
    # The file changed since the commit of the report: the line may have moved
    assert diagnostic["severity"] == lsp.HINT and "abcdef1" in diagnostic["message"]
    # The periodic refresh is armed, and a fixed finding clears its diagnostics
    assert session.timers[0].delay == 600
    session.answers = lambda route, query: ok(GATE if route == "gate" else sarif([]))
    session.timers[0].function()
    assert session.diagnostics(tmp_path / "app.py") == []


def test_refresh_fallback_list_uses_first_available_candidate(tmp_path):
    """Fallback candidates are tried in their comma-separated order."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")

    def answers(route, query):
        if route == "gate":
            return ok(GATE)
        if "branch=feat" in query or "branch=dev" in query:
            return ok(sarif([]))
        return ok(sarif([result("app.py", 2)], "abcdef1234"))

    git = {("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n")}
    session = Session(
        tmp_path,
        answers,
        git,
        options={"fallbackBranch": " dev, main "},
    )
    session.start()

    status = session.sent("secreview/status")[-1]
    assert status["shownBranch"] == "feat" and status["baseBranch"] == "main"
    requested_branches = [url for _, url, _ in session.requests if "branch=" in url]
    assert any("branch=dev" in url for url in requested_branches)
    assert any("branch=main" in url for url in requested_branches)
    dev_index = next(i for i, url in enumerate(requested_branches) if "branch=dev" in url)
    main_index = next(i for i, url in enumerate(requested_branches) if "branch=main" in url)
    assert dev_index < main_index


def test_refresh_inherits_default_branch_by_default(tmp_path):
    """A new branch without the fallbackBranch option, with the ci token: the findings of the
    default branch of the repository are inherited (they were hidden)."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")

    def answers(route, query):
        if route == "gate":
            return ok(GATE)
        if "branch=feat" in query:
            return ok(sarif([]))
        return ok(sarif([result("app.py", 2)], "abcdef1234"))

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n"),
        ("symbolic-ref", "--short", "refs/remotes/origin/HEAD"): (0, "origin/main\n"),
    }
    session = Session(tmp_path, answers, git)
    session.start()
    status = session.sent("secreview/status")[-1]
    assert status["branch"] == "feat" and status["shownBranch"] == "feat"
    assert status["baseBranch"] == "main" and status["baseSource"] == "auto"
    assert status["findings"] == 1 and status["inheritedFindings"] == 1
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
    assert "Report of branch main (inherited)" in diagnostic["message"]


@pytest.mark.parametrize(
    ("options", "expected"),
    [({}, "unbranched=only"), ({"fallbackBranch": "main"}, "branch=main")],
)
def test_detached_head_shows_fallback_or_reports_without_branch(tmp_path, options, expected):
    """A detached HEAD (rebase, tag) never mixes every branch: the fallbackBranch is shown,
    else the reports without a branch alone."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")

    def answers(route, query):
        return ok(GATE if route == "gate" else sarif([result("app.py", 2)]))

    git = {("rev-parse", "--abbrev-ref", "HEAD"): (0, "HEAD\n")}
    session = Session(tmp_path, answers, git, options=options)
    session.start()
    (findings_url,) = [url for _, url, _ in session.requests if "/sarif" in url]
    assert expected in findings_url
    status = session.sent("secreview/status")[-1]
    assert status["branch"] is None
    assert status["shownBranch"] == options.get("fallbackBranch")


def test_save_tells_again_whether_the_file_changed_since_the_report(tmp_path):
    """A save makes a fixed finding a hint at once (out of the problems panel), without asking
    the Controller server; undoing the change makes it a problem again."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")

    def answers(route, query):
        return ok(GATE if route == "gate" else sarif([result("app.py", 2)], "abcdef1234"))

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n"),
        ("diff", "--quiet", "abcdef1234", "--", "app.py"): (0, ""),
    }
    session = Session(tmp_path, answers, git, options={"scanOnSave": False})
    session.start()
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
    assert diagnostic["severity"] == lsp.ERROR
    requests = len(session.requests)
    uri = (tmp_path / "app.py").as_uri()

    git[("diff", "--quiet", "abcdef1234", "--", "app.py")] = (1, "")
    session.send("textDocument/didSave", {"textDocument": {"uri": uri}})
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
    assert diagnostic["severity"] == lsp.HINT and "the file has changed" in diagnostic["message"]
    assert diagnostic["range"]["start"]["line"] == 1

    git[("diff", "--quiet", "abcdef1234", "--", "app.py")] = (0, "")
    session.send("textDocument/didSave", {"textDocument": {"uri": uri}})
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
    assert diagnostic["severity"] == lsp.ERROR and "has changed" not in diagnostic["message"]
    assert len(session.requests) == requests  # nothing asked to the Controller server


def test_summary_and_listing_separate_dependencies(tmp_path, monkeypatch):
    """The status counts the open findings from minSeverity up by group and severity (missing
    locally included); secreview/findings lists them all, worst first, up to
    MAX_IDE_FINDINGS even from the unpaged SARIF of the ci route; a vulnerable dependency is
    published under its own source."""
    monkeypatch.setattr(lsp, "MAX_IDE_FINDINGS", 4)
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")
    (tmp_path / "uv.lock").write_text("version = 1\n")
    results = [
        result("app.py", 2, 1, "medium"),
        result("app.py", 1, 2, "info"),
        result("uv.lock", 1, 3, "critical", "Dependency"),
        result("web/package-lock.json", 4, 4, "low", "dependency"),
        result("app.py", 1, 5, "info"),
    ]

    def answers(route, query):
        return ok(GATE if route == "gate" else sarif(results, "abcdef1234"))

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n"),
        ("diff", "--quiet", "abcdef1234", "--", "app.py"): (0, ""),
        ("diff", "--quiet", "abcdef1234", "--", "uv.lock"): (0, ""),
    }
    session = Session(tmp_path, answers, git, options={"scanOnSave": False})
    session.start()
    status = session.sent("secreview/status")[-1]
    assert status["findings"] == 2  # shown: app.py (medium) and uv.lock (critical)
    assert status["summary"]["code"] == {"info": 0, "low": 0, "medium": 1, "high": 0, "critical": 0}
    assert status["summary"]["dependency"]["critical"] == 1
    assert status["summary"]["dependency"]["low"] == 1
    (dependency,) = session.diagnostics(tmp_path / "uv.lock")
    assert dependency["source"] == lsp.SOURCE_DEPENDENCY
    assert session.diagnostics(tmp_path / "app.py")[0]["source"] == lsp.SOURCE_STORED

    session.send("secreview/findings", {}, 9)
    (reply,) = [m for m in parse(session.out.getvalue()) if m.get("id") == 9]
    listing = reply["result"]
    assert (listing["project"], listing["branch"], listing["shownBranch"]) == (
        "shop",
        "feat",
        "feat",
    )
    assert listing["error"] is None
    findings = listing["findings"]
    assert [f["id"] for f in findings] == [3, 1, 4, 2]  # info included, 5 capped
    first, missing = findings[0], findings[2]
    assert first["category"] == "dependency" and first["uri"] == (tmp_path / "uv.lock").as_uri()
    assert first["line"] == 1 and first["url"] == f"{URL}/ui/findings/3"
    assert missing["uri"] is None and missing["file"] == "web/package-lock.json"
    assert findings[1]["title"] == "Command injection" and findings[1]["category"] == "code"


def test_hover_explains_the_finding_with_escaped_text(tmp_path):
    """Hovering the line of a stored finding gives why it matters, the excerpt, the fix and the
    links; the text of the finding is escaped (no link nor HTML), the CWE links to MITRE."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")
    found = result("app.py", 2, 7, "high")
    found["properties"] |= {
        "description": "User input reaches a shell [click](https://evil.example) <b>now</b>",
        "evidence": "os.system(cmd)  # ``` fence",
        "recommendation": "Use subprocess.run with a list.",
        "owasp": "A03:2021",
        "reportId": 3,
    }

    def answers(route, query):
        return ok(GATE if route == "gate" else sarif([found], "abcdef1234"))

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n"),
        ("diff", "--quiet", "abcdef1234", "--", "app.py"): (0, ""),
    }
    session = Session(tmp_path, answers, git, options={"scanOnSave": False})
    session.start()
    uri = (tmp_path / "app.py").as_uri()
    session.send("textDocument/hover", {"textDocument": {"uri": uri}, "position": {"line": 1}}, 5)
    session.send("textDocument/hover", {"textDocument": {"uri": uri}, "position": {"line": 0}}, 6)
    replies = {m["id"]: m["result"] for m in parse(session.out.getvalue()) if m.get("id") in (5, 6)}
    assert replies[6] is None  # no finding on the first line
    card = replies[5]["contents"]["value"]
    assert replies[5]["contents"]["kind"] == "markdown"
    assert "**High** · `PY-012`" in card
    assert "[CWE-78](https://cwe.mitre.org/data/definitions/78.html)" in card
    assert "\\[click\\]\\(https://evil\\.example\\)" in card and "<b>" not in card
    assert "````\nos.system(cmd)  # ``` fence\n````" in card
    assert "**How to fix**: Use subprocess\\.run with a list\\." in card
    assert f"[Open in Security Review]({URL}/ui/findings/7)" in card
    # The view gets the same explanation
    session.send("secreview/findings", {}, 7)
    (reply,) = [m for m in parse(session.out.getvalue()) if m.get("id") == 7]
    (listed,) = reply["result"]["findings"]
    assert listed["recommendation"] == "Use subprocess.run with a list."
    assert listed["reportId"] == 3 and listed["owasp"] == "A03:2021" and listed["cwe"] == "CWE-78"


def test_save_scans_one_file_without_saving(tmp_path):
    """Scan on save sends a single file with save false and keeps its own diagnostics."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")
    match = {
        "rule_id": "PY-001",
        "title": "Shell",
        "severity": "high",
        "cwe": "CWE-78",
        "line": 2,
        "excerpt": "os.system(cmd)",
        "advice": "Avoid the shell",
    }

    def answers(route, query):
        if route == "scan/code":
            return ok(json.dumps({"files": [{"file": "app.py", "matches": [match]}]}).encode())
        return ok(GATE if route == "gate" else sarif([]))

    session = Session(tmp_path, answers)
    session.start()
    uri = (tmp_path / "app.py").as_uri()
    session.send("textDocument/didSave", {"textDocument": {"uri": uri}})
    assert not [r for r in session.requests if "scan/code" in r[1]]  # debounced
    session.timers[-1].function()
    method, url, body = next(r for r in session.requests if "scan/code" in r[1])
    sent = json.loads(body)
    assert method == "POST" and sent["save"] is False and sent["project"] == "shop"
    assert sent["files"] == [{"path": "app.py", "content": "import os\nos.system(cmd)\n"}]
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
    assert diagnostic["source"] == "secreview (scan)" and diagnostic["range"]["start"]["line"] == 1


def test_scan_backs_off_on_429_without_error(tmp_path):
    """A 429 suspends the scans for Retry-After and shows no error."""
    (tmp_path / "app.py").write_text("x = 1\n")

    def answers(route, query):
        if route == "scan/code":
            return 429, "application/json", b"{}", "30"
        return ok(GATE if route == "gate" else sarif([]))

    session = Session(tmp_path, answers)
    session.start()
    uri = (tmp_path / "app.py").as_uri()
    for _ in range(2):
        session.send("textDocument/didSave", {"textDocument": {"uri": uri}})
        session.timers[-1].function()
    assert len([r for r in session.requests if "scan/code" in r[1]]) == 1
    assert not session.sent("window/showMessage")


@pytest.mark.parametrize(
    ("name", "line", "expected"),
    [
        ("app.py", "os.system(cmd)", "  # secreview:ignore PY-012 (justify)"),
        ("Main.java", "run(cmd);", "  // secreview:ignore PY-012 (justify)"),
    ],
)
def test_code_actions_insert_ignore_comment_and_open_finding(tmp_path, name, line, expected):
    """The ignore action edits the end of the line in the comment syntax of the language."""
    (tmp_path / name).write_text(f"{line}\n")
    session = Session(tmp_path, lambda route, query: ok(b"{}"))
    session.start()
    uri = (tmp_path / name).as_uri()
    diagnostic = {
        "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 5}},
        "code": "PY-012",
        "source": "secreview",
        "data": {"ruleId": "PY-012", "findingId": 7},
    }
    session.send(
        "textDocument/codeAction",
        {"textDocument": {"uri": uri}, "context": {"diagnostics": [diagnostic]}},
        2,
    )
    actions = parse(session.out.getvalue())[-1]["result"]
    (edit,) = actions[0]["edit"]["changes"][uri]
    assert edit["newText"] == expected
    assert edit["range"]["start"] == {"line": 0, "character": len(line)}
    assert actions[1]["title"] == "Open PY-012 in Security Review"
    assert actions[1]["command"] == {
        "title": "Open PY-012 in Security Review",
        "command": "secreview.openFinding",
        "arguments": [7],
    }
    session.send(
        "workspace/executeCommand", {"command": "secreview.openFinding", "arguments": [7]}, 3
    )
    (shown,) = [
        m for m in parse(session.out.getvalue()) if m.get("method") == "window/showDocument"
    ]
    assert shown["params"] == {"uri": f"{URL}/ui/findings/7", "external": True}


def test_hidden_text_is_flagged_offline(tmp_path):
    """Invisible characters in an open document are a warning, without any request."""
    session = Session(tmp_path, lambda route, query: ok(GATE if route == "gate" else sarif([])))
    session.start()
    before = len(session.requests)
    path = tmp_path / "notes.py"
    uri = path.as_uri()
    text = "x = 1\n# note\u200b\u200b\u200b\u200b\u200b\u200b hidden\n"
    session.send(
        "textDocument/didOpen",
        {"textDocument": {"uri": uri, "languageId": "python", "version": 1, "text": text}},
    )
    diagnostics = session.diagnostics(path)
    assert diagnostics and diagnostics[0]["source"] == "secreview (ai)"
    assert diagnostics[0]["severity"] == lsp.WARNING
    assert len(session.requests) == before


def test_refused_token_is_reported_without_leaking_it(tmp_path):
    """A 401 becomes status.error; the token appears nowhere in the output."""
    session = Session(
        tmp_path, lambda route, query: (401, "application/json", b'{"detail": "bad"}', None)
    )
    session.start()
    status = session.sent("secreview/status")[-1]
    assert "401" in status["error"] and status["gate"] is None
    assert status["authenticated"] is False  # the editor offers the sign-in
    session.send("secreview/findings", {}, 9)
    (reply,) = [m for m in parse(session.out.getvalue()) if m.get("id") == 9]
    assert reply["result"] == {"findings": [], "error": status["error"]}  # not "no finding"
    assert TOKEN.encode() not in session.out.getvalue()


def test_malformed_frame_fails_closed():
    """A missing, huge or non numeric Content-Length stops the server instead of guessing."""
    for header in (
        b"X: 1\r\n\r\n{}",
        b"Content-Length: abc\r\n\r\n",
        b"Content-Length: 99999999999\r\n\r\n",
    ):
        with pytest.raises(ValueError):
            lsp.read_message(io.BytesIO(header))


ACCESS, REFRESH, REFRESH_2 = "sr_access_one", "sr_refresh_one", "sr_refresh_two"


class Browser(io.BytesIO):
    """Output of the server that plays the browser: it follows ``window/showDocument`` and
    answers the loopback callback with the state of the request (or a wrong one)."""

    def __init__(self, state: str | None = None) -> None:
        super().__init__()
        self.state, self.threads, self.urls = state, [], []

    def write(self, data) -> int:
        written = super().write(data)
        if b"window/showDocument" in data and b"/authorize" in data:
            message = json.loads(data.split(b"\r\n\r\n", 1)[1])
            self.urls.append(message["params"]["uri"])
            thread = threading.Thread(target=self.follow, args=(message["params"]["uri"],))
            thread.start()
            self.threads.append(thread)
        return written

    def follow(self, uri: str) -> None:
        query = parse_qs(urlsplit(uri).query)
        redirect = urlsplit(query["redirect_uri"][0])
        state = self.state or query["state"][0]
        connection = http.client.HTTPConnection(redirect.hostname, redirect.port, timeout=10)
        connection.request("GET", f"{redirect.path}?code=authcode&state={state}")
        connection.getresponse().read()
        connection.close()


def ide_finding(finding_id: int, path: str, line: int, commit: str) -> dict:
    return {
        "id": finding_id,
        "rule_id": "PY-012",
        "title": "Command injection",
        "severity": "high",
        "status": "open",
        "cwe": "CWE-78",
        "file_path": path,
        "line_start": line,
        "line_end": line,
        "recommendation": "Use a list of arguments",
        "report_id": 3,
        "branch": "dev",
        "commit_sha": commit,
        "report_created_at": "2026-01-01T00:00:00Z",
        "url": f"/ui/findings/{finding_id}",
    }


def oauth_controller(calls: list):
    """The routes of the controller used by the OAuth tests: the first ide call is refused
    (401) to force a renewal, the pages of the findings are two items long."""
    findings = [
        ide_finding(1, "a.py", 2, "abcdef1"),
        ide_finding(2, "b.py", 1, "1234567") | {"branch": None},
    ]
    state = {"refused": False, "tokens": 0}

    def answers(route, query):
        calls.append((route, query))
        if route == ".well-known/oauth-authorization-server":
            return ok(b'{"scopes_supported": ["mcp", "ide"]}')
        if route == "register":
            return 201, "application/json", b'{"client_id": "cid"}', None
        if route == "token":
            state["tokens"] += 1
            refresh, access = (REFRESH, ACCESS) if state["tokens"] == 1 else (REFRESH_2, "sr_a2")
            return ok(
                json.dumps(
                    {
                        "access_token": access,
                        "refresh_token": refresh,
                        "expires_in": 3600,
                        "scope": "ide",
                    }
                ).encode()
            )
        if route == "revoke":
            return ok(b"{}")
        if route == "ide/findings":
            if not state["refused"]:
                state["refused"] = True
                return 401, "application/json", b'{"detail": "expired"}', None
            offset = int(parse_qs(query)["offset"][0])
            page = findings[offset : offset + 1]  # the server caps the page: one item
            return ok(json.dumps({"total": 2, "other_branches": 3, "findings": page}).encode())
        if route == "ide/gate":
            return ok(GATE)
        if route == "ide/codebase-review":
            review = {"due": True, "reasons": ["interval"], "last_review_at": None, "x": 1}
            return ok(json.dumps(review).encode())
        if route == "ide/new-code":
            assert parse_qs(query)["head_commit"] == ["a" * 40]
            evaluation = {
                "passed": True,
                "blocking_findings": 0,
                "new_findings": 1,
                "existing_findings": 4,
                "indeterminate_findings": 2,
                "base_fallback": True,
                "created_at": "2026-12-22T10:00:00Z",
            }
            return ok(json.dumps(evaluation).encode())
        return 404, "application/json", b"{}", None

    return answers


def secrets_sent(session: Session) -> list:
    return [
        m["params"]
        for m in parse(session.out.getvalue())
        if m.get("method") == "secreview/storeSecret"
    ]


def test_sign_in_uses_ide_routes_and_keeps_secret(tmp_path):
    """signIn: browser flow, secret handed to the wrapper, ide routes with per-finding
    shifted-line downgrade, renewal after a 401; signOut revokes and returns to the ci token."""
    (tmp_path / "a.py").write_text("import os\nos.system(cmd)\n")
    (tmp_path / "b.py").write_text("os.system(cmd)\n")
    calls: list = []
    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "dev\n"),
        ("rev-parse", "HEAD"): (0, "a" * 40 + "\n"),
        ("diff", "--quiet", "abcdef1", "--", "a.py"): (1, ""),  # a.py changed since c1
        ("diff", "--quiet", "1234567", "--", "b.py"): (0, ""),
    }
    out = Browser()
    session = Session(tmp_path, oauth_controller(calls), git, out=out)
    session.start()
    session.send("workspace/executeCommand", {"command": "secreview.signIn"}, 2)
    for thread in out.threads:
        thread.join()
    (url,) = out.urls
    query = parse_qs(urlsplit(url).query)
    assert query["scope"] == ["ide"] and query["code_challenge_method"] == ["S256"]
    assert query["resource"] == [f"{URL}/api/v1/ide"]
    token_call = next(b for m, u, b in session.requests if u.endswith("/token"))
    assert b"grant_type=authorization_code" in token_call and b"code_verifier=" in token_call
    # The secret is handed to the wrapper, compact JSON of the client and the refresh token
    assert secrets_sent(session)[0] == {
        "name": "refreshToken",
        "value": json.dumps(
            {"issuer": URL, "client_id": "cid", "refresh_token": REFRESH}, separators=(",", ":")
        ),
    }
    status = session.sent("secreview/status")[-1]
    assert status["authenticated"] and status["findings"] == 2 and status["error"] is None
    assert status["hiddenFindings"] == 3
    assert status["gate"]["blocking"] == 2
    assert status["codebaseReview"] == {"due": True, "reasons": ["interval"], "lastReviewAt": None}
    # The diff-aware verdict of HEAD, which the historical gate above may contradict
    assert status["newCode"] == {
        "passed": True,
        "headCommit": "a" * 40,
        "blocking": 0,
        "new": 1,
        "existing": 4,
        "indeterminate": 2,
        "baseFallback": True,
        "evaluatedAt": "2026-12-22T10:00:00Z",
    }
    # The 401 renewed the grant once: the secret rotated, the retry used the new access token
    assert secrets_sent(session)[-1]["value"] == json.dumps(
        {"issuer": URL, "client_id": "cid", "refresh_token": REFRESH_2}, separators=(",", ":")
    )
    assert session.auth[-1] == "Bearer sr_a2"
    # A Controller server without the route: no codebase review state, no error
    answers = session.answers
    session.answers = lambda route, query: (
        (404, "application/json", b"{}", None)
        if route == "ide/codebase-review"
        else answers(route, query)
    )
    session.send("workspace/executeCommand", {"command": "secreview.refresh"}, 4)
    status = session.sent("secreview/status")[-1]
    assert status["codebaseReview"] is None and status["error"] is None
    session.answers = answers
    shifted = session.diagnostics(tmp_path / "a.py")[0]
    kept = session.diagnostics(tmp_path / "b.py")[0]
    assert shifted["severity"] == lsp.HINT and "abcdef1" in shifted["message"]
    assert kept["severity"] == lsp.ERROR
    assert kept["codeDescription"]["href"] == f"{URL}/ui/findings/2"
    # Each diagnostic names the branch of its report, or a report without a branch
    assert "Report of branch dev" in shifted["message"]
    assert "Report without branch" in kept["message"]
    # No access token in the output; the refresh token only in storeSecret requests
    output = session.out.getvalue().decode()
    assert ACCESS not in output and "sr_a2" not in output and "authcode" not in output
    holders = [m for m in parse(session.out.getvalue()) if REFRESH in json.dumps(m)]
    assert holders and all(m.get("method") == "secreview/storeSecret" for m in holders)
    # Sign out: revoked, secret erased, back to the ci routes
    session.send("workspace/executeCommand", {"command": "secreview.signOut"}, 3)
    assert any(route == "revoke" for route, _ in calls)
    assert secrets_sent(session)[-1]["value"] is None
    assert session.requests[-1][1].startswith(f"{URL}/api/v1/ci/")
    assert session.auth[-1] == f"Bearer {TOKEN}"


def test_restart_refreshes_from_stored_secret_and_refuses_wrong_state(tmp_path):
    """The secret of the wrapper signs in again without a browser; a callback with another
    state is refused before any code exchange."""
    calls: list = []
    secret = json.dumps({"client_id": "cid", "refresh_token": REFRESH})
    session = Session(
        tmp_path, oauth_controller(calls), {}, token=None, env={lsp.IDE_SECRET_VARIABLE: secret}
    )
    session.start()
    assert session.sent("secreview/status")[-1]["authenticated"] is True
    assert any(b"grant_type=refresh_token" in (b or b"") for _, _, b in session.requests)
    other_calls: list = []
    forged = Browser(state="forged")
    session = Session(tmp_path, oauth_controller(other_calls), {}, out=forged)
    session.start()
    session.send("workspace/executeCommand", {"command": "secreview.signIn"}, 2)
    for thread in forged.threads:
        thread.join()
    assert not any(route == "token" for route, _ in other_calls)
    assert any("Sign-in failed" in m["message"] for m in session.sent("window/showMessage"))


class RecordingGit(dict):
    """Git answers that record the commands run."""

    def __init__(self, answers: dict) -> None:
        super().__init__(answers)
        self.calls: list[tuple] = []

    def get(self, key, default=None):
        self.calls.append(key)
        return super().get(key, default)


def test_new_branch_inherits_nearest_branch_from_git_history(tmp_path):
    """With the ide token and no fallbackBranch: the base branch is found in the git history
    among the branches of the reports (the one missing the fewest commits of HEAD), the server
    merges its issues (``base``), an inherited finding a later scan of the branch no longer
    found is only a hint, and the history is read again only when HEAD changes. A deleted
    branch, merged and closer to HEAD, is not a base."""
    for name in ("a.py", "b.py", "c.py"):
        (tmp_path / name).write_text("os.system(cmd)\n")
    calls: list = []
    branches = [
        {"branch": "merged", "commit_sha": "d4d4d4d", "last_report_at": "2026-12-21T00:00:00Z"},
        {"branch": "feat-y", "commit_sha": "c3c3c3c", "last_report_at": "2026-12-20T00:00:00Z"},
        {"branch": "dev", "commit_sha": "c1c1c1c", "last_report_at": "2026-12-19T00:00:00Z"},
        {"branch": "master", "commit_sha": None, "last_report_at": "2026-11-01T00:00:00Z"},
    ]
    findings = [
        ide_finding(1, "a.py", 1, "c1c1c1c"),
        ide_finding(2, "b.py", 1, "c1c1c1c") | {"fixed_on_branch_at": "2026-12-21T08:00:00Z"},
        ide_finding(3, "c.py", 1, "f0f0f0f") | {"branch": "feat-x"},
    ]

    def answers(route, query):
        calls.append((route, parse_qs(query)))
        if route == "token":
            body = {"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600}
            return ok(json.dumps(body | {"scope": "ide"}).encode())
        if route == "ide/branches":
            return ok(json.dumps({"project": "shop", "branches": branches}).encode())
        if route == "ide/findings":
            page = {"total": 3, "other_branches": 4, "base": "dev", "findings": findings}
            return ok(json.dumps(page).encode())
        if route == "ide/gate":
            return ok(GATE)
        return 404, "application/json", b"{}", None

    git = RecordingGit(
        {
            ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat-x\n"),
            ("rev-parse", "HEAD"): (0, "aaaaaaa1\n"),
            (
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads",
                "refs/remotes/origin",
            ): (
                0,
                "refs/heads/feat-x\nrefs/heads/dev\nrefs/remotes/origin/feat-y\n"
                "refs/remotes/origin/master\n",
            ),
            # merged: deleted, the clone still has the commit of its report
            ("rev-parse", "--verify", "--quiet", "d4d4d4d^{commit}"): (0, "d4d4d4d\n"),
            ("rev-list", "--left-right", "--count", "d4d4d4d...HEAD"): (0, "0\t1\n"),
            ("rev-parse", "--verify", "--quiet", "c3c3c3c^{commit}"): (0, "c3c3c3c\n"),
            ("rev-parse", "--verify", "--quiet", "c1c1c1c^{commit}"): (0, "c1c1c1c\n"),
            # master: no report commit, its remote branch is known
            ("rev-parse", "--verify", "--quiet", "refs/remotes/origin/master^{commit}"): (
                0,
                "b2b2b2b\n",
            ),
            # behind, ahead: feat-y lacks 4 commits of HEAD, dev 2, master 9
            ("rev-list", "--left-right", "--count", "c3c3c3c...HEAD"): (0, "1\t4\n"),
            ("rev-list", "--left-right", "--count", "c1c1c1c...HEAD"): (0, "6\t2\n"),
            ("rev-list", "--left-right", "--count", "b2b2b2b...HEAD"): (0, "40\t9\n"),
            # The files did not change since the commits of their reports
            ("diff", "--quiet", "c1c1c1c", "--", "a.py"): (0, ""),
            ("diff", "--quiet", "c1c1c1c", "--", "b.py"): (0, ""),
            ("diff", "--quiet", "f0f0f0f", "--", "c.py"): (0, ""),
        }
    )
    secret = json.dumps({"client_id": "cid", "refresh_token": REFRESH})
    session = Session(tmp_path, answers, git, token=None, env={lsp.IDE_SECRET_VARIABLE: secret})
    session.start()
    status = session.sent("secreview/status")[-1]
    assert status["branch"] == "feat-x" and status["shownBranch"] == "feat-x"
    assert status["baseBranch"] == "dev" and status["baseSource"] == "auto"
    assert status["findings"] == 3 and status["inheritedFindings"] == 2
    assert status["fixedOnBranch"] == 1 and status["hiddenFindings"] == 4
    (findings_query,) = [q for route, q in calls if route == "ide/findings"]
    assert findings_query["branch"] == ["feat-x"] and findings_query["base"] == ["dev"]
    (gate_query,) = [q for route, q in calls if route == "ide/gate"]
    assert gate_query["branch"] == ["feat-x"] and gate_query["base"] == ["dev"]
    inherited = session.diagnostics(tmp_path / "a.py")[0]
    assert inherited["severity"] == lsp.ERROR
    assert "Report of branch dev (inherited)" in inherited["message"]
    fixed = session.diagnostics(tmp_path / "b.py")[0]
    assert fixed["severity"] == lsp.HINT and "probably fixed on this branch" in fixed["message"]
    own = session.diagnostics(tmp_path / "c.py")[0]
    assert "inherited" not in own["message"] and own["data"]["inherited"] is False
    # The listing marks the inherited findings and names the base branch
    session.send("secreview/findings", {}, 9)
    (reply,) = [m for m in parse(session.out.getvalue()) if m.get("id") == 9]
    listing = reply["result"]
    assert listing["baseBranch"] == "dev"
    marks = {f["id"]: (f["inherited"], f["fixedOnBranchAt"]) for f in listing["findings"]}
    assert marks == {1: (True, None), 2: (True, "2026-12-21T08:00:00Z"), 3: (False, None)}
    # Same HEAD and branches: the git history is not read again
    counted = [c for c in git.calls if c[0] == "rev-list"]
    session.send("workspace/executeCommand", {"command": "secreview.refresh"}, 10)
    assert [c for c in git.calls if c[0] == "rev-list"] == counted


@pytest.mark.parametrize(
    ("master_first_report", "expected"),
    [(None, None), ("2026-12-28T00:00:00Z", "master")],
)
def test_branch_created_from_the_current_one_is_not_its_base(
    tmp_path, master_first_report, expected
):
    """On dev, a feature branch merged but not deleted, first reported after dev, is not its base
    even when it is the closest; the default branch is one whenever it was first reported."""
    reported = [("feat-x", "c1c1c1c", "2026-12-27T00:00:00Z"), ("dev", "aaaaaaa1", "2026-11-01")]
    if master_first_report:
        reported.append(("master", "b2b2b2b", master_first_report))
    branches = [
        {"branch": name, "commit_sha": commit, "first_report_at": first}
        for name, commit, first in reported
    ]

    def answers(route, query):
        if route == "token":
            body = {"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600}
            return ok(json.dumps(body | {"scope": "ide"}).encode())
        if route == "ide/branches":
            return ok(json.dumps({"project": "shop", "branches": branches}).encode())
        if route == "ide/findings":
            base = parse_qs(query).get("base", [None])[0]
            return ok(json.dumps({"total": 0, "base": base, "findings": []}).encode())
        return 404, "application/json", b"{}", None

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "dev\n"),
        ("rev-parse", "HEAD"): (0, "aaaaaaa1\n"),
        ("symbolic-ref", "--short", "refs/remotes/origin/HEAD"): (0, "origin/master\n"),
        ("for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes/origin"): (
            0,
            "refs/heads/dev\nrefs/heads/feat-x\nrefs/remotes/origin/master\n",
        ),
        ("rev-parse", "--verify", "--quiet", "c1c1c1c^{commit}"): (0, "c1c1c1c\n"),
        ("rev-parse", "--verify", "--quiet", "b2b2b2b^{commit}"): (0, "b2b2b2b\n"),
        ("rev-list", "--left-right", "--count", "c1c1c1c...HEAD"): (0, "0\t2\n"),
        ("rev-list", "--left-right", "--count", "b2b2b2b...HEAD"): (0, "0\t25\n"),
    }
    secret = json.dumps({"client_id": "cid", "refresh_token": REFRESH})
    session = Session(tmp_path, answers, git, token=None, env={lsp.IDE_SECRET_VARIABLE: secret})
    session.start()
    status = session.sent("secreview/status")[-1]
    assert status["error"] is None and status["branch"] == "dev"
    assert status["baseBranch"] == expected


def test_unknown_project_is_reported_with_the_name_used(tmp_path):
    """A project the Controller server does not know (the repository name differs from the
    project of the reports) is an error naming the project, not zero findings and a passed
    gate."""

    def answers(route, query):
        if route == "token":
            body = {"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600}
            return ok(json.dumps(body | {"scope": "ide"}).encode())
        return 404, "application/json", b'{"detail": "Project not found"}', None

    secret = json.dumps({"client_id": "cid", "refresh_token": REFRESH})
    session = Session(tmp_path, answers, token=None, env={lsp.IDE_SECRET_VARIABLE: secret})
    session.start()
    status = session.sent("secreview/status")[-1]
    assert "Project 'shop' not found" in status["error"]
    assert "project option" in status["error"] and status["gate"] is None


class Vault(io.BytesIO):
    """Output of the server that plays an editor whose windows share one vault."""

    def __init__(self) -> None:
        super().__init__()
        self.value: str | None = None
        self.session: Session | None = None

    def write(self, data) -> int:
        written = super().write(data)
        message = json.loads(data.split(b"\r\n\r\n", 1)[1])
        method = message.get("method")
        if method == "secreview/storeSecret":
            self.value = message["params"]["value"]
        if method in ("secreview/storeSecret", "secreview/readSecret"):
            result = self.value if method == "secreview/readSecret" else None
            self.session.server._dispatch({"id": message["id"], "result": result})
        return written


def test_a_window_follows_the_sign_in_of_another_window(tmp_path):
    """``secretChanged`` makes a signed-out window use the sign-in found in the shared vault,
    then follow the sign-out; the secret never leaves the vault requests."""
    out = Vault()
    session = out.session = Session(
        tmp_path, oauth_controller([]), {}, options={"readSecret": True}, token=None, out=out
    )
    session.start()
    assert session.sent("secreview/status")[-1]["authenticated"] is False
    out.value = json.dumps({"client_id": "cid", "refresh_token": REFRESH})
    session.send("secreview/secretChanged", {})
    assert session.sent("secreview/status")[-1]["authenticated"] is True
    assert json.loads(out.value)["access_token"] == "sr_a2"
    holders = [m for m in parse(out.getvalue()) if "sr_a2" in json.dumps(m)]
    assert {m.get("method") for m in holders} == {"secreview/storeSecret"}
    out.value = None
    session.send("secreview/secretChanged", {})
    assert session.sent("secreview/status")[-1]["authenticated"] is False


def test_event_stream_refreshes_the_findings_and_falls_back_to_the_periodic_refresh(tmp_path):
    """A new revision refreshes the findings once; a lost stream is opened again after a delay;
    a refused one leaves the periodic refresh, which tries it again."""
    calls: list = []
    secret = json.dumps({"client_id": "cid", "refresh_token": REFRESH})
    session = Session(tmp_path, oauth_controller(calls), {}, env={lsp.IDE_SECRET_VARIABLE: secret})
    streams: list = [
        [("revision", "1-0-0"), ("", ""), ("revision", "2-0-0"), ("revision", "3-0-0")],
        [("revision", "3-0-0")],
        ci_client.StreamRefusedError(502),
        ci_client.StreamRefusedError(404),
        ci_client.StreamRefusedError(404),
    ]
    opened: list[str] = []

    def stream(url, headers):
        assert headers["Authorization"].startswith("Bearer sr_a")
        opened.append(url)
        answer = streams.pop(0)
        if isinstance(answer, Exception):
            raise answer
        yield from answer

    def refreshes() -> int:
        return len(session.sent("secreview/status"))

    session.server._stream = stream
    session.start()
    assert opened == [f"{URL}/api/v1/ide/events?project=shop"]
    # The first revision is the state just read; the two next ones make a single refresh
    refresh, retry, periodic = session.timers
    assert refreshes() == 1 and refresh.delay <= lsp.EVENT_REFRESH_SECONDS + 1
    assert retry.delay >= lsp.STREAM_RETRY_SECONDS[0] and periodic.delay == 600
    refresh.function()
    assert refreshes() == 2 and len(opened) == 1  # a retry is planned: no second stream
    # Opened again on the same revision: nothing to read
    retry.function()
    assert len(opened) == 2 and refreshes() == 2
    # A proxy without its server (restart) is a lost stream
    session.timers[-1].function()
    assert len(opened) == 3 and session.timers[-1].delay >= lsp.STREAM_RETRY_SECONDS[2]
    # Refused (older Controller server): no more retry, only the periodic refresh
    session.timers[-1].function()
    assert len(opened) == 4 and session.timers[-1].cancelled is False
    assert "No live updates" in session.sent("window/logMessage")[-1]["message"]
    periodic.function()
    assert refreshes() == 3 and len(opened) == 5
    assert session.timers[-1].delay == 600


def test_event_stream_client_reads_events_and_refuses_another_answer():
    """The events and keep-alives of a real answer; anything but an event stream is refused."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            events = self.path == "/events"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if events else "text/html")
            self.end_headers()
            self.wfile.write(b"event: revision\ndata: 1-2-3\n\n: ping\n\n")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        events = [e for e in ci_client.urllib_stream()(f"{base}/events", {}) if e != ("", "")]
        assert events == [("revision", "1-2-3")]
        with pytest.raises(ci_client.StreamRefusedError):
            list(ci_client.urllib_stream()(f"{base}/login", {}))
    finally:
        server.shutdown()
        server.server_close()
