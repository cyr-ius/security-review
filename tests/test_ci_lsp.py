"""Tests of the language server of the IDE integration (``security-review-ci lsp``)."""

import io
import json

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


class FakeTimer(lsp.Cancelable):
    """A scheduled call that the test runs by hand."""

    def __init__(self, delay: float, function) -> None:
        self.delay, self.function, self.cancelled = delay, function, False

    def cancel(self) -> None:
        self.cancelled = True


class Session:
    """A server driven in memory: inline background work, hand-run timers, fake controller."""

    def __init__(self, tmp_path, answers, git_answers=None, options=None, token=TOKEN):
        self.requests: list[tuple[str, str, bytes | None]] = []
        self.answers = answers
        self.timers: list[FakeTimer] = []
        self.out = io.BytesIO()
        self.root = tmp_path.resolve()
        git_answers = git_answers or {}

        def git(args):
            return git_answers.get(tuple(args), (1, ""))

        def fetch(method, url, headers, body):
            self.requests.append((method, url, body))
            route = url.split("/api/v1/ci/")[1].split("?")[0]
            query = url.split("?")[1] if "?" in url else ""
            return self.answers(route, query)

        def timer(delay, function):
            self.timers.append(FakeTimer(delay, function))
            return self.timers[-1]

        env = {lsp.URL_VARIABLE: URL, **({lsp.TOKEN_VARIABLE: token} if token else {})}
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


def result(path: str, line: int, finding_id: int = 7, severity: str = "high") -> dict:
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


def test_refresh_falls_back_to_default_branch_and_sends_status(tmp_path):
    """No report on the current branch: the fallback branch is shown and says so."""
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)\n")

    def answers(route, query):
        if route == "gate":
            return ok(GATE)
        if "branch=feat" in query:
            return ok(sarif([]))
        return ok(sarif([result("app.py", 2), result("gone.py", 1)], "abcdef1234"))

    git = {
        ("rev-parse", "--abbrev-ref", "HEAD"): (0, "feat\n"),
        ("symbolic-ref", "--short", "refs/remotes/origin/HEAD"): (0, "origin/dev\n"),
        ("diff", "--quiet", "abcdef1234", "--", "app.py"): (1, ""),
    }
    session = Session(tmp_path, answers, git)
    session.start()
    status = session.sent("secreview/status")[-1]
    assert status == {
        "project": "shop",
        "branch": "feat",
        "shownBranch": "dev",
        "findings": 1,
        "gate": {"passed": False, "failOn": "high", "blocking": 2},
        "authenticated": True,
        "error": None,
    }
    assert "branch=dev" in session.requests[1][1]
    (diagnostic,) = session.diagnostics(tmp_path / "app.py")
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
    assert actions[1]["command"] == {
        "title": "Open in Security Review",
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
