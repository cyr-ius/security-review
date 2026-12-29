"""Language server of the IDE integration (``security-review-ci lsp``).

A Language Server Protocol server over stdio (JSON-RPC 2.0, ``Content-Length`` framing) that
shows in the editor the open findings of the current branch (``GET /api/v1/ci/sarif``), the
result of the project gate, the scan of a file on save (``POST /api/v1/ci/scan/code`` with
``save: false``: nothing is stored) and the hidden text found offline by the ``AI-*`` rules of
``guard``. The contract with the editor wrappers is in ``docs/contributing/ide-integration.md``.

stdout carries the protocol only: logs go through ``window/logMessage``. The token comes from
a token provider (``SECREVIEW_CI_TOKEN`` for now) and is never an option, an argument, a log
line or a message. Standard library and relative imports only, like the rest of the package.
"""

import json
import os
import random
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import IO, Any
from urllib.parse import unquote, urlencode, urlsplit
from urllib.request import url2pathname

from . import (
    _GIT_SAFE_OPTIONS,
    _REFUSAL_HINTS,
    DEFAULT_MAX_FILE_BYTES,
    GUARD_MAX_FILE_BYTES,
    SEVERITIES,
    SKIPPED_DIRS,
    STREAM_SILENCE_SECONDS,
    TOKEN_VARIABLE,
    URL_VARIABLE,
    Fetch,
    Stream,
    StreamRefusedError,
    _busy_wait,
    _error_detail,
    _read_source,
    _version,
    controller_endpoint,
    detect_language,
    guard_matches,
    repository_name,
    urllib_fetch,
    urllib_stream,
)
from .oauth import OAuthError, OAuthTokenProvider, TokenProvider, VaultError, parse_secret

# Bound of one incoming message (the content of a file is at most a few MiB)
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_HEADER_BYTES = 8 * 1024
# Bound of the answers read by the server: lower than for the pipeline
MAX_ANSWER_BYTES = 32 * 1024 * 1024
SCAN_DEBOUNCE_SECONDS = 2.0
DEFAULT_REFRESH_MINUTES = 10
MAX_REFRESH_MINUTES = 24 * 60
DEFAULT_BACKOFF_SECONDS = 30.0
# Event stream of the Controller server: shortest time between two refreshes it asks for, and
# waits before opening it again once lost; after them, the next periodic refresh opens it
EVENT_REFRESH_SECONDS = 10.0
STREAM_RETRY_SECONDS = (5.0, 15.0, 60.0)
# A stream that ends sooner counts as lost, even after an event
STREAM_STABLE_SECONDS = 30.0
GIT_TIMEOUT_SECONDS = 10
REQUEST_TIMEOUT_SECONDS = 30.0
MAX_DIAGNOSTICS_PER_FILE = 500

SOURCE_STORED = "secreview"
SOURCE_DEPENDENCY = "secreview (dependency)"
SOURCE_SCAN = "secreview (scan)"
SOURCE_AI = "secreview (ai)"

IDE_PREFIX = "ide/"
# Findings read from the ide routes in pages, up to this many (the server caps each page);
# secreview/findings lists at most MAX_IDE_FINDINGS too, worst first, whatever the route
IDE_PAGE_SIZE = 500
MAX_IDE_FINDINGS = 5000
# Base branch: branches of the reports compared with the git history (the latest reported
# first), and the farthest a base may be (commits of HEAD it lacks: unrelated history beyond)
MAX_BASE_CANDIDATES = 20
MAX_BASE_DISTANCE = 5000
_COMMIT = re.compile(r"[0-9a-fA-F]{7,64}")
# A branch name passed to git under refs/ (never an option: no leading dash, no "..")
_BRANCH_NAME = re.compile(r"[\w][\w./+@-]*")
SIGN_IN_REQUEST = "secreview-signin-open"
SECRET_NAME = "refreshToken"
# Longest wait for the answer of the editor to a request on its vault
VAULT_TIMEOUT_SECONDS = 10.0
IDE_SECRET_VARIABLE = "SECREVIEW_IDE_REFRESH_TOKEN"

COMMANDS = (
    "secreview.refresh",
    "secreview.scanFile",
    "secreview.openFinding",
    "secreview.signIn",
    "secreview.signOut",
)

# LSP DiagnosticSeverity
ERROR, WARNING, INFORMATION, HINT = 1, 2, 3, 4
_DIAGNOSTIC_SEVERITY = {
    "critical": ERROR,
    "high": ERROR,
    "medium": WARNING,
    "low": INFORMATION,
    "info": HINT,
}
_LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}

# Line-comment syntax by scanner language (none: no quick action)
_HASH = "#"
_SLASH = "//"
_COMMENT_PREFIX = {
    "python": _HASH,
    "yaml": _HASH,
    "ruby": _HASH,
    "config": _HASH,
    "terraform": _HASH,
    "docker": _HASH,
    "gitlab-ci": _HASH,
    "java": _SLASH,
    "typescript": _SLASH,
    "javascript": _SLASH,
    "go": _SLASH,
    "csharp": _SLASH,
    "rust": _SLASH,
    "php": _SLASH,
    "kotlin": _SLASH,
    "jenkins": _SLASH,
}
_SQL_PREFIX = "--"
_RULE_ID = re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+")
_SUPPRESS = re.compile(r"secreview:ignore", re.IGNORECASE)

# Runs a git command in the workspace: (arguments) -> (exit code, stdout) or None
Git = Callable[[list[str]], tuple[int, str] | None]
Spawn = Callable[[Callable[[], None]], None]


class Cancelable:
    """Handle of a scheduled call."""

    def cancel(self) -> None:
        """Cancel the call (no effect once it has run)."""


# Schedules a call after a delay (seconds) and returns its handle; replaced by the tests
Timer = Callable[[float, Callable[[], None]], Cancelable]


def thread_timer(delay: float, function: Callable[[], None]) -> Cancelable:
    """Default timer: a daemon ``threading.Timer``."""
    timer = threading.Timer(delay, function)
    timer.daemon = True
    timer.start()
    return timer  # ty: ignore[invalid-return-type]


def thread_spawn(function: Callable[[], None]) -> None:
    """Default background runner: a daemon thread."""
    threading.Thread(target=function, daemon=True).start()


class EnvTokenProvider(TokenProvider):
    """The personal ``ci`` token of ``SECREVIEW_CI_TOKEN``, read once at startup."""

    def __init__(self, environ: dict[str, str] | None = None) -> None:
        """Read the token from ``environ`` (default: the process environment)."""
        env = os.environ if environ is None else environ
        self._token = env.get(TOKEN_VARIABLE, "").strip() or None

    def bearer(self) -> str | None:
        """Return the token, or None when ``SECREVIEW_CI_TOKEN`` is empty."""
        return self._token


class RequestError(Exception):
    """An answer the server refused, with its status and Retry-After (message without secret)."""

    def __init__(self, message: str, status: int = 0, retry_after: str | None = None) -> None:
        """Keep the status of the answer (0: unreachable) and its Retry-After header."""
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def read_message(stream: IO[bytes]) -> dict | None:
    """Read one framed JSON-RPC message; None at the end of the stream.

    Raises:
        ValueError: Malformed or oversized message (the caller must stop: fail closed).
    """
    length: int | None = None
    read = 0
    while True:
        line = stream.readline(MAX_HEADER_BYTES + 1)
        if not line:
            if read:
                raise ValueError("Unexpected end of stream in a message header")
            return None
        read += len(line)
        if read > MAX_HEADER_BYTES or not line.endswith(b"\n"):
            raise ValueError("Message header too long")
        line = line.rstrip(b"\r\n")
        if not line:
            break
        name, sep, value = line.partition(b":")
        if not sep:
            raise ValueError("Malformed message header")
        if name.strip().lower() == b"content-length":
            text = value.strip()
            if length is not None or not text.isdigit() or len(text) > 12:
                raise ValueError("Invalid Content-Length")
            length = int(text)
    if length is None:
        raise ValueError("Missing Content-Length")
    if length > MAX_MESSAGE_BYTES:
        raise ValueError(f"Message larger than {MAX_MESSAGE_BYTES} bytes")
    body = stream.read(length)
    if len(body) != length:
        raise ValueError("Unexpected end of stream in a message body")
    try:
        message = json.loads(body)
    except ValueError as exc:
        raise ValueError("Message is not JSON") from exc
    if not isinstance(message, dict):
        raise ValueError("Message is not a JSON object")
    return message


def _report_date(value: Any) -> datetime | None:
    """Date of a report given by the Controller server (UTC without an offset), None when absent
    or invalid."""
    try:
        date = datetime.fromisoformat(value)
    except TypeError, ValueError:
        return None
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def _u16(text: str) -> int:
    """Length of a text in UTF-16 code units, the unit of LSP positions."""
    return len(text.encode("utf-16-le", errors="replace")) // 2


def _line_range(first: int, last: int, lines: list[str] | None) -> dict:
    """LSP range covering the 0-based lines ``first`` to ``last`` (whole lines)."""
    end = _u16(lines[last]) if lines and 0 <= last < len(lines) else 1000
    return {
        "start": {"line": first, "character": 0},
        "end": {"line": last, "character": end},
    }


def _split_lines(text: str) -> list[str]:
    """Split a text into lines without their end of line."""
    return text.split("\n") if "\r" not in text else [x.rstrip("\r") for x in text.split("\n")]


def _git_runner(root: Path) -> Git:
    """Return the function that runs git in ``root`` with the repository configuration ignored
    where it could run a command (see _GIT_SAFE_OPTIONS)."""

    def git(args: list[str]) -> tuple[int, str] | None:
        """Run git and return its exit code and output, None if git cannot run."""
        try:
            done = subprocess.run(
                ["git", *_GIT_SAFE_OPTIONS, *args],
                cwd=root,
                capture_output=True,
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except OSError, subprocess.SubprocessError:
            return None
        return done.returncode, done.stdout.decode("utf-8", errors="replace")

    return git


_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~])")


def _md(text: str) -> str:
    """Text shown as is in Markdown: special characters escaped, no HTML nor link."""
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def _code_block(text: str) -> str:
    """Fenced code block whose fence is longer than any run of backticks of ``text``."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def _hover_card(found: dict | None, diagnostic: dict) -> str:
    """Markdown card of one finding (``found``: its explanation, None when unknown)."""
    if found is None:
        return _md(str(diagnostic.get("message", "")))
    head = [f"**{found['severity'].capitalize()}**"]
    if found.get("ruleId"):
        head.append(f"`{found['ruleId'].replace('`', '')}`")
    cwe = found.get("cwe")
    if cwe and re.fullmatch(r"CWE-\d{1,6}", cwe):
        head.append(f"[{cwe}](https://cwe.mitre.org/data/definitions/{cwe[4:]}.html)")
    if found.get("owasp"):
        head.append(_md(found["owasp"]))
    parts = [" · ".join(head), f"### {_md(found['title'])}"]
    if found.get("description"):
        parts.append(f"**Why it matters**: {_md(found['description'])}")
    if found.get("evidence"):
        parts.append("**Excerpt**\n\n" + _code_block(found["evidence"]))
    if found.get("recommendation"):
        parts.append(f"**How to fix**: {_md(found['recommendation'])}")
    url = found.get("url")
    if isinstance(url, str) and re.fullmatch(r"https?://[^\s()<>\[\]]+", url):
        parts.append(f"[Open in Security Review]({url})")
    return "\n\n".join(parts)


class LspServer:
    """The language server: one reader loop (``serve``), background work for the network."""

    def __init__(
        self,
        rfile: IO[bytes],
        wfile: IO[bytes],
        fetch: Fetch | None = None,
        tokens: TokenProvider | None = None,
        timer: Timer = thread_timer,
        spawn: Spawn = thread_spawn,
        now: Callable[[], float] = time.monotonic,
        git: Git | None = None,
        environ: dict[str, str] | None = None,
        stream: Stream | None = None,
    ) -> None:
        """Create a server over the two streams; the other arguments are replaced by the tests.
        Without ``stream``, the findings are only refreshed periodically."""
        self._rfile = rfile
        self._wfile = wfile
        self._fetch = fetch
        self._env = dict(os.environ) if environ is None else environ
        self._ci_tokens = tokens or EnvTokenProvider(self._env)
        self._oauth: OAuthTokenProvider | None = None  # the ``ide`` OAuth sign-in, when active
        # The editor lets the server read its vault, shared by its windows (``readSecret``)
        self._vault_readable = False
        self._secret_requests = 0
        # Requests on the vault waiting for their answer: event, then the answer
        self._vault_answers: dict[str, tuple[threading.Event, list[dict]]] = {}
        self._signing_in = False
        self._sign_in_url = ""
        self._timer = timer
        self._spawn = spawn
        self._now = now
        self._git_override = git
        self._git: Git = git or (lambda args: None)
        self._write_lock = threading.Lock()
        self._lock = threading.RLock()  # state shared with the background work
        self._refresh_lock = threading.Lock()
        self._initialized = False
        self._capabilities: object = None
        self._shutdown = False
        self._root: Path | None = None
        self._controller_url = ""
        self._project = ""
        self._scan_on_save = False
        self._min_severity = "low"
        self._refresh_seconds = DEFAULT_REFRESH_MINUTES * 60.0
        self._fallback_branches: list[str] = []
        # Base branch found for (HEAD, candidates): the git history is read again only when
        # one of them changes
        self._base_cache: tuple[tuple, str | None] | None = None
        # Findings of the branches read to choose the base branch, during one refresh
        self._probed: dict[str, dict] = {}
        self._refresh_timer: Cancelable | None = None
        # Event stream: its number while one is listened to or about to be opened again (0:
        # none), the last revision received, and the refresh it asked for
        self._stream = stream
        self._stream_count = 0
        self._listening = 0
        self._revision: str | None = None
        self._stream_retry: Cancelable | None = None
        self._event_refresh: Cancelable | None = None
        self._refreshed_at = float("-inf")
        # Diagnostics by source, keyed by the resolved path of the file
        self._stored: dict[Path, list[dict]] = {}
        # Stored findings as read, by file: (diagnostic, commit, first line, last line), so that
        # a save can tell again whether the file changed since the commit of the report
        self._stored_findings: dict[Path, list[tuple[dict, str | None, int, int]]] = {}
        self._scanned: dict[Path, list[dict]] = {}
        self._hidden: dict[Path, list[dict]] = {}
        self._uris: dict[Path, str] = {}
        self._documents: dict[Path, str] = {}
        self._published: set[Path] = set()
        self._status: dict[str, Any] = {}
        # Every open finding of the shown branch, files missing locally included
        # (``secreview/findings``), and the branches it was read for
        self._listing: dict[str, Any] = {"findings": []}
        # Explanation of each listed finding by id, for the hover of its diagnostics
        self._details: dict[int, dict[str, Any]] = {}
        # Scan on save: pending debounce timers, files in flight, suspension after a 429/503
        self._pending: dict[Path, Cancelable] = {}
        self._in_flight: set[Path] = set()
        self._rerun: set[Path] = set()
        self._suspended_until = 0.0

    # ── Transport ───────────────────────────────────────────────────────────

    def _send(self, message: dict) -> None:
        """Write one framed message on stdout (the LSP channel only)."""
        body = json.dumps({"jsonrpc": "2.0", **message}, separators=(",", ":")).encode("utf-8")
        frame = b"Content-Length: %d\r\n\r\n" % len(body) + body
        with self._write_lock:
            try:
                self._wfile.write(frame)
                self._wfile.flush()
            except OSError, ValueError:
                pass  # the editor is gone: the reader loop ends on its own

    def _notify(self, method: str, params: dict) -> None:
        """Send a notification."""
        self._send({"method": method, "params": params})

    def _log(self, text: str, kind: int = 3) -> None:
        """Send a ``window/logMessage`` (3: info, 2: warning, 1: error)."""
        self._notify("window/logMessage", {"type": kind, "message": text})

    def _show(self, text: str, kind: int = 3) -> None:
        """Send a ``window/showMessage``."""
        self._notify("window/showMessage", {"type": kind, "message": text})

    # ── Main loop ───────────────────────────────────────────────────────────

    def serve(self) -> int:
        """Read messages until ``exit`` or the end of the stream; return the process exit code
        (0 after ``shutdown``, 1 otherwise, as the LSP specification asks)."""
        try:
            while True:
                try:
                    message = read_message(self._rfile)
                except ValueError as exc:
                    self._log(f"Protocol error, stopping: {exc}", 1)
                    return 1
                if message is None:
                    return 0 if self._shutdown else 1
                if message.get("method") == "exit":
                    return 0 if self._shutdown else 1
                self._dispatch(message)
        finally:
            self._stop()

    def _stop(self) -> None:
        """Cancel the timers."""
        with self._lock:
            if self._refresh_timer:
                self._refresh_timer.cancel()
            self._refresh_timer = None
            self._close_events()
            for handle in self._pending.values():
                handle.cancel()
            self._pending.clear()

    def _dispatch(self, message: dict) -> None:
        """Handle one request, notification or response of the editor."""
        method = message.get("method")
        if not isinstance(method, str):
            self._response(message)  # a response to a request of the server
            return
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        request_id = message.get("id")
        is_request = "id" in message
        if is_request and (isinstance(request_id, bool) or not isinstance(request_id, (int, str))):
            return
        if is_request:
            self._request(request_id, method, params)
        else:
            self._notification(method, params)

    def _response(self, message: dict) -> None:
        """Hand over the answer of a request on the vault; a client that refuses
        ``window/showDocument`` gets the sign-in URL as a message."""
        request_id = message.get("id")
        if isinstance(request_id, str) and (waiting := self._vault_answers.get(request_id)):
            waiting[1].append(message)
            waiting[0].set()
            return
        if message.get("id") != SIGN_IN_REQUEST:
            return
        result = message.get("result")
        if "error" in message or (isinstance(result, dict) and result.get("success") is False):
            url = self._sign_in_url
            if url:
                self._show(f"Open this address in your browser to sign in: {url}")

    def _request(self, request_id: int | str, method: str, params: dict) -> None:
        """Answer a request."""
        if method == "initialize":
            self._send({"id": request_id, "result": self._initialize(params)})
            return
        if not self._initialized:
            self._reply_error(request_id, -32002, "Server not initialized")
            return
        if self._shutdown:
            self._reply_error(request_id, -32600, "Server is shut down")
            return
        if method == "shutdown":
            self._shutdown = True
            self._stop()
            self._send({"id": request_id, "result": None})
        elif method == "textDocument/hover":
            self._send({"id": request_id, "result": self._hover(params)})
        elif method == "textDocument/codeAction":
            self._send({"id": request_id, "result": self._code_actions(params)})
        elif method == "workspace/executeCommand":
            self._execute(params)
            self._send({"id": request_id, "result": None})
        elif method == "secreview/findings":
            with self._lock:
                # A failed refresh keeps the previous list (empty at first): say so, for the
                # wrapper not to show it as "no open finding"
                listing = {**self._listing, "error": self._status.get("error")}
            self._send({"id": request_id, "result": listing})
        else:
            self._reply_error(request_id, -32601, f"Method not found: {method}")

    def _reply_error(self, request_id: int | str, code: int, text: str) -> None:
        """Answer a request with a JSON-RPC error."""
        self._send({"id": request_id, "error": {"code": code, "message": text}})

    def _notification(self, method: str, params: dict) -> None:
        """Handle a notification of the editor (ignored before ``initialize``)."""
        if method == "initialized":
            self._on_initialized()
        elif not self._initialized or self._shutdown:
            return
        elif method == "textDocument/didOpen":
            document = params.get("textDocument")
            if isinstance(document, dict):
                self._on_text(document.get("uri"), document.get("text"))
        elif method == "textDocument/didChange":
            document, changes = params.get("textDocument"), params.get("contentChanges")
            if isinstance(document, dict) and isinstance(changes, list) and changes:
                last = changes[-1]  # full synchronization: the last change is the whole text
                self._on_text(
                    document.get("uri"), last.get("text") if isinstance(last, dict) else None
                )
        elif method == "textDocument/didClose":
            document = params.get("textDocument")
            if isinstance(document, dict):
                self._on_close(document.get("uri"))
        elif method == "textDocument/didSave":
            document = params.get("textDocument")
            if isinstance(document, dict):
                uri = document.get("uri")
                self._spawn(lambda: self._reevaluate(uri))
                if self._scan_on_save:
                    self._schedule_scan(uri)
        elif method == "workspace/didChangeWatchedFiles":
            changes = params.get("changes")
            if isinstance(changes, list) and any(
                isinstance(c, dict)
                and isinstance(c.get("uri"), str)
                and c["uri"].endswith(".git/HEAD")
                for c in changes
            ):
                self._spawn(self.refresh)
        elif method == "secreview/secretChanged":
            self._spawn(self._secret_changed)

    # ── Initialization ──────────────────────────────────────────────────────

    def _initialize(self, params: dict) -> dict:
        """Read the options and answer with the capabilities."""
        options = params.get("initializationOptions")
        options = options if isinstance(options, dict) else {}
        root = self._workspace_root(params)
        self._root = root
        if root is not None and self._git_override is None:
            self._git = _git_runner(root)
        url = options.get("controllerUrl")
        self._controller_url = (
            url.strip() if isinstance(url, str) and url.strip() else self._env.get(URL_VARIABLE, "")
        )
        self._vault_readable = options.get("readSecret") is True
        self._oauth = self._restore_oauth()
        severity = options.get("minSeverity")
        self._min_severity = severity if severity in SEVERITIES else "low"
        self._scan_on_save = options.get("scanOnSave") is True
        minutes = options.get("refreshMinutes")
        if isinstance(minutes, (int, float)) and not isinstance(minutes, bool) and minutes > 0:
            self._refresh_seconds = min(float(minutes), MAX_REFRESH_MINUTES) * 60.0
        fallback = options.get("fallbackBranch")
        self._fallback_branches = (
            [candidate.strip() for candidate in fallback.split(",") if candidate.strip()]
            if isinstance(fallback, str)
            else []
        )
        project = options.get("project")
        self._project = project.strip() if isinstance(project, str) and project.strip() else ""
        self._capabilities = params.get("capabilities")
        self._initialized = True
        return {
            "capabilities": {
                "textDocumentSync": {"openClose": True, "change": 1, "save": {}},
                "codeActionProvider": {"codeActionKinds": ["quickfix"]},
                "hoverProvider": True,
                "executeCommandProvider": {"commands": list(COMMANDS)},
            },
            "serverInfo": {"name": "security-review-ci", "version": _version()},
        }

    def _workspace_root(self, params: dict) -> Path | None:
        """Root directory of the workspace (first folder), or None."""
        folders = params.get("workspaceFolders")
        uri = None
        if isinstance(folders, list) and folders and isinstance(folders[0], dict):
            uri = folders[0].get("uri")
        uri = uri or params.get("rootUri")
        path = self._uri_path(uri) if isinstance(uri, str) else None
        if path is None and isinstance(params.get("rootPath"), str):
            path = Path(params["rootPath"])
        return path.resolve() if path is not None else None

    @staticmethod
    def _uri_path(uri: object) -> Path | None:
        """Convert a ``file:`` URI to a path, None for another scheme."""
        if not isinstance(uri, str):
            return None
        parts = urlsplit(uri)
        if parts.scheme != "file":
            return None
        return Path(url2pathname(unquote(parts.path)))

    def _on_initialized(self) -> None:
        """Watch ``.git/HEAD`` when the editor allows it, then load the findings and schedule
        the next refresh."""
        if not self._initialized:
            return
        capabilities = self._capabilities
        workspace = capabilities.get("workspace") if isinstance(capabilities, dict) else None
        watched = workspace.get("didChangeWatchedFiles") if isinstance(workspace, dict) else None
        if isinstance(watched, dict) and watched.get("dynamicRegistration"):
            self._send(
                {
                    "id": "secreview-watch",
                    "method": "client/registerCapability",
                    "params": {
                        "registrations": [
                            {
                                "id": "secreview-git-head",
                                "method": "workspace/didChangeWatchedFiles",
                                "registerOptions": {"watchers": [{"globPattern": "**/.git/HEAD"}]},
                            }
                        ]
                    },
                }
            )
        self._spawn(self.refresh)
        self._arm_refresh()

    def _arm_refresh(self) -> None:
        """Schedule the next periodic refresh."""
        with self._lock:
            if self._shutdown:
                return
            self._refresh_timer = self._timer(self._refresh_seconds, self.tick)

    def tick(self) -> None:
        """Periodic refresh: reload the findings and schedule the next one."""
        if self._shutdown:
            return
        self.refresh()
        self._arm_refresh()

    # ── Event stream of the Controller server ───────────────────────────────

    def _open_events(self) -> None:
        """Listen to the events of the project, unless it is already done. Called after each
        refresh: a stream given up (older Controller server, proxy) is tried again there."""
        if self._stream is None or not self._use_ide():
            return
        with self._lock:
            if self._shutdown or self._listening:
                return
            self._stream_count += 1
            number = self._listening = self._stream_count
        self._spawn(lambda: self._listen(number, 0))

    def _close_events(self) -> None:
        """Forget the stream: its thread ends at the next event or keep-alive, ignored."""
        with self._lock:
            self._listening = 0
            self._revision = None
            for handle in (self._stream_retry, self._event_refresh):
                if handle:
                    handle.cancel()
            self._stream_retry = self._event_refresh = None

    def _listen(self, number: int, failures: int) -> None:
        """Read the stream until it ends, then open it again: at once when the server ended it
        after a while, later when it was lost, at the next periodic refresh when it was refused."""
        project = self._project_name()
        while True:
            started = self._now()
            reason = "closed by the server"
            try:
                for event, data in self._stream_events(project):
                    if self._listening != number:
                        return
                    if event == "revision" and data:
                        self._on_revision(data)
                if self._now() - started >= STREAM_STABLE_SECONDS:
                    failures = 0
                    continue  # normal end: the server checks the token again
            except StreamRefusedError as exc:
                if exc.status not in (502, 504):  # a proxy, while the server restarts
                    self._give_up_events(number, str(exc))
                    return
                reason = str(exc)
            except (RequestError, ValueError) as exc:
                reason = str(exc)
                if self._now() - started >= STREAM_STABLE_SECONDS + STREAM_SILENCE_SECONDS:
                    failures = 0  # it worked for a while: restart of the server, sleep...
            if failures >= len(STREAM_RETRY_SECONDS):
                self._give_up_events(number, reason)
                return
            jitter = random.uniform(1, 1.5)  # secreview:ignore PY-008 (retry spreading, no secret)
            delay = STREAM_RETRY_SECONDS[failures] * jitter
            with self._lock:
                if self._listening == number:
                    self._stream_retry = self._timer(
                        delay, partial(self._listen, number, failures + 1)
                    )
            return

    def _give_up_events(self, number: int, reason: str) -> None:
        """Leave the updates to the periodic refresh, which will try the stream again."""
        with self._lock:
            if self._listening != number:
                return
            self._listening = 0
        self._log(
            f"No live updates ({reason}): findings refreshed every "
            f"{self._refresh_seconds / 60:g} minutes"
        )

    def _stream_events(self, project: str) -> Iterator[tuple[str, str]]:
        """Open the stream, with a renewed token after a 401."""
        provider = self._oauth
        token = provider.bearer() if provider else None
        if self._stream is None or provider is None or not token:
            raise RequestError("Not signed in")
        url = f"{self._endpoint('ide/events')}?{urlencode({'project': project})}"
        for attempt in (1, 2):
            headers = {"Authorization": f"Bearer {token}", "Accept": "text/event-stream"}
            try:
                yield from self._stream(url, headers)
                return
            except StreamRefusedError as exc:
                renewed = provider.rejected(token) if exc.status == 401 and attempt == 1 else None
                if not renewed:
                    raise
                token = renewed

    def _on_revision(self, revision: str) -> None:
        """Refresh when the project changed since the last revision. The first one only says
        where the project is: the findings have just been read."""
        with self._lock:
            known, self._revision = self._revision, revision
            if known in (None, revision) or self._event_refresh or self._shutdown:
                return
            # Changes in a row make a single refresh, and the editors do not all ask at once
            wait = max(0.0, self._refreshed_at + EVENT_REFRESH_SECONDS - self._now())
            jitter = random.uniform(0, 1)  # secreview:ignore PY-008 (refresh spreading, no secret)
            self._event_refresh = self._timer(wait + jitter, self._refresh_on_event)

    def _refresh_on_event(self) -> None:
        """Refresh asked by the stream, after the one in progress if any: that one may have read
        the findings before the change."""
        with self._lock:
            self._event_refresh = None  # a revision received from now on asks for another one
            if self._shutdown or not self._listening:
                return
        self.refresh(wait=True)

    # ── Requests to the Controller server ───────────────────────────────────

    def _api(
        self, route: str, params: dict[str, str] | None = None, payload: dict | None = None
    ) -> bytes:
        """Call a pipeline route and return the body of a 200 answer.

        Raises:
            RequestError: No URL or token, unreachable controller or refused request.
        """
        ide = route.startswith(IDE_PREFIX)
        provider: TokenProvider | None = self._oauth if ide else self._ci_tokens
        token = provider.bearer() if provider else None
        if not self._controller_url:
            raise RequestError(f"No controller URL: set {URL_VARIABLE}")
        if not token or provider is None:
            raise RequestError(
                "Not signed in: sign in from the editor"
                if ide
                else f"Not signed in: set {TOKEN_VARIABLE} and restart the server"
            )
        try:
            url = self._endpoint(route)
        except ValueError as exc:
            raise RequestError(str(exc)) from exc
        if params:
            url = f"{url}?{urlencode(params)}"
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
        if self._fetch is None:
            self._fetch = urllib_fetch(timeout=REQUEST_TIMEOUT_SECONDS)
        for attempt in (1, 2):
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            try:
                status, _, body, retry_after = self._fetch(
                    "GET" if data is None else "POST", url, headers, data
                )
            except ValueError as exc:
                raise RequestError(str(exc)) from exc
            if status == 401 and attempt == 1 and (renewed := provider.rejected(token)):
                token = renewed  # the access token expired or was revoked: one more try
                continue
            break
        if len(body) > MAX_ANSWER_BYTES:
            raise RequestError(f"Answer of {route} too large")
        if status != 200:
            detail = _error_detail(body) or _REFUSAL_HINTS.get(status, "no detail")
            raise RequestError(
                f"The controller refused the request ({status}): {detail}", status, retry_after
            )
        return body

    def _endpoint(self, route: str) -> str:
        """URL of a route: ``ide/...`` under ``/api/v1``, the others under ``/api/v1/ci``."""
        if route.startswith(IDE_PREFIX):
            return f"{self._web_base()}/api/v1/{route}"
        return controller_endpoint(self._controller_url, route)

    def _api_json(
        self, route: str, params: dict[str, str] | None = None, payload: dict | None = None
    ) -> dict:
        """Call a route and decode its JSON object."""
        body = self._api(route, params, payload)
        try:
            answer = json.loads(body)
        except ValueError as exc:
            raise RequestError(f"Unexpected answer of {route}: not JSON") from exc
        if not isinstance(answer, dict):
            raise RequestError(f"Unexpected answer of {route}: not a JSON object")
        return answer

    # ── Git ─────────────────────────────────────────────────────────────────

    def _git_text(self, args: list[str]) -> str | None:
        """Output of a successful git command, stripped, or None."""
        done = self._git(args)
        if done is None or done[0] != 0:
            return None
        return done[1].strip() or None

    def _current_branch(self) -> str | None:
        """Current branch, None when git fails or HEAD is detached."""
        branch = self._git_text(["rev-parse", "--abbrev-ref", "HEAD"])
        return None if branch in (None, "HEAD") else branch

    def _fallback_candidates(self, branch: str | None) -> list[str]:
        """Ordered fallback branches from ``fallbackBranch``, excluding the current branch."""
        return [candidate for candidate in self._fallback_branches if candidate != branch]

    def _default_branch(self) -> str | None:
        """Default branch of the repository (``origin/HEAD``), None when unknown."""
        ref = self._git_text(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
        name = ref.removeprefix("origin/") if ref else None
        return name if name and _BRANCH_NAME.fullmatch(name) and ".." not in name else None

    def _branch_commit(self, branch: str, commit: str | None) -> str | None:
        """Commit of a branch known locally: the commit of its latest report when the clone has
        it, else the tip of ``origin/<branch>`` or of the local branch."""
        refs = [f"{commit}^{{commit}}"] if commit and _COMMIT.fullmatch(commit) else []
        if _BRANCH_NAME.fullmatch(branch) and ".." not in branch:
            refs += [f"refs/remotes/origin/{branch}^{{commit}}", f"refs/heads/{branch}^{{commit}}"]
        for ref in refs:
            found = self._git_text(["rev-parse", "--verify", "--quiet", ref])
            if found and _COMMIT.fullmatch(found):
                return found
        return None

    def _distance(self, commit: str) -> tuple[int, int] | None:
        """Commits of HEAD missing from ``commit`` and commits of ``commit`` missing from HEAD,
        None when git cannot tell."""
        counts = self._git_text(["rev-list", "--left-right", "--count", f"{commit}...HEAD"])
        parts = counts.split() if counts else []
        if len(parts) != 2 or not all(part.isdigit() for part in parts):
            return None
        behind, ahead = int(parts[0]), int(parts[1])
        return ahead, behind

    def _existing_branches(self) -> set[str]:
        """Names of the local branches and of those of ``origin`` known to the clone."""
        refs = self._git_text(
            ["for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes/origin"]
        )
        return {
            ref.removeprefix("refs/heads/").removeprefix("refs/remotes/origin/")
            for ref in (refs or "").splitlines()
        }

    def _nearest_branch(self, known: list[tuple[str, str | None]]) -> str | None:
        """Branch of the reports the current branch was most likely created from: the one whose
        commit lacks the fewest commits of HEAD, then the one closest to HEAD, then the latest
        reported (``known``: branch and commit of its latest report, the latest first).

        A deleted branch is never the base: its reports remain after its merge, and its commits
        are then the closest to HEAD on the branch it was merged into."""
        head = self._git_text(["rev-parse", "HEAD"])
        if not head:
            return None
        existing = self._existing_branches()
        known = [item for item in known if item[0] in existing]
        key = (head, tuple(known))
        with self._lock:
            if self._base_cache is not None and self._base_cache[0] == key:
                return self._base_cache[1]
        best: tuple[tuple[int, int, int], str] | None = None
        for index, (branch, commit) in enumerate(known[:MAX_BASE_CANDIDATES]):
            local = self._branch_commit(branch, commit)
            distance = self._distance(local) if local else None
            if distance is None or distance[0] > MAX_BASE_DISTANCE:
                continue
            score = (*distance, index)
            if best is None or score < best[0]:
                best = (score, branch)
        nearest = best[1] if best else None
        with self._lock:
            self._base_cache = (key, nearest)
        return nearest

    def _project_name(self) -> str:
        """Project of the findings: the option, else the name of the repository."""
        if self._project:
            return self._project
        name = repository_name(self._git_text(["remote", "get-url", "origin"]) or "")
        if name:
            return name
        return self._root.name if self._root else ""

    # ── Open findings ───────────────────────────────────────────────────────

    def _web_base(self) -> str:
        """Base URL of the Controller server (without the API or UI path)."""
        marker = "/api/v1/ci/x"
        return controller_endpoint(self._controller_url, "x").removesuffix(marker)

    def refresh(self, wait: bool = False) -> None:
        """Read the findings of the current branch and the gate, publish the diagnostics and
        send ``secreview/status``."""
        if not self._refresh_lock.acquire(blocking=wait):
            return
        try:
            self._refreshed_at = self._now()
            self._refresh()
        finally:
            self._refresh_lock.release()
        self._open_events()

    def _refresh(self) -> None:
        """Body of ``refresh``."""
        project = self._project_name()
        branch = self._current_branch()
        ide = self._use_ide()
        status: dict[str, Any] = {
            "project": project,
            "branch": branch,
            "shownBranch": branch,
            "baseBranch": None,
            "baseSource": None,
            "findings": 0,
            "inheritedFindings": None,
            "fixedOnBranch": None,
            "hiddenFindings": None,
            "gate": None,
            "authenticated": ide or self._ci_tokens.bearer() is not None,
            "error": None,
            "codebaseReview": None,
            "newCode": None,
            "summary": None,
        }
        try:
            if not project:
                raise RequestError("No project: set the project option")
            base, source = self._base_branch(project, branch, ide)
            if base:
                self._log(
                    f"Branch {branch or 'HEAD'} inherits the findings of {base} "
                    f"({'fallbackBranch setting' if source == 'setting' else 'git history'})"
                )
            log = self._view_findings(project, branch, base, ide)
            shown = branch or base
            status.update(shownBranch=shown, baseBranch=base, baseSource=source)
            hidden = log.get("otherBranches")
            status["hiddenFindings"] = hidden if isinstance(hidden, int) else None
            counts = self._load(log, shown, branch)
            status["findings"] = counts["findings"]
            status["inheritedFindings"] = counts["inherited"]
            status["fixedOnBranch"] = counts["fixed"]
            status["summary"] = self._list(log, project, branch, shown, base)
        except RequestError as exc:
            if exc.status == 401:
                status["authenticated"] = False  # token refused: the editor offers the sign-in
            if ide and exc.status == 404:
                # No such project, or one the account does not read: say which name was used,
                # since it often comes from the repository name and differs from the reports'
                exc = RequestError(
                    f"Project '{project}' not found on the Controller server (or not readable "
                    "with this account): set the project option to the project of the reports",
                    404,
                )
            status["error"] = str(exc)[:500]
            self._log(f"Refresh failed: {exc}", 2)
        else:
            try:
                if ide:
                    gate_params = {"project": project}
                    if branch:
                        gate_params["branch"] = branch
                    if status["baseBranch"]:
                        gate_params["base"] = status["baseBranch"]
                    if not branch and not status["baseBranch"]:
                        gate_params["unbranched"] = "only"
                    gate = self._api_json("ide/gate", gate_params)
                else:
                    gate = self._api_json("gate", {"project": project})
                if isinstance(gate.get("passed"), bool):
                    status["gate"] = {
                        "passed": gate["passed"],
                        "failOn": gate.get("fail_on"),
                        "blocking": gate.get("blocking_findings"),
                    }
            except RequestError as exc:
                self._log(f"Gate not read: {exc}", 2)
            if ide:
                status["codebaseReview"] = self._codebase_review(project)
                if branch:
                    status["newCode"] = self._new_code(project, branch)
        with self._lock:
            self._status = status
        self._notify("secreview/status", status)

    def _codebase_review(self, project: str) -> dict[str, Any] | None:
        """Whether a review of the whole repository is asked on the project (``ide`` route
        only), None when it cannot be read (a Controller server without the route included)."""
        try:
            state = self._api_json("ide/codebase-review", {"project": project})
        except RequestError as exc:
            self._log(f"Codebase review state not read: {exc}", 3)
            return None
        reasons = state.get("reasons")
        reasons = [r for r in reasons if isinstance(r, str)] if isinstance(reasons, list) else []
        last = state.get("last_review_at")
        return {
            "due": state.get("due") is True,
            "reasons": reasons,
            "lastReviewAt": last if isinstance(last, str) else None,
        }

    def _new_code(self, project: str, branch: str) -> dict[str, Any] | None:
        """The diff-aware verdict the pipeline applied to HEAD (``ide`` route only): the gate a
        pre-push hook or a pull request runs, which the historical ``gate`` may contradict.
        None when HEAD was not evaluated or the Controller server lacks the route."""
        head = self._git_text(["rev-parse", "HEAD"])
        if not head or not _COMMIT.fullmatch(head):
            return None
        try:
            result = self._api_json(
                "ide/new-code", {"project": project, "branch": branch, "head_commit": head}
            )
        except RequestError as exc:
            self._log(f"New Code evaluation not read: {exc}", 3)
            return None
        if not isinstance(result.get("passed"), bool):
            return None

        def count(key: str) -> int:
            value = result.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) else 0

        created = result.get("created_at")
        return {
            "passed": result["passed"],
            "headCommit": head,
            "blocking": count("blocking_findings"),
            "new": count("new_findings"),
            "existing": count("existing_findings"),
            "indeterminate": count("indeterminate_findings"),
            "baseFallback": result.get("base_fallback") is True,
            "evaluatedAt": created if isinstance(created, str) else None,
        }

    def _use_ide(self) -> bool:
        """Whether the ``ide`` OAuth token is available (else the ``ci`` token is used)."""
        if self._oauth is None or not self._oauth.signed_in:
            self._join_sign_in()
        return self._oauth is not None and self._oauth.bearer() is not None

    def _base_branch(
        self, project: str, branch: str | None, ide: bool
    ) -> tuple[str | None, str | None]:
        """Branch whose findings the current branch inherits, and how it was chosen (``setting``
        or ``auto``), (None, None) when there is none.

        The first ``fallbackBranch`` candidate with reports of its own wins. Without one, the
        branch of the reports the current branch was created from, found in the git history
        among the branches of ``ide/branches`` (see _possible_bases); with the ``ci`` token
        (or a Controller server without that route), the default branch of the repository when
        it has reports.
        """
        self._probed = {}
        known = self._known_branches(project) if ide else None
        names = {name for name, _commit, _first in known} if known is not None else None
        for candidate in self._fallback_candidates(branch):
            if names is not None:
                if candidate in names:
                    return candidate, "setting"
            elif self._probe(project, candidate, ide):
                return candidate, "setting"
        if known is not None:
            nearest = self._nearest_branch(self._possible_bases(known, branch))
            return (nearest, "auto") if nearest else (None, None)
        default = self._default_branch()
        if default and default != branch and self._probe(project, default, ide):
            return default, "auto"
        return None, None

    def _possible_bases(
        self, known: list[tuple[str, str | None, datetime | None]], branch: str | None
    ) -> list[tuple[str, str | None]]:
        """Branches of the reports the current branch may have been created from.

        A branch first reported after the current one is a branch created from it (a feature
        branch merged into ``dev`` but not deleted), never its base: the git history alone
        cannot tell them apart. The default branch is kept whatever its first report."""
        started = next((first for name, _commit, first in known if name == branch), None)
        default = self._default_branch() if started else None
        return [
            (name, commit)
            for name, commit, first in known
            if name != branch
            and (started is None or first is None or first <= started or name == default)
        ]

    def _probe(self, project: str, candidate: str, ide: bool) -> bool:
        """Whether a branch has findings of reports of its own; its findings are kept for the
        merge that follows (see _view_findings)."""
        log = self._findings(project, candidate, ide)
        self._probed[candidate] = log
        return self._own_results(log, candidate)

    def _branch_log(self, project: str, branch: str | None, ide: bool) -> dict:
        """Findings of a branch (see _findings), read once per refresh."""
        log = self._probed.pop(branch, None) if branch else None
        return log if log is not None else self._findings(project, branch, ide)

    def _known_branches(self, project: str) -> list[tuple[str, str | None, datetime | None]] | None:
        """Branches of the reports of the project, the commit of their latest report and the date
        of their first one (None from an older Controller server), the latest reported first;
        None when the Controller server cannot list them (an older one)."""
        try:
            answer = self._api_json("ide/branches", {"project": project})
        except RequestError as exc:
            self._log(f"Branches of the reports not read: {exc}", 3)
            return None
        items = answer.get("branches")
        if not isinstance(items, list):
            return None
        known = []
        for item in items:
            name = item.get("branch") if isinstance(item, dict) else None
            if isinstance(name, str) and name:
                commit = item.get("commit_sha")
                commit = commit if isinstance(commit, str) and commit else None
                known.append((name, commit, _report_date(item.get("first_report_at"))))
        return known

    def _view_findings(self, project: str, branch: str | None, base: str | None, ide: bool) -> dict:
        """Open findings to show: those of the current branch and of the reports without a
        branch, with those inherited from ``base``, as one SARIF-shaped log.

        The ``ide`` route merges them itself, issue by issue (``base``); a Controller server
        that does not know ``base`` (an older one), or the ``ci`` token, gives each branch
        apart: the two lists are merged here, each finding once.
        """
        if branch is None and base is None:
            return self._tagged(self._findings(project, None, ide), None)
        if ide and branch is not None:
            log = self._findings(project, branch, ide, base)
            if base is None or log.get("base") == base:
                return log
        else:
            log = self._tagged(self._branch_log(project, branch or base, ide), branch or base)
            if branch is None or base is None:
                return log
        log = self._tagged(log, branch)
        inherited = self._tagged(self._branch_log(project, base, ide), base)
        seen = set()
        merged = []
        for result in self._results(log) + self._results(inherited):
            properties = result.get("properties")
            finding_id = properties.get("findingId") if isinstance(properties, dict) else None
            if finding_id is not None:
                if finding_id in seen:
                    continue
                seen.add(finding_id)
            merged.append(result)
        combined: dict[str, Any] = {"runs": [{"results": merged}]}
        if isinstance(log.get("otherBranches"), int):
            # Those of the base branch were counted as left out of the current branch
            combined["otherBranches"] = max(
                0, log["otherBranches"] - len(merged) + len(self._results(log))
            )
        return combined

    def _tagged(self, log: dict, branch: str | None) -> dict:
        """Give each result of a log the commit of the log (SARIF provenance) and, from an older
        Controller server that does not say it, the branch it was read for, so that two logs can
        be merged."""
        commit = self._commit_of(log)
        for result in self._results(log):
            properties = result.setdefault("properties", {})
            if not isinstance(properties, dict):
                continue
            if commit and not properties.get("commit"):
                properties["commit"] = commit
            properties.setdefault("branch", branch)
        return log

    def _own_results(self, log: dict, branch: str) -> bool:
        """Whether the log holds a finding of a report of ``branch`` itself (a result without
        the ``branch`` property, from an older Controller server, is counted as one)."""
        for result in self._results(log):
            properties = result.get("properties")
            if not isinstance(properties, dict) or "branch" not in properties:
                return True
            if properties["branch"] == branch:
                return True
        return False

    def _findings(
        self, project: str, branch: str | None, ide: bool, base: str | None = None
    ) -> dict:
        """Open findings of a branch, with the reports without a branch (``branch`` None: those
        alone), as a SARIF-shaped log: ``ide/findings`` pages with the OAuth token (each result
        carries its own commit and branch; ``otherBranches`` counts the findings left out;
        ``base`` adds the issues of that branch and ``base`` says whether the server did), the
        SARIF of the ``ci`` route else."""
        scope = {"branch": branch} if branch else {"unbranched": "only"}
        if not ide:
            return self._sarif(project, scope)
        if base:
            scope["base"] = base
        results: list[dict] = []
        other_branches = None
        answered_base = None
        offset = 0
        while len(results) < MAX_IDE_FINDINGS:
            params = {"project": project, "limit": str(IDE_PAGE_SIZE), "offset": str(offset)}
            page = self._api_json("ide/findings", params | scope)
            if other_branches is None and isinstance(page.get("other_branches"), int):
                other_branches = page["other_branches"]
            if answered_base is None and isinstance(page.get("base"), str):
                answered_base = page["base"]
            items = page.get("findings")
            items = [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []
            results.extend(self._ide_result(item) for item in items)
            offset += len(items)
            total = page.get("total")
            if not items or not isinstance(total, int) or offset >= total:
                break
        log: dict[str, Any] = {"runs": [{"results": results}]}
        if other_branches is not None:
            log["otherBranches"] = other_branches
        if answered_base is not None:
            log["base"] = answered_base
        return log

    @staticmethod
    def _ide_result(item: dict) -> dict:
        """SARIF-shaped result of a finding of ``ide/findings``."""
        start, end = item.get("line_start"), item.get("line_end")
        region = {}
        if isinstance(start, int) and not isinstance(start, bool):
            region["startLine"] = start
        if isinstance(end, int) and not isinstance(end, bool):
            region["endLine"] = end
        result: dict[str, Any] = {
            "ruleId": item.get("rule_id") or "",
            "message": {"text": str(item.get("title") or "")},
            "properties": {
                "severity": item.get("severity"),
                "findingId": item.get("id"),
                "cwe": item.get("cwe"),
                "recommendation": item.get("recommendation"),
                "url": item.get("url"),
                "commit": item.get("commit_sha"),
                "category": item.get("category"),
                "description": item.get("description"),
                "evidence": item.get("evidence"),
                "owasp": item.get("owasp"),
                "reportId": item.get("report_id"),
                "fixedOnBranchAt": item.get("fixed_on_branch_at"),
            },
        }
        if "branch" in item:
            result["properties"]["branch"] = item["branch"] or None
        file_path = item.get("file_path")
        if isinstance(file_path, str) and file_path:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_path},
                        "region": region,
                    }
                }
            ]
        return result

    def _sarif(self, project: str, scope: dict[str, str]) -> dict:
        """Download the SARIF log of the open findings of a branch with the reports without a
        branch (``scope``: ``branch``, else ``unbranched=only`` for those alone)."""
        if "branch" in scope:
            scope = scope | {"unbranched": "include"}
        return self._api_json("sarif", {"project": project} | scope)

    @staticmethod
    def _results(log: dict) -> list[dict]:
        """Results of the first run of a SARIF log."""
        runs = log.get("runs")
        run = runs[0] if isinstance(runs, list) and runs and isinstance(runs[0], dict) else {}
        results = run.get("results")
        return [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []

    def _commit_of(self, log: dict) -> str | None:
        """Commit of the report when every result agrees on it (SARIF provenance)."""
        runs = log.get("runs")
        run = runs[0] if isinstance(runs, list) and runs and isinstance(runs[0], dict) else {}
        provenance = run.get("versionControlProvenance")
        if isinstance(provenance, list) and provenance and isinstance(provenance[0], dict):
            revision = provenance[0].get("revisionId")
            return revision if isinstance(revision, str) and revision else None
        return None

    def _load(self, log: dict, shown: str | None, branch: str | None = None) -> dict[str, int]:
        """Turn the SARIF results into diagnostics of the existing files; return their count,
        how many come from the reports of another branch than ``branch`` (inherited) and how
        many of those a later scan of ``branch`` no longer found."""
        root = self._root
        log_commit = self._commit_of(log)
        base = self._web_base() if self._controller_url else ""
        findings: dict[Path, list[tuple[dict, str | None, int, int]]] = {}
        count = inherited = fixed = 0
        for result in self._results(log):
            properties = result.get("properties")
            own = properties.get("commit") if isinstance(properties, dict) else None
            commit = own if isinstance(own, str) and own else log_commit
            diagnostic = self._diagnostic(result, base, shown, commit, branch)
            location = self._location(result)
            if diagnostic is None or location is None or root is None:
                continue
            path = self._local_file(root, location[0])
            if path is None:
                continue
            bucket = findings.setdefault(path, [])
            if len(bucket) < MAX_DIAGNOSTICS_PER_FILE:
                bucket.append((diagnostic, commit, location[1], location[2]))
                count += 1
                marks = diagnostic["data"]
                inherited += marks.get("inherited") is True
                fixed += bool(marks.get("fixedOnBranchAt"))
        stored = {path: self._evaluate(path, entries) for path, entries in findings.items()}
        with self._lock:
            previous = set(self._stored)
            self._stored_findings = findings
            self._stored = stored
            for path in previous | set(stored):
                self._publish(path)
        return {"findings": count, "inherited": inherited, "fixed": fixed}

    @staticmethod
    def _severity(result: dict) -> str:
        """Severity of a SARIF result: its ``severity`` property, else from its level."""
        properties = result.get("properties")
        severity = properties.get("severity") if isinstance(properties, dict) else None
        if severity not in SEVERITIES:
            severity = _LEVEL_SEVERITY.get(str(result.get("level")), "medium")
        return severity

    @staticmethod
    def _group(result: dict) -> str:
        """``dependency`` for a vulnerable dependency, ``code`` for every other category."""
        properties = result.get("properties")
        category = properties.get("category") if isinstance(properties, dict) else None
        is_dependency = isinstance(category, str) and category.strip().lower() == "dependency"
        return "dependency" if is_dependency else "code"

    def _list(
        self,
        log: dict,
        project: str,
        branch: str | None,
        shown: str | None,
        base_branch: str | None = None,
    ) -> dict[str, dict[str, int]]:
        """Keep every open finding of the log for ``secreview/findings`` (whatever
        ``minSeverity``, files missing locally included) and return the count of those from
        ``minSeverity`` up, by group (``code``, ``dependency``) and severity."""
        root = self._root
        base = self._web_base() if self._controller_url else ""
        summary = {group: dict.fromkeys(SEVERITIES, 0) for group in ("code", "dependency")}
        findings: list[dict[str, Any]] = []
        lowest = SEVERITIES.index(self._min_severity)
        for result in self._results(log):
            severity, group = self._severity(result), self._group(result)
            if SEVERITIES.index(severity) >= lowest:
                summary[group][severity] += 1
            properties = result.get("properties")
            properties = properties if isinstance(properties, dict) else {}
            finding_id = properties.get("findingId")
            if not isinstance(finding_id, int) or isinstance(finding_id, bool):
                finding_id = None
            message = result.get("message")
            title = str(message.get("text", "")) if isinstance(message, dict) else ""
            location = self._location(result)
            path = self._local_file(root, location[0]) if location and root else None
            link = properties.get("url")
            link = link if isinstance(link, str) and link.startswith("/ui/") else None
            if link is None and finding_id is not None:
                link = f"/ui/findings/{finding_id}"
            report_branch = self._report_branch(properties, shown)
            findings.append(
                {
                    "id": finding_id,
                    "title": title.split("\n")[0][:300],
                    "severity": severity,
                    "category": group,
                    "ruleId": str(result.get("ruleId") or ""),
                    "branch": report_branch,
                    "inherited": self._inherited(report_branch, branch, shown),
                    "fixedOnBranchAt": self._fixed_at(properties),
                    "file": location[0] if location else None,
                    "line": location[1] + 1 if location else None,
                    "uri": self._uri(path) if path else None,
                    "url": f"{base}{link}" if base and link else None,
                    **self._explanation(properties),
                }
            )
        rank = {severity: index for index, severity in enumerate(SEVERITIES)}
        findings.sort(key=lambda f: (-rank[f["severity"]], f["file"] or "", f["line"] or 0))
        # The SARIF of the ci route is not paged: the summary is counted before the
        # cut, the listing keeps the worst ones only
        del findings[MAX_IDE_FINDINGS:]
        details = {f["id"]: f for f in findings if f["id"] is not None}
        with self._lock:
            self._listing = {
                "project": project,
                "branch": branch,
                "shownBranch": shown,
                "baseBranch": base_branch,
                "findings": findings,
            }
            self._details = details
        return summary

    @staticmethod
    def _explanation(properties: dict) -> dict[str, Any]:
        """What a developer needs to understand a finding: why, the excerpt, how to fix it."""

        def text(key: str, limit: int) -> str | None:
            value = properties.get(key)
            return value[:limit] if isinstance(value, str) and value.strip() else None

        report = properties.get("reportId")
        return {
            "description": text("description", 4000),
            "evidence": text("evidence", 2000),
            "recommendation": text("recommendation", 2000),
            "cwe": text("cwe", 20),
            "owasp": text("owasp", 60),
            "reportId": report
            if isinstance(report, int) and not isinstance(report, bool)
            else None,
        }

    def _hover(self, params: dict) -> dict | None:
        """Explanation of the stored findings at the position: severity, rule, why it matters,
        the excerpt, the recommended fix and the links (Markdown, text of the findings escaped)."""
        document = params.get("textDocument")
        position = params.get("position")
        path = self._document_path(document.get("uri") if isinstance(document, dict) else None)
        line = position.get("line") if isinstance(position, dict) else None
        if path is None or not isinstance(line, int) or isinstance(line, bool):
            return None
        with self._lock:
            diagnostics = list(self._stored.get(path, []))
            details = dict(self._details)
        cards = []
        for diagnostic in diagnostics:
            rng = diagnostic.get("range", {})
            if (
                not rng.get("start", {}).get("line", -1)
                <= line
                <= rng.get("end", {}).get("line", -1)
            ):
                continue
            data = diagnostic.get("data")
            finding_id = data.get("findingId") if isinstance(data, dict) else None
            found = details.get(finding_id) if isinstance(finding_id, int) else None
            cards.append(_hover_card(found, diagnostic))
        if not cards:
            return None
        return {"contents": {"kind": "markdown", "value": "\n\n---\n\n".join(cards)}}

    def _evaluate(self, path: Path, entries: list[tuple[dict, str | None, int, int]]) -> list[dict]:
        """Diagnostics of the stored findings of a file, from its current text: a finding whose
        file changed since the commit of its report is only a hint (its line may have moved)."""
        changed: dict[str, bool] = {}
        lines = self._lines(path)
        diagnostics = []
        for stored, commit, first, last in entries:
            diagnostic = dict(stored)
            if commit and commit not in changed:
                changed[commit] = self._changed_since(commit, path)
            if commit and changed[commit]:
                diagnostic["severity"] = HINT
                diagnostic["message"] += f"\n(line at commit {commit[:7]}, the file has changed)"
            diagnostic["range"] = _line_range(first, last, lines)
            diagnostics.append(diagnostic)
        return diagnostics

    def _reevaluate(self, uri: object) -> None:
        """After a save, tell again which stored findings of the file are only hints, without
        asking the Controller server: a fixed line leaves the problems panel at once (the
        finding stays open on the server until it is triaged)."""
        path = self._document_path(uri)
        if path is None:
            return
        with self._lock:
            entries = self._stored_findings.get(path)
        if not entries:
            return
        diagnostics = self._evaluate(path, entries)
        with self._lock:
            # A refresh read the findings again meanwhile: its diagnostics are newer
            if self._stored_findings.get(path) is entries:
                self._stored[path] = diagnostics
                self._publish(path)

    def _changed_since(self, commit: str, path: Path) -> bool:
        """Tell whether the file differs from its version at ``commit`` (false if unknown)."""
        if self._root is None or not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
            return False
        relative = path.relative_to(self._root).as_posix()
        done = self._git(["diff", "--quiet", commit, "--", relative])
        return done is not None and done[0] == 1

    @staticmethod
    def _location(result: dict) -> tuple[str, int, int] | None:
        """File and 0-based first and last lines of a SARIF result."""
        locations = result.get("locations")
        if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
            return None
        physical = locations[0].get("physicalLocation")
        if not isinstance(physical, dict):
            return None
        artifact = physical.get("artifactLocation")
        uri = artifact.get("uri") if isinstance(artifact, dict) else None
        if not isinstance(uri, str) or not uri:
            return None
        region = physical.get("region")
        region = region if isinstance(region, dict) else {}
        start = region.get("startLine")
        end = region.get("endLine")
        first = start - 1 if isinstance(start, int) and start > 0 else 0
        last = end - 1 if isinstance(end, int) and end >= first + 1 else first
        return unquote(uri), first, last

    @staticmethod
    def _local_file(root: Path, relative: str) -> Path | None:
        """Existing file of the workspace for a relative path of the report, else None."""
        if relative.startswith(("/", "\\")) or ":" in relative.split("/")[0]:
            return None
        try:
            path = (root / relative).resolve()
        except OSError, ValueError:
            return None
        return path if path.is_relative_to(root) and path.is_file() else None

    @staticmethod
    def _report_branch(properties: dict, shown: str | None) -> str | None:
        """Branch of the report of a finding: its ``branch`` property (None: a report without a
        branch), else the shown branch (an older Controller server)."""
        if "branch" not in properties:
            return shown
        branch = properties["branch"]
        return branch if isinstance(branch, str) and branch else None

    @staticmethod
    def _inherited(report_branch: str | None, branch: str | None, shown: str | None) -> bool:
        """Whether a finding comes from the report of another branch than the current one (a
        report without a branch describes the whole project: not inherited)."""
        return report_branch is not None and report_branch != (branch or shown)

    @staticmethod
    def _fixed_at(properties: dict) -> str | None:
        """Date of the scan of the current branch that no longer found an inherited finding."""
        value = properties.get("fixedOnBranchAt")
        return value[:40] if isinstance(value, str) and value else None

    def _origin(self, properties: dict, shown: str | None, branch: str | None = None) -> str:
        """Where a finding comes from, for its diagnostic: its branch or a report without one."""
        report_branch = self._report_branch(properties, shown)
        if not report_branch:
            return "Report without branch"
        inherited = " (inherited)" if self._inherited(report_branch, branch, shown) else ""
        return f"Report of branch {report_branch}{inherited}"

    def _diagnostic(
        self,
        result: dict,
        base: str,
        shown: str | None,
        commit: str | None,
        branch: str | None = None,
    ) -> dict | None:
        """LSP diagnostic of a SARIF result, None when below ``minSeverity``."""
        properties = result.get("properties")
        properties = properties if isinstance(properties, dict) else {}
        severity = self._severity(result)
        if SEVERITIES.index(severity) < SEVERITIES.index(self._min_severity):
            return None
        message = result.get("message")
        text = str(message.get("text", "")) if isinstance(message, dict) else ""
        parts = [text[:2000]]
        if properties.get("cwe"):
            parts.append(f"CWE: {properties['cwe']}")
        if properties.get("recommendation"):
            parts.append(f"Recommendation: {properties['recommendation']}"[:1000])
        origin = self._origin(properties, shown, branch)
        parts.append(origin + (f", commit {commit[:7]}" if commit else ""))
        fixed_at = self._fixed_at(properties)
        report_branch = self._report_branch(properties, shown)
        inherited = self._inherited(report_branch, branch, shown)
        if fixed_at and inherited:
            parts.append(
                f"Not found again by the scan of {branch or shown} of {fixed_at[:10]}: "
                "probably fixed on this branch (propose it as fixed)"
            )
        rule = str(result.get("ruleId") or "")
        finding_id = properties.get("findingId")
        finding_id = (
            finding_id if isinstance(finding_id, int) and not isinstance(finding_id, bool) else None
        )
        diagnostic: dict[str, Any] = {
            "severity": _DIAGNOSTIC_SEVERITY[severity],
            "code": rule,
            "source": SOURCE_DEPENDENCY if self._group(result) == "dependency" else SOURCE_STORED,
            "message": "\n".join(parts),
            "data": {
                "ruleId": rule,
                "findingId": finding_id,
                "inherited": inherited,
                "fixedOnBranchAt": fixed_at if inherited else None,
            },
        }
        if fixed_at and inherited:
            diagnostic["severity"] = HINT
        if finding_id is not None and base:
            link = properties.get("url")
            link = link if isinstance(link, str) and link.startswith("/ui/") else None
            diagnostic["codeDescription"] = {
                "href": f"{base}{link or f'/ui/findings/{finding_id}'}"
            }
        return diagnostic

    # ── Publication ─────────────────────────────────────────────────────────

    def _uri(self, path: Path) -> str:
        """URI of a file: the one the editor used when it opened it."""
        return self._uris.get(path) or path.as_uri()

    def _publish(self, path: Path) -> None:
        """Publish the union of the diagnostics of a file (nothing left: an empty list)."""
        with self._lock:
            diagnostics = [
                *self._stored.get(path, []),
                *self._scanned.get(path, []),
                *self._hidden.get(path, []),
            ]
            if not diagnostics and path not in self._published:
                return
            if diagnostics:
                self._published.add(path)
            else:
                self._published.discard(path)
            self._notify(
                "textDocument/publishDiagnostics",
                {"uri": self._uri(path), "diagnostics": diagnostics},
            )

    def _lines(self, path: Path) -> list[str] | None:
        """Lines of a file: the open (possibly unsaved) text, else the file on disk."""
        with self._lock:
            text = self._documents.get(path)
        if text is None:
            try:
                if path.stat().st_size > DEFAULT_MAX_FILE_BYTES * 4:
                    return None
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        return _split_lines(text)

    # ── Hidden text ─────────────────────────────────────────────────────────

    def _document_path(self, uri: object) -> Path | None:
        """Resolved path of a ``file:`` document."""
        path = self._uri_path(uri)
        if path is None or not isinstance(uri, str):
            return None
        if path.is_symlink():
            return None
        try:
            path = path.resolve()
        except OSError, ValueError:
            return None
        with self._lock:
            self._uris[path] = uri
        return path

    def _on_text(self, uri: object, text: object) -> None:
        """Remember the open text and flag its hidden text (offline ``AI-*`` rules)."""
        path = self._document_path(uri)
        if path is None or not isinstance(text, str):
            return
        with self._lock:
            self._documents[path] = text
        diagnostics: list[dict] = []
        if len(text.encode("utf-8", errors="replace")) <= GUARD_MAX_FILE_BYTES:
            lines = _split_lines(text)
            for match in guard_matches(text):
                number = match["line"] - 1
                diagnostics.append(
                    {
                        "range": _line_range(number, number, lines),
                        "severity": WARNING,
                        "code": match["rule_id"],
                        "source": SOURCE_AI,
                        "message": f"{match['title']}: {match['excerpt']}",
                        "data": {"ruleId": match["rule_id"], "findingId": None},
                    }
                )
        with self._lock:
            if diagnostics:
                self._hidden[path] = diagnostics
            else:
                self._hidden.pop(path, None)
            self._publish(path)

    def _on_close(self, uri: object) -> None:
        """Forget the open text of a document; its stored findings stay shown."""
        path = self._document_path(uri)
        if path is None:
            return
        with self._lock:
            self._documents.pop(path, None)
            self._hidden.pop(path, None)
            self._scanned.pop(path, None)
            self._publish(path)

    # ── Scan on save ────────────────────────────────────────────────────────

    def _scannable(self, path: Path) -> str | None:
        """Return the workspace-relative path of a file the scan may send, None otherwise."""
        root = self._root
        if root is None or not path.is_relative_to(root) or path.is_symlink():
            return None
        relative = path.relative_to(root).as_posix()
        if detect_language(relative) is None or SKIPPED_DIRS & set(Path(relative).parts):
            return None
        done = self._git(["check-ignore", "-q", "--", relative])
        if done is not None and done[0] == 0:
            tracked = self._git(["ls-files", "--error-unmatch", "--", relative])
            if tracked is None or tracked[0] != 0:
                return None
        return relative

    def _schedule_scan(self, uri: object, now: bool = False) -> None:
        """Schedule the scan of a saved file after the debounce delay (``now``: at once)."""
        path = self._document_path(uri)
        if path is None:
            return
        if self._scannable(path) is None:
            if now:
                self._show(
                    "This file cannot be scanned (outside the workspace, ignored, "
                    "a link, too large or of an unsupported type).",
                    2,
                )
            return
        with self._lock:
            previous = self._pending.pop(path, None)
            if previous:
                previous.cancel()
            if now:
                self._spawn(lambda: self._scan(path, True))
                return
            self._pending[path] = self._timer(
                SCAN_DEBOUNCE_SECONDS, lambda: self._spawn(lambda: self._scan(path, False))
            )

    def _scan(self, path: Path, explicit: bool) -> None:
        """Scan one file on the Controller server without saving anything."""
        with self._lock:
            self._pending.pop(path, None)
            if path in self._in_flight:
                self._rerun.add(path)  # one request in flight per file
                return
            wait = self._suspended_until - self._now()
            if wait > 0:
                if explicit:
                    self._show(f"Scans are suspended for {wait:.0f} s (the controller is busy).")
                return
            self._in_flight.add(path)
        try:
            self._scan_once(path, explicit)
        finally:
            with self._lock:
                self._in_flight.discard(path)
                again = path in self._rerun
                self._rerun.discard(path)
            if again:
                self._schedule_scan(self._uri(path))

    def _scan_once(self, path: Path, explicit: bool) -> None:
        """Send the file and publish the matches as ``secreview (scan)`` diagnostics."""
        relative = self._scannable(path)
        project = self._project_name()
        if relative is None or self._root is None:
            return
        try:
            content, reason = _read_source(path, DEFAULT_MAX_FILE_BYTES, self._root)
        except OSError as exc:
            content, reason = None, str(exc.strerror or "unreadable")
        if content is None:
            if explicit:
                self._show(f"The file was not scanned: {reason}.", 2)
            return
        if self._use_ide():
            ide_payload = {"project": project, "path": relative, "content": content}
            try:
                result = self._api_json("ide/scan", payload=ide_payload)
            except RequestError as exc:
                self._scan_failed(exc, explicit)
                return
            self._publish_scan(path, content, result)
            return
        payload = {
            "project": project,
            "fail_on": "high",
            "save": False,
            "root": ".",
            "listing": "git",
            "files": [{"path": relative, "content": content}],
            "skipped": [],
            "excluded": 0,
            "unsupported": 0,
            "sarif": False,
        }
        try:
            result = self._api_json("scan/code", payload=payload)
        except RequestError as exc:
            self._scan_failed(exc, explicit)
            return
        self._publish_scan(path, content, result)

    def _publish_scan(self, path: Path, content: str, result: dict) -> None:
        """Publish the matches of a scan answer as ``secreview (scan)`` diagnostics."""
        lines = _split_lines(content)
        diagnostics: list[dict] = []
        files = result.get("files")
        for entry in files if isinstance(files, list) else []:
            matches = entry.get("matches") if isinstance(entry, dict) else None
            for match in matches if isinstance(matches, list) else []:
                diagnostic = self._match_diagnostic(match, lines)
                if diagnostic:
                    diagnostics.append(diagnostic)
        with self._lock:
            if diagnostics:
                self._scanned[path] = diagnostics[:MAX_DIAGNOSTICS_PER_FILE]
            else:
                self._scanned.pop(path, None)
            self._publish(path)

    def _match_diagnostic(self, match: object, lines: list[str]) -> dict | None:
        """LSP diagnostic of a match of the scan, None below ``minSeverity``."""
        if not isinstance(match, dict) or not isinstance(match.get("line"), int):
            return None
        severity = match.get("severity")
        if severity not in SEVERITIES or SEVERITIES.index(severity) < SEVERITIES.index(
            self._min_severity
        ):
            return None
        number = max(match["line"] - 1, 0)
        parts = [str(match.get("title", ""))]
        if match.get("cwe"):
            parts.append(f"CWE: {match['cwe']}")
        if match.get("advice"):
            parts.append(f"Recommendation: {match['advice']}"[:1000])
        rule = str(match.get("rule_id", ""))
        return {
            "range": _line_range(number, number, lines),
            "severity": _DIAGNOSTIC_SEVERITY[severity],
            "code": rule,
            "source": SOURCE_SCAN,
            "message": "\n".join(parts),
            "data": {"ruleId": rule, "findingId": None},
        }

    def _scan_failed(self, exc: RequestError, explicit: bool) -> None:
        """Handle a refused scan: back off on 429/503, never show an error on every save."""
        if exc.status in (429, 503):
            delay = _busy_wait(exc.retry_after)
            delay = DEFAULT_BACKOFF_SECONDS if delay is None else delay
            with self._lock:
                already = self._suspended_until > self._now()
                self._suspended_until = self._now() + delay
            if not already:
                self._log(f"Scans suspended for {delay:.0f} s: {exc}", 2)
            return
        self._log(f"Scan failed: {exc}", 2)
        if explicit:
            self._show(f"Scan failed: {exc}", 1)

    # ── OAuth sign-in of the ``ide`` scope ──────────────────────────────────

    def _restore_oauth(self) -> OAuthTokenProvider | None:
        """Provider of the secret kept by the wrapper (``SECREVIEW_IDE_REFRESH_TOKEN``)."""
        secret = self._env.get(IDE_SECRET_VARIABLE, "")
        if not secret.strip() or not self._controller_url:
            return None
        try:
            return self._oauth_provider(secret)
        except ValueError:
            return None  # invalid controller URL: reported by the first request

    def _oauth_provider(self, secret: str | None) -> OAuthTokenProvider:
        """Provider of the ``ide`` tokens, over the vault of the editor."""
        return OAuthTokenProvider(
            self._controller_url,
            self._store_secret,
            secret,
            self._fetch,
            self._now,
            self._read_secret if self._vault_readable else None,
        )

    def _join_sign_in(self) -> None:
        """Use the sign-in made in another window of the editor, if any."""
        if not self._vault_readable or not self._controller_url:
            return
        try:
            secret = self._read_secret()
            if parse_secret(secret):
                self._oauth = self._oauth_provider(secret)
        except VaultError, ValueError:
            return

    def _secret_changed(self) -> None:
        """``secreview/secretChanged``: a window of the editor signed in or out, or renewed the
        tokens. Read the vault, and the findings again when the sign-in state changed."""
        if not self._vault_readable:
            return
        provider = self._oauth
        before = provider is not None and provider.signed_in
        if provider is not None and before:
            provider.sync()
        else:
            self._join_sign_in()
        if before != (self._oauth is not None and self._oauth.signed_in):
            self.refresh()

    def _store_secret(self, value: str | None) -> None:
        """Ask the wrapper to keep (or erase, with None) the secret of the sign-in. The secret
        goes in the request only: it is never logged. When the vault is shared, wait until it is
        written, so that a later read never gives the previous value."""
        try:
            self._ask_vault(
                "secreview/storeSecret",
                {"name": SECRET_NAME, "value": value},
                wait=self._vault_readable,
            )
        except VaultError as exc:
            self._log(f"The sign-in may not be kept: {exc}", 2)

    def _read_secret(self) -> str | None:
        """Secret of the sign-in now in the vault of the editor, None when signed out.

        Raises:
            VaultError: The editor did not answer, or not with a secret.
        """
        value = self._ask_vault("secreview/readSecret", {"name": SECRET_NAME}, wait=True)
        if value is not None and not isinstance(value, str):
            raise VaultError("unexpected answer of the editor")
        return value or None

    def _ask_vault(self, method: str, params: dict, wait: bool) -> object:
        """Send a request on the vault to the editor and, with ``wait``, return its result.
        Never called by the reader loop, which receives the answer.

        Raises:
            VaultError: The editor refused or did not answer in time (never with a secret).
        """
        done = threading.Event()
        answers: list[dict] = []
        with self._lock:
            self._secret_requests += 1
            request_id = f"secreview-secret-{self._secret_requests}"
            if wait:
                self._vault_answers[request_id] = (done, answers)
        self._send({"id": request_id, "method": method, "params": params})
        if not wait:
            return None
        try:
            if not done.wait(VAULT_TIMEOUT_SECONDS):
                raise VaultError("the editor did not answer")
        finally:
            self._vault_answers.pop(request_id, None)
        if "result" not in answers[0]:
            raise VaultError("the editor refused the request")
        return answers[0]["result"]

    def _open_sign_in(self, url: str) -> None:
        """Show the authorization URL in the browser of the user."""
        self._sign_in_url = url
        self._send(
            {
                "id": SIGN_IN_REQUEST,
                "method": "window/showDocument",
                "params": {"uri": url, "external": True},
            }
        )

    def _sign_in(self) -> None:
        """``secreview.signIn``: authorization code flow, then switch to the ``ide`` routes."""
        with self._lock:
            if self._signing_in:
                self._show("A sign-in is already in progress.")
                return
            self._signing_in = True
        try:
            provider = self._oauth
            if provider is None:
                try:
                    provider = self._oauth_provider(None)
                except ValueError as exc:
                    self._show(f"Sign-in impossible: {exc}", 1)
                    return
            self._show("Sign-in: finish it in your browser.")
            try:
                provider.sign_in(self._open_sign_in)
            except OAuthError as exc:
                self._show(f"Sign-in failed: {exc}", 1)
                return
            finally:
                self._sign_in_url = ""
            self._oauth = provider
            self._show("Signed in.")
            self.refresh()
        finally:
            with self._lock:
                self._signing_in = False

    def _sign_out(self) -> None:
        """``secreview.signOut``: revoke the grant, then fall back to the ``ci`` token."""
        self._close_events()
        provider, self._oauth = self._oauth, None
        if provider is not None:
            provider.sign_out()
        self._show("Signed out.")
        self.refresh()

    # ── Quick actions and commands ──────────────────────────────────────────

    def _code_actions(self, params: dict) -> list[dict]:
        """Quick actions of the diagnostics of a range."""
        document = params.get("textDocument")
        context = params.get("context")
        uri = document.get("uri") if isinstance(document, dict) else None
        diagnostics = context.get("diagnostics") if isinstance(context, dict) else None
        path = self._document_path(uri)
        if path is None or not isinstance(diagnostics, list):
            return []
        actions: list[dict] = []
        for diagnostic in diagnostics:
            if not isinstance(diagnostic, dict) or diagnostic.get("source") not in (
                SOURCE_STORED,
                SOURCE_DEPENDENCY,
                SOURCE_SCAN,
            ):
                continue
            data = diagnostic.get("data")
            data = data if isinstance(data, dict) else {}
            edit = self._ignore_action(uri, path, diagnostic)
            if edit:
                actions.append(edit)
            finding_id = data.get("findingId")
            if isinstance(finding_id, int) and not isinstance(finding_id, bool):
                # the rule tells which finding of the line each action opens
                rule = diagnostic.get("code")
                named = isinstance(rule, str) and _RULE_ID.fullmatch(rule)
                title = f"Open {rule} in Security Review" if named else "Open in Security Review"
                actions.append(
                    {
                        "title": title,
                        "kind": "quickfix",
                        "diagnostics": [diagnostic],
                        "command": {
                            "title": title,
                            "command": "secreview.openFinding",
                            "arguments": [finding_id],
                        },
                    }
                )
        return actions

    def _ignore_action(self, uri: str, path: Path, diagnostic: dict) -> dict | None:
        """Quick action inserting ``secreview:ignore <ID> (justify)`` at the end of the line."""
        rule = diagnostic.get("code")
        rng = diagnostic.get("range")
        start = rng.get("start") if isinstance(rng, dict) else None
        line = start.get("line") if isinstance(start, dict) else None
        if not isinstance(rule, str) or not _RULE_ID.fullmatch(rule):
            return None
        if not isinstance(line, int) or isinstance(line, bool) or line < 0:
            return None
        language = detect_language(path.name)
        prefix = _COMMENT_PREFIX.get(language or "")
        if prefix is None and path.suffix.lower() == ".sql":
            prefix = _SQL_PREFIX
        lines = self._lines(path)
        if prefix is None or lines is None or line >= len(lines):
            return None
        if _SUPPRESS.search(lines[line]):
            return None
        end = _u16(lines[line])
        position = {"line": line, "character": end}
        return {
            "title": f"Ignore {rule} with a justification",
            "kind": "quickfix",
            "diagnostics": [diagnostic],
            "edit": {
                "changes": {
                    uri: [
                        {
                            "range": {"start": position, "end": position},
                            "newText": f"  {prefix} secreview:ignore {rule} (justify)",
                        }
                    ]
                }
            },
        }

    def _execute(self, params: dict) -> None:
        """Run a command of ``executeCommandProvider``."""
        command = params.get("command")
        arguments = params.get("arguments")
        arguments = arguments if isinstance(arguments, list) else []
        if command == "secreview.refresh":
            self._spawn(self.refresh)
        elif command == "secreview.scanFile":
            if arguments and isinstance(arguments[0], str):
                self._schedule_scan(arguments[0], now=True)
        elif command == "secreview.openFinding":
            finding = arguments[0] if arguments else None
            if isinstance(finding, str) and finding.isdigit():
                finding = int(finding)
            if isinstance(finding, int) and not isinstance(finding, bool) and finding > 0:
                try:
                    uri = f"{self._web_base()}/ui/findings/{finding}"
                except ValueError as exc:
                    self._show(str(exc), 1)
                    return
                self._send(
                    {
                        "id": f"secreview-open-{finding}",
                        "method": "window/showDocument",
                        "params": {"uri": uri, "external": True},
                    }
                )
        elif command == "secreview.signIn":
            self._spawn(self._sign_in)
        elif command == "secreview.signOut":
            self._spawn(self._sign_out)
        else:
            self._show(f"Unknown command: {str(command)[:100]}", 2)


def run(fetch: Fetch | None = None) -> int:
    """Run the language server on the standard streams and return the exit code."""
    out = sys.stdout.buffer
    sys.stdout = sys.stderr  # a stray print must never corrupt the protocol channel
    return LspServer(sys.stdin.buffer, out, fetch=fetch, stream=urllib_stream()).serve()
