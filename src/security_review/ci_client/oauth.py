"""OAuth sign-in of the ``ide`` scope for the language server (``security-review-ci lsp``).

The Controller server is the authorization server: dynamic registration of a public client,
authorization code with PKCE ``S256`` returned to a one-shot listener on the loopback, access
token kept in memory, refresh token with rotation kept by the editor wrapper (the language
server hands it over through ``secreview/storeSecret``).

The windows of an editor share the vault of the wrapper, so one grant, whose refresh replaces
both tokens. With a wrapper that lets the server read the vault (``secreview/readSecret``), the
access token is kept there too, and a window reads the vault before it refreshes: it takes the
tokens another window has just obtained instead of presenting a replaced one. The secret names
the Controller server that issued it: a window set to another one neither sends nor erases it.

Standard library and relative imports only, like the rest of the package.

Nothing secret is ever logged, printed or put in an error message: tokens, codes, PKCE verifier
and the stored secret stay in variables and request bodies.
"""

import base64
import hashlib
import hmac
import http.server
import json
import secrets
import socketserver
import threading
import time
from collections.abc import Callable
from urllib.parse import parse_qs, urlencode, urlsplit

from . import (
    MAX_ERROR_CHARS,
    MAX_RESPONSE_BYTES,
    Fetch,
    _error_detail,
    controller_endpoint,
    urllib_fetch,
)

SCOPE = "ide"
CLIENT_NAME = "Security Review IDE"
CALLBACK_PATH = "/callback"
CALLBACK_TIMEOUT_SECONDS = 300.0
REQUEST_TIMEOUT_SECONDS = 30.0
# The access token is renewed this long before it expires
EXPIRY_MARGIN_SECONDS = 60.0
DEFAULT_EXPIRES_IN = 300
MAX_TOKEN_CHARS = 8192
_CALLBACK_PAGE = (
    b"<!doctype html><html><head><meta charset=utf-8><title>Security Review</title></head>"
    b"<body><p>Security Review: you can close this window and return to your editor.</p>"
    b"</body></html>"
)
# Errors a controller answers to a refresh that will never work again
_FATAL_REFRESH_ERRORS = frozenset({"invalid_grant", "invalid_client", "unauthorized_client"})
# After a refused refresh, times (seconds) to wait for the tokens of the window that won the race
_RACE_WAITS = (0.0, 0.5, 1.5)
# Bound of the remaining life read from the vault (the longest the Controller server allows)
_MAX_SHARED_SECONDS = 86400.0
_SAFE_ERRORS = frozenset(
    {"access_denied", "invalid_scope", "invalid_target", "invalid_request", "server_error"}
)


class TokenProvider:
    """Source of the bearer token: the environment (``ci`` token) or OAuth (``ide`` scope)."""

    def bearer(self) -> str | None:
        """Return the token to send, or None when the user is not signed in."""
        raise NotImplementedError

    def rejected(self, token: str) -> str | None:
        """The controller refused ``token`` (401): return another one to try, if any."""
        return None


class OAuthError(Exception):
    """A failed OAuth step; the message never holds a token, a code or a verifier."""

    def __init__(self, message: str, status: int = 0, code: str = "") -> None:
        """Keep the HTTP status (0: not an HTTP error) and the OAuth error code."""
        super().__init__(message)
        self.status = status
        self.code = code


def new_pkce() -> tuple[str, str]:
    """Return a PKCE ``S256`` pair: the verifier (kept) and its challenge (sent)."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def new_state() -> str:
    """Return an unguessable ``state`` for one authorization request."""
    return secrets.token_urlsafe(32)


class _Server(http.server.HTTPServer):
    """HTTP server of the loopback callback: no reverse DNS lookup when binding."""

    expected_state: str = ""
    outcome: tuple[str, str, str] | None = None

    def server_bind(self) -> None:
        """Bind the socket only (``HTTPServer`` resolves the host name)."""
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]


class _Handler(http.server.BaseHTTPRequestHandler):
    """Accept the GET of the callback; the answer never reflects the request."""

    timeout = 5.0  # a client that stalls cannot block the sign-in

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Log nothing: the request line holds the authorization code."""

    def do_GET(self) -> None:  # noqa: N802
        """Record the code, state and error of ``/callback``; any other path is a 404."""
        parts = urlsplit(self.path)
        server = self.server
        if parts.path != CALLBACK_PATH or not isinstance(server, _Server) or server.outcome:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        query = parse_qs(parts.query)

        def first(name: str) -> str:
            values = query.get(name)
            return values[0] if values else ""

        server.outcome = (first("code"), first("state"), first("error"))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_CALLBACK_PAGE)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(_CALLBACK_PAGE)


class CallbackListener:
    """One-shot listener on ``127.0.0.1`` (ephemeral port) for the redirect of the browser."""

    def __init__(self, state: str) -> None:
        """Bind the port now, so that the redirect URI can be registered."""
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.expected_state = state
        self.redirect_uri = f"http://127.0.0.1:{self._server.server_port}{CALLBACK_PATH}"

    def wait(self, timeout: float = CALLBACK_TIMEOUT_SECONDS) -> str:
        """Return the authorization code of the first ``GET /callback``.

        Raises:
            OAuthError: Timeout, refusal of the user or wrong ``state``.
        """
        deadline = time.monotonic() + timeout
        try:
            while self._server.outcome is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise OAuthError("Sign-in timed out: no answer from the browser")
                self._server.timeout = remaining
                self._server.handle_request()
        finally:
            self._server.server_close()
        code, state, error = self._server.outcome
        if not hmac.compare_digest(state.encode(), self._server.expected_state.encode()):
            raise OAuthError("Sign-in refused: the state of the answer does not match")
        if error:
            known = error if error in _SAFE_ERRORS else "error"
            raise OAuthError(f"Sign-in refused by the controller ({known})", code=known)
        if not code:
            raise OAuthError("Sign-in refused: no authorization code")
        return code

    def close(self) -> None:
        """Release the port (when the browser was never opened)."""
        self._server.server_close()


class OAuthClient:
    """Calls to the OAuth routes of the Controller server (issuer = its URL)."""

    def __init__(self, controller_url: str, fetch: Fetch | None = None) -> None:
        """Validate the URL (HTTPS, or loopback) like the other calls of the client."""
        probe = controller_endpoint(controller_url, "x")
        self.issuer = probe.removesuffix("/api/v1/ci/x")
        self._fetch = fetch

    def _send(
        self,
        method: str,
        route: str,
        body: bytes | None = None,
        content_type: str = "application/x-www-form-urlencoded",
    ) -> dict:
        """Send a request to an OAuth route and return its JSON object (``{}`` if empty).

        Raises:
            OAuthError: Unreachable controller, refused request or oversized answer.
        """
        if self._fetch is None:
            self._fetch = urllib_fetch(timeout=REQUEST_TIMEOUT_SECONDS)
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = content_type
        try:
            status, _, answer, _ = self._fetch(method, f"{self.issuer}{route}", headers, body)
        except ValueError as exc:
            raise OAuthError(str(exc)) from exc
        if len(answer) > MAX_RESPONSE_BYTES:
            raise OAuthError(f"Answer of {route} too large")
        parsed: object = None
        try:
            parsed = json.loads(answer) if answer else {}
        except ValueError:
            pass
        if status not in (200, 201):
            code = parsed.get("error") if isinstance(parsed, dict) else None
            code = code[:50] if isinstance(code, str) else ""
            detail = _error_detail(answer) or f"status {status}"
            raise OAuthError(
                f"The controller refused {route} ({status}): {detail}"[:MAX_ERROR_CHARS],
                status,
                code,
            )
        if not isinstance(parsed, dict):
            raise OAuthError(f"Unexpected answer of {route}: not a JSON object")
        return parsed

    def check_scope(self) -> None:
        """Check that the controller serves the ``ide`` scope (discovery document)."""
        document = self._send("GET", "/.well-known/oauth-authorization-server")
        scopes = document.get("scopes_supported")
        if not isinstance(scopes, list) or SCOPE not in scopes:
            raise OAuthError(
                "The controller does not serve the ide scope (OAuth login of the MCP clients off)"
            )

    def register(self, redirect_uri: str) -> str:
        """Register a public client for the loopback ``redirect_uri``; return its client id."""
        payload = {
            "redirect_uris": [redirect_uri],
            "client_name": CLIENT_NAME,
            "scope": SCOPE,
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        }
        answer = self._send("POST", "/register", json.dumps(payload).encode(), "application/json")
        client_id = answer.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise OAuthError("Registration answered without a client id")
        return client_id

    def authorize_url(self, client_id: str, redirect_uri: str, challenge: str, state: str) -> str:
        """URL to open in the browser."""
        query = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": SCOPE,
                "resource": f"{self.issuer}/api/v1/ide",
            }
        )
        return f"{self.issuer}/authorize?{query}"

    def token(self, form: dict[str, str]) -> dict:
        """Call ``/token`` and return a checked answer: ``access_token`` and ``expires_in``,
        ``refresh_token`` when given."""
        answer = self._send("POST", "/token", urlencode(form).encode())
        access = answer.get("access_token")
        if not isinstance(access, str) or not access or len(access) > MAX_TOKEN_CHARS:
            raise OAuthError("The token answer has no access token")
        refresh = answer.get("refresh_token")
        if refresh is not None and (
            not isinstance(refresh, str) or not refresh or len(refresh) > MAX_TOKEN_CHARS
        ):
            raise OAuthError("The token answer has an invalid refresh token")
        expires = answer.get("expires_in")
        if not isinstance(expires, (int, float)) or isinstance(expires, bool) or expires <= 0:
            expires = DEFAULT_EXPIRES_IN
        return {"access_token": access, "refresh_token": refresh, "expires_in": float(expires)}

    def revoke(self, token: str, client_id: str) -> None:
        """Revoke a token (``/revoke``)."""
        self._send("POST", "/revoke", urlencode({"token": token, "client_id": client_id}).encode())


def parse_secret(value: str | None) -> tuple[str, str] | None:
    """Decode the stored secret ``{"client_id": ..., "refresh_token": ...}``; None if invalid."""
    if not value or not value.strip():
        return None
    try:
        data = json.loads(value)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    client_id, refresh = data.get("client_id"), data.get("refresh_token")
    if isinstance(client_id, str) and client_id and isinstance(refresh, str) and refresh:
        return client_id, refresh
    return None


def parse_access(value: str | None) -> tuple[str, float] | None:
    """Access token shared in the stored secret and its expiry (epoch seconds), if any."""
    if parse_secret(value) is None:
        return None
    data = json.loads(value or "")
    access, expires = data.get("access_token"), data.get("expires_at")
    if not isinstance(access, str) or not 0 < len(access) <= MAX_TOKEN_CHARS:
        return None
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        return None
    return access, expires


def issued_elsewhere(value: str | None, issuer: str) -> bool:
    """Whether a valid stored secret names another Controller server than ``issuer``. A secret
    of an older version names none: it is accepted, and completed at its next rotation."""
    if parse_secret(value) is None:
        return False
    return json.loads(value or "").get("issuer", issuer) != issuer


def dump_secret(
    issuer: str,
    client_id: str,
    refresh_token: str,
    access: str | None = None,
    expires_at: float = 0.0,
) -> str:
    """Encode the secret kept by the wrapper (compact JSON), with the access token when the
    windows of the editor share it."""
    data: dict[str, object] = {
        "issuer": issuer,
        "client_id": client_id,
        "refresh_token": refresh_token,
    }
    if access:
        data |= {"access_token": access, "expires_at": int(expires_at)}
    return json.dumps(data, separators=(",", ":"))


class VaultError(Exception):
    """The wrapper did not give the secret (no answer, error)."""


class OAuthTokenProvider(TokenProvider):
    """Access token of the ``ide`` scope: in memory, renewed before it expires or after a 401.

    ``store`` receives the secret to keep (see ``dump_secret``) after every rotation of the
    refresh token, and None when the grant is gone (sign-out, revocation, refresh refused).
    ``read``, when the wrapper supports it, returns the secret as it is now in the vault shared
    by the windows (None: signed out) or raises ``VaultError``.
    """

    def __init__(
        self,
        controller_url: str,
        store: Callable[[str | None], None],
        secret: str | None = None,
        fetch: Fetch | None = None,
        now: Callable[[], float] = time.monotonic,
        read: Callable[[], str | None] | None = None,
        wait: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create the provider; ``secret`` is the value stored by a previous session."""
        self._client = OAuthClient(controller_url, fetch)
        self._store = store
        self._now = now
        self._read = read
        self._wait = wait
        self._clock = clock
        self._refused: str | None = None  # access token the controller answered 401 to
        self._lock = threading.RLock()
        self._client_id: str | None = None
        self._refresh_token: str | None = None
        self._access: str | None = None
        self._expires_at = 0.0
        self._foreign = False  # the vault holds the sign-in of another Controller server
        self._adopt(secret)

    @property
    def signed_in(self) -> bool:
        """Whether a refresh token is held (the access token may still need renewing)."""
        return self._refresh_token is not None

    def bearer(self) -> str | None:
        """Return a valid access token, renewing it when needed; None when signed out."""
        with self._lock:
            if self._refresh_token is None:
                return None
            if self._fresh():
                return self._access
            self.sync()  # another window may have renewed it, or signed out
            if self._fresh():
                return self._access
            self._renew()
            if self._access and self._now() < self._expires_at:
                return self._access
            return None

    def rejected(self, token: str) -> str | None:
        """The controller answered 401 to ``token``: renew once and return the new token."""
        with self._lock:
            if self._access != token:
                return self.bearer()  # already renewed by another call
            self._access, self._expires_at, self._refused = None, 0.0, token
            new = self.bearer()
            return new if new != token else None

    def _fresh(self) -> bool:
        """Whether the access token is held and far enough from its expiry."""
        return bool(self._access) and self._now() < self._expires_at - EXPIRY_MARGIN_SECONDS

    def sync(self) -> None:
        """Take the tokens of the vault shared by the windows, or forget ours when another
        window signed out. Nothing changes when the vault cannot be read."""
        with self._lock:
            if self._read is None:
                return
            try:
                value = self._read()
            except VaultError:
                return
            if value is None:
                self._foreign = False
                self._clear()
            else:
                self._adopt(value)

    def _adopt(self, secret: str | None) -> None:
        """Take the tokens of a stored secret (ignored when invalid). The secret of another
        Controller server replaced ours: signed out here, and its tokens are never sent."""
        parsed = parse_secret(secret)
        if parsed is None:
            return
        self._foreign = issued_elsewhere(secret, self._client.issuer)
        if self._foreign:
            self._clear()
            return
        if parsed != (self._client_id, self._refresh_token):
            self._client_id, self._refresh_token = parsed
            self._access, self._expires_at = None, 0.0
        shared = parse_access(secret)
        if shared and shared[0] not in (self._access, self._refused):
            left = min(shared[1] - self._clock(), _MAX_SHARED_SECONDS)
            self._access, self._expires_at = shared[0], self._now() + left

    def _renew(self) -> None:
        """Refresh the access token (the refresh token rotates). A network failure keeps the
        grant; a refusal of the grant forgets it, unless another window has just refreshed it."""
        client_id, refresh = self._client_id, self._refresh_token
        if not client_id or not refresh:
            return
        try:
            answer = self._client.token(
                {"grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id}
            )
        except OAuthError as exc:
            if exc.status in (400, 401) and exc.code in _FATAL_REFRESH_ERRORS:
                if not self._renewed_elsewhere(refresh):
                    self._forget()
            return
        self._accept(client_id, answer, refresh)

    def _renewed_elsewhere(self, refused: str) -> bool:
        """Whether the vault now holds something else than the ``refused`` refresh token: the
        window that won the race stores its tokens right after the answer it got."""
        if self._read is None:
            return False
        for delay in _RACE_WAITS:
            if delay:
                self._wait(delay)
            self.sync()
            if self._refresh_token != refused:
                return True
        return False

    def _accept(self, client_id: str, answer: dict, previous_refresh: str | None) -> None:
        """Keep the tokens of a token answer and hand the new secret over."""
        self._foreign = False
        self._client_id = client_id
        self._access = answer["access_token"]
        self._expires_at = self._now() + answer["expires_in"]
        refresh = answer["refresh_token"] or previous_refresh
        rotated = refresh != self._refresh_token
        self._refresh_token = refresh
        if rotated and refresh:
            shared = self._access if self._read is not None else None
            expires_at = self._clock() + answer["expires_in"]
            self._store(dump_secret(self._client.issuer, client_id, refresh, shared, expires_at))

    def _clear(self) -> None:
        """Drop every token."""
        self._client_id = self._refresh_token = self._access = None
        self._expires_at = 0.0

    def _forget(self) -> None:
        """Drop every token and erase the stored secret, unless another Controller server
        issued it."""
        self._clear()
        if not self._foreign:
            self._store(None)

    def sign_in(
        self,
        open_url: Callable[[str], None],
        timeout: float = CALLBACK_TIMEOUT_SECONDS,
    ) -> None:
        """Run the authorization code flow: ``open_url`` shows the URL to the user, then this
        blocks until the browser comes back to the loopback listener.

        Raises:
            OAuthError: The controller does not serve the scope, the user refused, a timeout...
        """
        self._client.check_scope()
        verifier, challenge = new_pkce()
        state = new_state()
        listener = CallbackListener(state)
        try:
            client_id = self._client.register(listener.redirect_uri)
            open_url(self._client.authorize_url(client_id, listener.redirect_uri, challenge, state))
        except BaseException:
            listener.close()
            raise
        code = listener.wait(timeout)
        answer = self._client.token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": listener.redirect_uri,
                "client_id": client_id,
                "code_verifier": verifier,
            }
        )
        if not answer["refresh_token"]:
            raise OAuthError("The token answer has no refresh token")
        with self._lock:
            self.sync()  # the current grant, to revoke it
            old_client, old_refresh = self._client_id, self._refresh_token
            self._refresh_token = None  # the new grant always hands its secret over
            self._accept(client_id, answer, None)
            if old_client and old_refresh:
                try:
                    self._client.revoke(old_refresh, old_client)
                except OAuthError:
                    pass

    def sign_out(self) -> None:
        """Revoke the grant (best effort) and forget it."""
        with self._lock:
            self.sync()  # another window may have replaced the token to revoke
            client_id, refresh = self._client_id, self._refresh_token
            if client_id and refresh:
                try:
                    self._client.revoke(refresh, client_id)
                except OAuthError:
                    pass
            self._forget()
