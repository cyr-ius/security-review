"""Tests of the OAuth flow of the ``ide`` scope of the language server (``ci_client.oauth``)."""

import base64
import hashlib
import http.client
import json
import threading
from urllib.parse import parse_qs

import pytest

from security_review.ci_client import oauth

URL = "https://controller.test"


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def token_fetch(answers: list, seen: list):
    """A controller that answers ``/token`` with the given (status, body) in turn."""

    def fetch(method, url, headers, body):
        seen.append((url, parse_qs((body or b"").decode())))
        status, answer = answers.pop(0)
        return status, "application/json", json.dumps(answer).encode(), None

    return fetch


def test_pkce_challenge_is_s256_of_the_verifier():
    verifier, challenge = oauth.new_pkce()
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert 43 <= len(verifier) <= 128 and oauth.new_state() != oauth.new_state()


def test_callback_accepts_one_callback_and_checks_state():
    """Only the first GET /callback counts; the answer reflects nothing; a wrong state fails."""
    listener = oauth.CallbackListener("good-state")
    port = int(listener.redirect_uri.split(":")[2].split("/")[0])
    assert listener.redirect_uri.startswith("http://127.0.0.1:")
    bodies: list[bytes] = []

    def browser() -> None:
        for target in ("/other", "/callback?code=abc&state=good-state<script>"):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            connection.request("GET", target)
            bodies.append(connection.getresponse().read())
            connection.close()

    thread = threading.Thread(target=browser)
    thread.start()
    with pytest.raises(oauth.OAuthError, match="state"):
        listener.wait(30)
    thread.join()
    assert b"script" not in bodies[1] and b"abc" not in bodies[1]


def test_refresh_rotates_secret_and_forgets_a_revoked_grant():
    """Renewal ahead of expiry stores the rotated secret; invalid_grant erases it."""
    stored: list = []
    seen: list = []
    clock = Clock()
    answers = [
        (200, {"access_token": "a1", "refresh_token": "r2", "expires_in": 100}),
        (400, {"error": "invalid_grant"}),
    ]
    provider = oauth.OAuthTokenProvider(
        URL,
        stored.append,
        json.dumps({"client_id": "cid", "refresh_token": "r1"}),
        token_fetch(answers, seen),
        clock,
    )
    assert provider.bearer() == "a1"
    assert stored == ['{"client_id":"cid","refresh_token":"r2"}']
    assert seen[0][1]["refresh_token"] == ["r1"] and seen[0][1]["client_id"] == ["cid"]
    clock.now = 50  # inside the margin of expiry: renewed ahead of time, grant now refused
    assert provider.bearer() is None
    assert stored[-1] is None and not provider.signed_in
    assert provider.bearer() is None and len(seen) == 2
