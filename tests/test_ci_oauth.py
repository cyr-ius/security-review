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
    # The secret of an older version, without issuer, is completed at its rotation
    assert stored == [f'{{"issuer":"{URL}","client_id":"cid","refresh_token":"r2"}}']
    assert seen[0][1]["refresh_token"] == ["r1"] and seen[0][1]["client_id"] == ["cid"]
    clock.now = 50  # inside the margin of expiry: renewed ahead of time, grant now refused
    assert provider.bearer() is None
    assert stored[-1] is None and not provider.signed_in
    assert provider.bearer() is None and len(seen) == 2


def test_windows_sharing_a_vault_never_present_a_replaced_refresh_token():
    """Two windows on one grant: the second takes the tokens of the first; when both refresh at
    once, the refused one waits for the tokens of the other instead of erasing the vault."""
    clock = Clock()
    vault: list = [json.dumps({"client_id": "cid", "refresh_token": "r1"})]
    state = {"n": 1}
    presented: list = []

    def fetch(method, url, headers, body):
        refresh = parse_qs(body.decode())["refresh_token"][0]
        presented.append(refresh)
        if refresh != f"r{state['n']}":
            return 400, "application/json", b'{"error": "invalid_grant"}', None
        state["n"] += 1
        answer = {
            "access_token": f"a{state['n']}",
            "refresh_token": f"r{state['n']}",
            "expires_in": 3600,
        }
        return 200, "application/json", json.dumps(answer).encode(), None

    def window(read=lambda: vault[-1], wait=lambda delay: None):
        return oauth.OAuthTokenProvider(
            URL, vault.append, vault[-1], fetch, clock, read, wait, lambda: 1e9 + clock.now
        )

    first, second = window(), window()
    assert first.bearer() == "a2" and second.bearer() == "a2"
    # A refresh in one window invalidates the access token of the other, which takes the new one
    assert first.rejected("a2") == "a3" and second.rejected("a2") == "a3"
    assert presented == ["r1", "r2"]
    # Race: the vault still holds the old tokens when the late window reads it, until it waits
    before = vault[-1]
    late = window(lambda: before if not waited else vault[-1], lambda delay: waited.append(delay))
    waited: list = []
    clock.now = 3600
    assert first.bearer() == "a4"
    assert late.bearer() == "a4" and waited
    assert None not in vault
    # A sign-out in one window signs the other out
    vault.append(None)
    clock.now = 7200
    assert second.bearer() is None and not second.signed_in


def test_secret_of_another_controller_is_neither_sent_nor_erased():
    """The vault holds one sign-in: a window set to another Controller server ignores it, from
    the start or when it replaces its own, and its sign-out leaves it in place."""
    clock = Clock()
    seen: list = []
    stored: list = []
    other = oauth.dump_secret("https://other.test", "cid", "r1", "a1", 1e9 + 3600)
    own = oauth.dump_secret(URL, "cid", "r2", "a2", 1e9 + 3600)
    vault = [own]

    def window(secret, read=None):
        return oauth.OAuthTokenProvider(
            URL, stored.append, secret, token_fetch([], seen), clock, read, clock=lambda: 1e9
        )

    started = window(other)
    replaced = window(own, lambda: vault[-1])
    assert replaced.bearer() == "a2"
    vault.append(other)
    replaced.sync()
    for provider in (started, replaced):
        assert not provider.signed_in and provider.bearer() is None
        provider.sign_out()
    assert seen == [] and stored == []
