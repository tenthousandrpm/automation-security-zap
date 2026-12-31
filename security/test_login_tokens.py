"""The Backend accepts only login tokens it issued, and only while they should be valid."""

import time
from collections.abc import Callable

import httpx
import pytest

from framework.findings import finding
from security import tokens
from security.conftest import PASSWORD, Register


def access(visitor: httpx.Client, token: str) -> httpx.Response:
    """Read the current user with a bearer token, as any holder of one would.

    The control for a refusal is this same request with a real token: it must succeed, or the
    refusal proves nothing, because the request itself could have been wrong.
    """
    return visitor.get("/api/user", headers={"Authorization": f"Bearer {token}"})


def test_a_valid_token_is_accepted(register: Register, visitor: httpx.Client) -> None:
    user = register()

    assert access(visitor, user.token).is_success


def test_an_expired_token_is_refused(register: Register, visitor: httpx.Client) -> None:
    user = register()

    expired = tokens.sign({**tokens.claims(user.token), "exp": int(time.time()) - 60})

    assert not access(visitor, expired).is_success
    assert access(visitor, user.token).is_success


@pytest.mark.parametrize(
    "forge",
    [
        pytest.param(lambda t: tokens.with_a_changed_payload(t, user_id=2**31), id="payload"),
        pytest.param(tokens.with_a_broken_signature, id="signature"),
        pytest.param(lambda t: tokens.unsigned(tokens.claims(t)), id="unsigned"),
    ],
)
def test_a_token_not_signed_by_the_backend_is_refused(
    register: Register, visitor: httpx.Client, forge: Callable[[str], str]
) -> None:
    user = register()

    tampered = forge(user.token)

    assert not access(visitor, tampered).is_success
    assert access(visitor, user.token).is_success


@finding(20)
def test_a_token_for_another_user_cannot_be_forged_with_the_committed_key(
    register: Register, visitor: httpx.Client
) -> None:
    """The spec's main suspicion: the committed key lets a user mint a token for someone else.

    The attacker uses only the key and their own login. They re-sign their own token for a different
    user id, reusing their own live session, because user ids are sequential and so guessable. The
    victim was registered first, so their id is just below the attacker's.
    """
    victim, attacker = register(), register()
    own = tokens.claims(attacker.token)
    valid = int(time.time()) + 3600

    # A token the attacker forges for themselves works, so a refusal below is the Backend checking
    # identity, not the forging being wrong.
    assert access(visitor, tokens.sign({**own, "exp": valid})).is_success

    stolen = None
    for other_id in range(own["user_id"] - 1, max(0, own["user_id"] - 25), -1):
        forged = tokens.sign({**own, "user_id": other_id, "exp": valid})
        response = access(visitor, forged)
        if response.is_success and response.json()["user"]["email"] == victim.email:
            stolen = response
            break

    assert stolen is None, "a forged token granted access as another user"


@finding(21)
def test_a_login_from_before_a_password_change_stops_working(
    register: Register, visitor: httpx.Client
) -> None:
    """A stolen login should be endable by changing the password, even if its token was renewed."""
    owner = register()
    before = owner.token
    renewed = access(visitor, before).json()["user"]["token"]

    owner.send("PUT", "/api/user", {"user": {"password": f"new-{PASSWORD}"}}).raise_for_status()

    # Control on the same endpoint: a token from a fresh login after the change works, so only the
    # old login should be refused, not every token.
    new_login = {"user": {"email": owner.email, "password": f"new-{PASSWORD}"}}
    login = visitor.post("/api/users/login", json=new_login).raise_for_status()
    assert access(visitor, login.json()["user"]["token"]).is_success
    assert not access(visitor, before).is_success, "the token from before the change still works"
    assert not access(visitor, renewed).is_success, "a token renewed from it still works"


def test_a_token_stops_working_after_logout(register: Register, visitor: httpx.Client) -> None:
    owner = register()
    assert access(visitor, owner.token).is_success

    owner.send("POST", "/auth/logout/").raise_for_status()

    assert not access(visitor, owner.token).is_success
