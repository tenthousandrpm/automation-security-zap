"""Forge login tokens the way an attacker with the committed signing key could.

The Backend signs its JWTs with the secret key committed in its settings, so anyone who reads the
fork can mint them. These helpers do exactly that, with nothing but the standard library, to show
that an attacker is missing no secret. A valid token is an HS256 JWT: a header and a payload, each
Base64url without padding, joined by dots and followed by their HMAC-SHA256 signature.
"""

import base64
import hashlib
import hmac
import json
from typing import Any

# The key committed in the Backend's config/settings.py, which signs the login tokens (ADR 0002).
SECRET_KEY = "django-insecure-2jr-1j1%i(%pqej_8_ujp9l2n1vl%^i9y390o^n&nj_(z8!+ke"


def claims(token: str) -> dict[str, Any]:
    """The payload of a token, read without checking its signature, as its own holder could."""
    payload = token.split(".")[1]
    decoded: dict[str, Any] = json.loads(_from_base64url(payload))
    return decoded


def sign(payload: dict[str, Any], key: str = SECRET_KEY) -> str:
    """A signed HS256 token, by default signed with the committed key."""
    header = _to_base64url(_json({"alg": "HS256", "typ": "JWT"}))
    signing_input = f"{header}.{_to_base64url(_json(payload))}"
    signature = hmac.new(key.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_to_base64url(signature)}"


def unsigned(payload: dict[str, Any]) -> str:
    """A token that claims the `none` algorithm and carries no signature."""
    header = _to_base64url(_json({"alg": "none", "typ": "JWT"}))
    return f"{header}.{_to_base64url(_json(payload))}."


def with_a_broken_signature(token: str) -> str:
    """The token with the last character of its signature changed, so it no longer matches."""
    header, payload, signature = token.split(".")
    changed = "B" if signature[-1] != "B" else "C"
    return f"{header}.{payload}.{signature[:-1]}{changed}"


def with_a_changed_payload(token: str, **changes: Any) -> str:
    """The token with its payload edited but the old signature kept, so it no longer matches."""
    header, _, signature = token.split(".")
    return f"{header}.{_to_base64url(_json(claims(token) | changes))}.{signature}"


def _json(part: dict[str, Any]) -> bytes:
    return json.dumps(part, separators=(",", ":")).encode()


def _to_base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _from_base64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
