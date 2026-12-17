"""Reads the Backend's API definition, and finds the endpoint that an address belongs to."""

import base64
import json
import re
from typing import Any
from urllib.parse import urlsplit

import httpx


def from_traffic(requests: list[dict[str, Any]]) -> dict[str, Any]:
    """The definition that ZAP imported, from the traffic that it recorded (HAR entries)."""
    for entry in requests:
        if (
            urlsplit(entry["request"]["url"]).path == "/openapi.json"
            and entry["response"]["status"] == httpx.codes.OK
        ):
            content = entry["response"]["content"]
            text = content["text"]
            if content.get("encoding") == "base64":
                text = base64.b64decode(text).decode()
            definition: dict[str, Any] = json.loads(text)
            return definition
    raise SystemExit("ZAP didn't load the API definition.")


def endpoint_of(url: str, definition: dict[str, Any]) -> str:
    """The pattern that the address matches, such as /api/articles/{slug}, without the query.

    An address that matches none is its own endpoint.
    """
    address = urlsplit(url).path
    # Fixed paths before patterns, so that /api/articles/feed isn't taken for an article's slug.
    for pattern in sorted(definition["paths"], key=lambda path: path.count("{")):
        if re.fullmatch(re.sub(r"\\\{\w+\\\}", "[^/]+", re.escape(pattern)), address):
            return str(pattern)
    return address
