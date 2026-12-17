"""The endpoints of both applications, so that addresses that differ only in a value are the same.

The patterns come from the applications themselves: the Backend's API definition, and the source
file in which the Frontend lists its routes.
"""

import base64
import json
import re
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import httpx

# The host names at which ZAP finds the applications.
APPLICATIONS = {"backend.localhost": "Backend", "frontend": "Frontend"}

PLACEHOLDER = re.compile(r"\\\{\w+\\\}")
# The Frontend's build puts a hash of the content in the names of its scripts and style sheets. It
# also chooses the numbers that most of them have for a name, so both can change.
HASH = re.compile(r"\.[0-9a-f]{8,}\.(?=[a-z])")
NUMBER = re.compile(r"/\d+(?=\.\{hash\}\.)")


class Endpoint(NamedTuple):
    application: str
    path: str


class Endpoints:
    def __init__(self, api_definition: dict[str, Any], frontend_router: str) -> None:
        self._patterns = {
            "Backend": _patterns(api_definition["paths"]),
            "Frontend": _patterns(_frontend_routes(frontend_router), slash_is_optional=True),
        }

    def of(self, url: str) -> Endpoint:
        """The endpoint that the address belongs to, such as /api/articles/{slug}, without a query.

        An address that matches no pattern is its own endpoint.
        """
        parts = urlsplit(url)
        host = parts.hostname or ""
        return self.in_application(APPLICATIONS.get(host, host), parts.path)

    def in_application(self, application: str, address: str) -> Endpoint:
        for path, pattern in self._patterns.get(application, []):
            if pattern.fullmatch(address):
                return Endpoint(application, path)
        if application == "Frontend":
            address = NUMBER.sub("/{number}", HASH.sub(".{hash}.", address))
        return Endpoint(application, address)


def api_definition_from(requests: list[dict[str, Any]]) -> dict[str, Any]:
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
    raise SystemExit("FAILED. ZAP's traffic doesn't contain the Backend's API definition.")


def _frontend_routes(router: str) -> list[str]:
    """The paths in the Frontend's `pathKeys`, with `${slug}` written as {slug}."""
    routes = [path.replace("${", "{") for path in re.findall(r"""['`](/[^'`]*)['`]""", router)]
    if not routes:
        raise SystemExit("FAILED. The Frontend's source doesn't list its routes as expected.")
    return list(dict.fromkeys(routes))


def _patterns(paths: Any, *, slash_is_optional: bool = False) -> list[tuple[str, re.Pattern[str]]]:
    # Fixed paths before patterns, so that /api/articles/feed isn't taken for an article's slug.
    return [
        (
            path,
            re.compile(
                PLACEHOLDER.sub("[^/]+", re.escape(path)) + ("?" if slash_is_optional else "")
            ),
        )
        for path in sorted(paths, key=lambda path: path.count("{"))
    ]
