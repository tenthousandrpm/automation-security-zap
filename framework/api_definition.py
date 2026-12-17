"""The Backend's API definition, which names its endpoints."""

import base64
import json
import re
from typing import Any
from urllib.parse import urlsplit

import httpx


class ApiDefinition:
    def __init__(self, content: dict[str, Any]) -> None:
        self.paths: dict[str, dict[str, Any]] = content["paths"]
        # Fixed paths before patterns, so that /api/articles/feed isn't taken for an article's slug.
        self._endpoints: list[tuple[str, re.Pattern[str]]] = [
            (path, re.compile(re.sub(r"\\\{\w+\\\}", "[^/]+", re.escape(path))))
            for path in sorted(self.paths, key=lambda path: path.count("{"))
        ]

    @classmethod
    def from_traffic(cls, requests: list[dict[str, Any]]) -> "ApiDefinition":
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
                return cls(json.loads(text))
        raise SystemExit("FAILED. ZAP's traffic doesn't contain the Backend's API definition.")

    def endpoint_of(self, url: str) -> str:
        """The pattern that the address matches, such as /api/articles/{slug}, without the query.

        An address that matches none is its own endpoint.
        """
        address = urlsplit(url).path
        for path, pattern in self._endpoints:
            if pattern.fullmatch(address):
                return path
        return address
