"""Checks that ZAP reached every endpoint in the Backend's API definition while logged in.

Without it, a scan whose login failed would look like a scan that found nothing. It reads the
traffic that ZAP recorded, which includes the API definition that ZAP imported.
"""

import base64
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

UNAUTHORIZED = 401
OK = 200


def unreached(requests: list[dict[str, Any]]) -> list[str]:
    """Name each operation that ZAP didn't reach, and why."""
    operations = [
        (method.upper(), path, "security" in operation)
        for path, methods in _api_definition(requests)["paths"].items()
        for method, operation in methods.items()
    ]
    # Fixed paths before patterns, so that /api/articles/feed isn't taken for an article's slug.
    operations.sort(key=lambda operation: operation[1].count("{"))

    statuses: dict[tuple[str, str], list[int]] = {}
    for entry in requests:
        request = entry["request"]
        for method, path, needs_login in operations:
            if request["method"] == method and _matches(path, request["url"]):
                if not needs_login or _sent_a_login(request):
                    statuses.setdefault((method, path), []).append(entry["response"]["status"])
                break

    problems = []
    for method, path, needs_login in operations:
        seen = statuses.get((method, path), [])
        if not seen:
            problems.append(f"{method} {path}: no {'logged-in ' if needs_login else ''}request")
        elif needs_login and all(status == UNAUTHORIZED for status in seen):
            problems.append(f"{method} {path}: the login was refused")
    return problems


def _api_definition(requests: list[dict[str, Any]]) -> dict[str, Any]:
    for entry in requests:
        if (
            urlsplit(entry["request"]["url"]).path == "/openapi.json"
            and entry["response"]["status"] == OK
        ):
            content = entry["response"]["content"]
            text = content["text"]
            if content.get("encoding") == "base64":
                text = base64.b64decode(text).decode()
            definition: dict[str, Any] = json.loads(text)
            return definition
    raise SystemExit("Reach check: FAILED. ZAP didn't load the API definition.")


def _matches(path: str, url: str) -> bool:
    pattern = re.sub(r"\\\{\w+\\\}", "[^/]+", re.escape(path))
    return re.fullmatch(pattern, urlsplit(url).path) is not None


def _sent_a_login(request: dict[str, Any]) -> bool:
    return any(header["name"].lower() == "authorization" for header in request["headers"])


def main(traffic_file: str) -> int:
    requests = json.loads(Path(traffic_file).read_text())["log"]["entries"]
    problems = unreached(requests)
    if problems:
        print("Reach check: FAILED. ZAP didn't reach these endpoints while logged in:")
        print("\n".join(f"  {problem}" for problem in problems))
        return 1
    print("Reach check: passed. ZAP reached every endpoint in the API definition while logged in.")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
