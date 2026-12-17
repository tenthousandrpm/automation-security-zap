"""Checks that ZAP reached both applications while logged in.

That is every endpoint in the Backend's API definition, and the Frontend's pages that need a login.
Without it, a scan whose login failed would look like a scan that found nothing. It reads the
traffic that ZAP recorded, which includes the API definition that ZAP imported.
"""

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from framework.endpoints import Endpoints, api_definition_from

# The scan can't know a session's id in advance, so this one never succeeds.
WITHOUT_SUCCESS = "DELETE /auth/sessions/{session_id}/"

FRONTEND = "http://frontend"
# The Frontend's server returns the same file for every page, logged in or not. What proves that
# ZAP's browser was on a page that needs a login is the request that only its form sends.
PAGES_THAT_NEED_A_LOGIN = {
    "/settings/": ("PUT", "/api/user"),
    "/editor/": ("POST", "/api/articles"),
}


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    needs_login: bool

    def __str__(self) -> str:
        return f"{self.method} {self.path}"


def unreached(requests: list[dict[str, Any]], frontend_router: str) -> list[str]:
    """Name each operation that ZAP didn't reach, and why.

    One that needs a login must have succeeded. Other answers don't prove that the login was
    accepted: the Backend refuses a login with a 401 in some places and a 500 in others.
    """
    definition = api_definition_from(requests)
    endpoints = Endpoints(definition, frontend_router)
    operations = [
        Operation(method.upper(), path, needs_login="security" in details)
        for path, methods in definition["paths"].items()
        for method, details in methods.items()
    ]

    statuses: dict[Operation, list[int]] = {}
    for entry in requests:
        request = entry["request"]
        application, endpoint = endpoints.of(request["url"])
        if application != "Backend":
            continue
        for operation in operations:
            if (request["method"], endpoint) == (operation.method, operation.path) and (
                not operation.needs_login or _sent_a_login(request)
            ):
                statuses.setdefault(operation, []).append(entry["response"]["status"])

    problems = []
    for operation in operations:
        seen = statuses.get(operation, [])
        if not seen:
            problems.append(
                f"{operation}: no {'logged-in ' if operation.needs_login else ''}request"
            )
        elif (
            operation.needs_login
            and str(operation) != WITHOUT_SUCCESS
            and not any(httpx.codes.is_success(status) for status in seen)
        ):
            problems.append(f"{operation}: never succeeded, only returned {sorted(set(seen))}")

    for page, (method, path) in PAGES_THAT_NEED_A_LOGIN.items():
        if not any(
            entry["request"]["method"] == method
            and endpoints.of(entry["request"]["url"]) == ("Backend", path)
            and _header(entry["request"], "origin") == FRONTEND
            and _sent_a_login(entry["request"])
            and httpx.codes.is_success(entry["response"]["status"])
            for entry in requests
        ):
            problems.append(f"Frontend {page}: its form never sent a successful {method} {path}")
    return problems


def _sent_a_login(request: dict[str, Any]) -> bool:
    return _header(request, "authorization") is not None


def _header(request: dict[str, Any], name: str) -> str | None:
    return next((h["value"] for h in request["headers"] if h["name"].lower() == name), None)


def main(traffic_file: str, frontend_router_file: str) -> int:
    requests = json.loads(Path(traffic_file).read_text())["log"]["entries"]
    problems = unreached(requests, Path(frontend_router_file).read_text())
    if problems:
        print("Reach check: FAILED. ZAP didn't reach these while logged in:")
        print("\n".join(f"  {problem}" for problem in problems))
        return 1
    print(
        "Reach check: passed. ZAP reached every endpoint of the Backend, and the Frontend's"
        " pages that need a login."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
