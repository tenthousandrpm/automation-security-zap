"""Checks that ZAP reached both applications while logged in.

That is every endpoint in the Backend's API definition, and the Frontend's pages that need a login.
Without it, a scan whose login failed would look like a scan that found nothing. It reads the
traffic that ZAP recorded, which includes the API definition that ZAP imported.

ZAP doesn't keep the requests of an attack. What it keeps is every login, so for an attack this
checks that none was refused.
"""

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from framework.endpoints import Endpoint, Endpoints, api_definition_from

# The scan can't know a session's id in advance, so this one never succeeds.
WITHOUT_SUCCESS = "DELETE /auth/sessions/{session_id}/"

# The Frontend's server returns the same file for every page, logged in or not. What proves that
# ZAP's browser was on a page that needs a login is the request that only its form sends.
PAGES_THAT_NEED_A_LOGIN = {
    "/settings/": ("PUT", "/api/user"),
    "/editor/": ("POST", "/api/articles"),
}

# How ZAP marks the requests that it sent to log in, as opposed to its attacks on the same address.
ZAP_LOGIN = 11


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    needs_login: bool

    def __str__(self) -> str:
        return f"{self.method} {self.path}"


def unreached(requests: list[dict[str, Any]], frontend_router: str) -> list[str]:
    """Name everything that ZAP didn't reach, and why."""
    definition = api_definition_from(requests)
    endpoints = Endpoints(definition, frontend_router)
    return _unreached_operations(requests, definition, endpoints) + _unreached_pages(
        requests, endpoints
    )


def _unreached_operations(
    requests: list[dict[str, Any]], definition: dict[str, Any], endpoints: Endpoints
) -> list[str]:
    """The operations in the Backend's API definition.

    One that needs a login must have succeeded. Other answers don't prove that the login was
    accepted: the Backend refuses a login with a 401 in some places and a 500 in others.
    """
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
    return problems


def _unreached_pages(requests: list[dict[str, Any]], endpoints: Endpoints) -> list[str]:
    """The Frontend's pages that need a login."""
    sent_by_forms = {
        (entry["request"]["method"], endpoints.of(entry["request"]["url"]))
        for entry in requests
        if endpoints.of(_header(entry["request"], "origin") or "").application == "Frontend"
        and _sent_a_login(entry["request"])
        and httpx.codes.is_success(entry["response"]["status"])
    }
    return [
        f"Frontend {page}: its form never sent a successful {method} {path}"
        for page, (method, path) in PAGES_THAT_NEED_A_LOGIN.items()
        if (method, Endpoint("Backend", path)) not in sent_by_forms
    ]


def refused_logins(requests: list[dict[str, Any]]) -> list[str]:
    """Say when ZAP couldn't log in during an attack.

    ZAP logs in again whenever the Backend refuses its token. If an attack changed the user's
    password, for example, each of those logins fails, and ZAP continues logged out without a word.
    """
    logins = [
        entry
        for entry in requests
        if entry["_zapMessageType"] == ZAP_LOGIN and entry["request"]["method"] == "POST"
    ]
    if not logins:
        return ["ZAP never logged in"]
    refused = [entry for entry in logins if not httpx.codes.is_success(entry["response"]["status"])]
    if not refused:
        return []
    first = min(refused, key=lambda entry: str(entry["startedDateTime"]))
    return [
        f"{len(refused)} of {len(logins)} logins were refused, the first at"
        f" {first['startedDateTime']} with a {first['response']['status']}"
    ]


def _sent_a_login(request: dict[str, Any]) -> bool:
    return _header(request, "authorization") is not None


def _header(request: dict[str, Any], name: str) -> str | None:
    return next((h["value"] for h in request["headers"] if h["name"].lower() == name), None)


def main() -> int:
    parser = argparse.ArgumentParser(description="Check that a scan was logged in.")
    parser.add_argument("traffic", type=Path, help="ZAP's recorded traffic, as a HAR file")
    parser.add_argument("frontend_router", type=Path, help="the Frontend's list of routes")
    parser.add_argument(
        "--attack", action="store_true", help="the traffic is that of the full scan's attack"
    )
    args = parser.parse_args()

    requests = json.loads(args.traffic.read_text())["log"]["entries"]
    if args.attack:
        problems = refused_logins(requests)
        if problems:
            print(f"Reach check: FAILED. ZAP didn't stay logged in: {'; '.join(problems)}.")
            return 1
        print("Reach check: passed. ZAP could log in during the whole attack.")
        return 0

    problems = unreached(requests, args.frontend_router.read_text())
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
    sys.exit(main())
