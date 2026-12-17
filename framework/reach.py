"""Checks that ZAP reached every endpoint in the Backend's API definition while logged in.

Without it, a scan whose login failed would look like a scan that found nothing. It reads the
traffic that ZAP recorded, which includes the API definition that ZAP imported.
"""

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from framework.api_definition import endpoint_of, from_traffic

# The scan can't know a session's id in advance, so this one never succeeds.
WITHOUT_SUCCESS = "DELETE /auth/sessions/{session_id}/"


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    needs_login: bool

    def __str__(self) -> str:
        return f"{self.method} {self.path}"


def unreached(requests: list[dict[str, Any]]) -> list[str]:
    """Name each operation that ZAP didn't reach, and why.

    One that needs a login must have succeeded. Other answers don't prove that the login was
    accepted: the Backend refuses a login with a 401 in some places and a 500 in others.
    """
    definition = from_traffic(requests)
    operations = [
        Operation(method.upper(), path, needs_login="security" in details)
        for path, methods in definition["paths"].items()
        for method, details in methods.items()
    ]

    statuses: dict[Operation, list[int]] = {}
    for entry in requests:
        request = entry["request"]
        endpoint = endpoint_of(request["url"], definition)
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
