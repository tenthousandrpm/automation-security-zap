"""Fills an empty Backend with two ordinary users who have articles and comments.

Everything is created through the API, as a visitor would. The names are fixed, so that every scan
sees the same addresses.
"""

import os
from typing import Any

import httpx

PASSWORD = "correct-horse-battery"
# ZAP logs in as the first user. The scan plan names both users and some of their content.
USERS = ("alice", "bob")


def create(api: httpx.Client) -> None:
    logins = {name: _register(api, name) for name in USERS}
    articles = [
        _create_article(api, login, f"{name.title()} article {number}")
        for name, login in logins.items()
        for number in (1, 2, 3)
    ]
    for slug in articles:
        for name, login in logins.items():
            _post(api, f"/articles/{slug}/comments", login, {"comment": {"body": f"From {name}"}})


def _register(api: httpx.Client, name: str) -> dict[str, str]:
    user = {"username": name, "email": f"{name}@example.com", "password": PASSWORD}
    token = _post(api, "/users", {}, {"user": user})["user"]["token"]
    return {"Authorization": f"Token {token}"}


def _create_article(api: httpx.Client, login: dict[str, str], title: str) -> str:
    article = {
        "title": title,
        "description": f"About {title}",
        "body": f"The text of {title}",
        "tagList": ["testing"],
    }
    slug: str = _post(api, "/articles", login, {"article": article})["article"]["slug"]
    return slug


def _post(api: httpx.Client, path: str, headers: dict[str, str], body: dict[str, Any]) -> Any:
    response = api.post(path, headers=headers, json=body)
    if response.status_code != httpx.codes.CREATED:
        raise SystemExit(
            f"Creating the test data failed: POST {path} returned {response.status_code}.\n"
            f"{response.text}\nThe database has to be empty. `make scan` makes sure that it is."
        )
    return response.json()


if __name__ == "__main__":
    with httpx.Client(base_url=f"http://localhost:{os.environ['BACKEND_PORT']}/api") as client:
        create(client)
