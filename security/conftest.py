"""Users and content for the security tests. Each test creates its own, so none needs another."""

import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import httpx
import pytest

PASSWORD = "correct-horse-battery"


@dataclass(frozen=True)
class User:
    """A registered user. Every request is sent with their login token."""

    name: str
    email: str
    token: str
    connection: httpx.Client

    def send(self, method: str, path: str, json: Any = None) -> httpx.Response:
        # Not `Token`, which the login library's own endpoints refuse.
        headers = {"Authorization": f"Bearer {self.token}"}
        return self.connection.request(method, path, json=json, headers=headers)

    def read(self, path: str) -> Any:
        return self.send("GET", path).raise_for_status().json()

    def write_article(self, **fields: Any) -> str:
        """Publish an article, with any of its fields replaced, and return its slug."""
        article = {
            "title": unique("Article"),
            "description": "About the article",
            "body": "The text",
            "tagList": ["testing"],
        }
        response = self.send("POST", "/api/articles", {"article": article | fields})
        response.raise_for_status()
        return str(response.json()["article"]["slug"])

    def write_comment(self, slug: str, body: str = "A comment") -> int:
        """Comment on an article and return the comment's id."""
        response = self.send("POST", f"/api/articles/{slug}/comments", {"comment": {"body": body}})
        return int(response.raise_for_status().json()["comment"]["id"])

    def session_id(self) -> str:
        """The id of the user's only session."""
        [session] = self.read("/auth/sessions/")
        return str(session["id"])


type Register = Callable[..., User]


def unique(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


@pytest.fixture
def visitor() -> Iterator[httpx.Client]:
    """Sends requests through ZAP without a login, and keeps cookies as a browser does."""
    with httpx.Client(
        # ZAP finds the Backend by this name on its own network.
        base_url=f"http://backend.localhost:{os.environ['BACKEND_PORT']}",
        proxy=f"http://localhost:{os.environ['ZAP_PORT']}",
        timeout=30,
    ) as client:
        yield client


@pytest.fixture
def register(visitor: httpx.Client) -> Register:
    """Registers another user on each call, with any other or extra fields in the request."""

    def register(**extra_fields: Any) -> User:
        name = unique("user")
        user = {"username": name, "email": f"{name}@example.com", "password": PASSWORD}
        user |= extra_fields
        response = visitor.post("/api/users", json={"user": user})
        token = response.raise_for_status().json()["user"]["token"]
        return User(user["username"], user["email"], token, visitor)

    return register
