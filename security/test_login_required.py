"""Every endpoint that needs a login refuses a request without one."""

from typing import Any

import httpx
import pytest

from security.conftest import Register, User

# Meant for everyone.
PUBLIC = {
    "POST /api/users",
    "POST /api/users/login",
    "GET /api/profiles/{username}",
    "GET /api/articles",
    "GET /api/articles/{slug}",
    "GET /api/articles/{slug}/comments",
    "GET /api/tags",
    "POST /auth/login/",
    "POST /auth/refresh/",
}

# With valid content where there is any, so that only the missing login is a reason to refuse.
NEED_A_LOGIN: dict[str, Any] = {
    "GET /api/user": None,
    "PUT /api/user": {"user": {"bio": "Taken over"}},
    "POST /api/profiles/{username}/follow": None,
    "DELETE /api/profiles/{username}/follow": None,
    "GET /api/articles/feed": None,
    "POST /api/articles": {
        "article": {"title": "No login", "description": "No login", "body": "No login"}
    },
    "PUT /api/articles/{slug}": {"article": {"body": "Taken over"}},
    "DELETE /api/articles/{slug}": None,
    "POST /api/articles/{slug}/favorite": None,
    "DELETE /api/articles/{slug}/favorite": None,
    "POST /api/articles/{slug}/comments": {"comment": {"body": "No login"}},
    "DELETE /api/articles/{slug}/comments/{comment_id}": None,
    "GET /auth/sessions/": None,
    "DELETE /auth/sessions/{session_id}/": None,
    "POST /auth/logout/": None,
    "POST /auth/logout/all/": None,
}


def test_every_endpoint_is_listed_here(visitor: httpx.Client) -> None:
    """A new endpoint fails this test until somebody decides whether it needs a login."""
    definition = visitor.get("/openapi.json").raise_for_status().json()

    operations = {
        f"{method.upper()} {path}"
        for path, methods in definition["paths"].items()
        for method in methods
    }
    assert operations == PUBLIC | NEED_A_LOGIN.keys()


@pytest.mark.parametrize("operation", NEED_A_LOGIN)
def test_a_request_without_a_token_is_refused(
    visitor: httpx.Client, register: Register, operation: str
) -> None:
    owner, followed = register(), register()
    slug = owner.write_article()
    comment = owner.write_comment(slug)
    owner.send("POST", f"/api/articles/{slug}/favorite").raise_for_status()
    owner.send("POST", f"/api/profiles/{followed.name}/follow").raise_for_status()
    before = visible_state(owner, followed, slug)

    method, path = operation.split()
    address = path.format(
        slug=slug, username=followed.name, comment_id=comment, session_id=owner.session_id()
    )
    response = visitor.request(method, address, json=NEED_A_LOGIN[operation])

    assert response.status_code in (httpx.codes.UNAUTHORIZED, httpx.codes.FORBIDDEN)
    assert visible_state(owner, followed, slug) == before


def visible_state(owner: User, followed: User, slug: str) -> list[Any]:
    """Everything that the requests could change, as far as the owner can see it."""
    responses = [
        owner.send("GET", path)
        for path in (
            f"/api/articles/{slug}",
            f"/api/articles/{slug}/comments",
            "/api/articles",
            f"/api/profiles/{owner.name}",
            f"/api/profiles/{followed.name}",
            "/auth/sessions/",
        )
    ]
    # The status too, because an ended session or a deleted article is a change and not an error.
    return [(response.status_code, response.text) for response in responses]
