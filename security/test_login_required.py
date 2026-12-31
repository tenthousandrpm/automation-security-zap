"""Every endpoint that needs a login refuses a request without one."""

from typing import Any

import httpx

from security.conftest import Register, User

# Meant for everyone. Any other endpoint in the API definition has to refuse, so a new one is tested
# too, and one that loses its login in the Backend isn't skipped.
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

# Valid content, so that a request could only be refused because it has no login.
BODIES: dict[str, Any] = {
    "PUT /api/user": {"user": {"bio": "Taken over"}},
    "POST /api/articles": {
        "article": {"title": "No login", "description": "No login", "body": "No login"}
    },
    "PUT /api/articles/{slug}": {"article": {"body": "Taken over"}},
    "POST /api/articles/{slug}/comments": {"comment": {"body": "No login"}},
}


def test_every_endpoint_that_needs_a_login_refuses_a_request_without_a_token(
    visitor: httpx.Client, register: Register
) -> None:
    owner, followed = register(), register()
    slug = owner.write_article()
    comment = owner.write_comment(slug)
    owner.send("POST", f"/api/articles/{slug}/favorite").raise_for_status()
    owner.send("POST", f"/api/profiles/{followed.name}/follow").raise_for_status()
    [session] = [session["id"] for session in owner.read("/auth/sessions/")]
    before = visible_state(owner, followed, slug)

    definition = visitor.get("/openapi.json").raise_for_status().json()
    operations = {
        f"{method.upper()} {path}": (method.upper(), path)
        for path, methods in definition["paths"].items()
        for method in methods
    }
    assert operations.keys() >= PUBLIC | BODIES.keys()

    problems = []
    for operation, (method, path) in operations.items():
        if operation in PUBLIC:
            continue
        address = path.format(
            slug=slug, username=followed.name, comment_id=comment, session_id=session
        )
        response = visitor.request(method, address, json=BODIES.get(operation))
        if response.status_code not in (httpx.codes.UNAUTHORIZED, httpx.codes.FORBIDDEN):
            problems.append(f"{operation} answered with {response.status_code}")
        # After each request, because a later one could undo what an earlier one did.
        after = visible_state(owner, followed, slug)
        if after != before:
            problems.append(f"{operation} changed something")
            before = after

    assert problems == []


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
