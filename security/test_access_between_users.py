"""One user can't change, delete or end what belongs to another."""

import httpx

from security.conftest import Register, User


def comment_ids(reader: User, slug: str) -> list[int]:
    return [comment["id"] for comment in reader.read(f"/api/articles/{slug}/comments")["comments"]]


def is_active(user: User) -> bool:
    """Whether the session of the user's token is still active."""
    return user.send("GET", "/api/user").is_success


def test_a_user_cannot_edit_another_users_article(register: Register) -> None:
    author, attacker = register(), register()
    slug = author.write_article()
    before = author.send("GET", f"/api/articles/{slug}").text

    changes = {"title": "Taken over", "description": "Taken over", "body": "Taken over"}
    response = attacker.send("PUT", f"/api/articles/{slug}", {"article": changes})

    assert response.status_code == httpx.codes.FORBIDDEN
    assert author.send("GET", f"/api/articles/{slug}").text == before


def test_a_user_cannot_delete_another_users_article(register: Register) -> None:
    author, attacker = register(), register()
    slug = author.write_article()
    before = author.send("GET", f"/api/articles/{slug}").text

    response = attacker.send("DELETE", f"/api/articles/{slug}")

    assert response.status_code == httpx.codes.FORBIDDEN
    assert author.send("GET", f"/api/articles/{slug}").text == before


def test_a_user_cannot_delete_another_users_comment(register: Register) -> None:
    author, commenter, attacker = register(), register(), register()
    slug = author.write_article()
    comment = commenter.write_comment(slug)

    response = attacker.send("DELETE", f"/api/articles/{slug}/comments/{comment}")

    assert response.status_code == httpx.codes.FORBIDDEN
    assert comment_ids(commenter, slug) == [comment]


def test_an_article_of_ones_own_gives_no_access_to_comments_elsewhere(register: Register) -> None:
    """Authors may delete the comments on their article, but only on that one."""
    author, attacker = register(), register()
    slug, attackers_slug = author.write_article(), attacker.write_article()
    comment = author.write_comment(slug)

    response = attacker.send("DELETE", f"/api/articles/{attackers_slug}/comments/{comment}")

    assert response.status_code in (httpx.codes.FORBIDDEN, httpx.codes.NOT_FOUND)
    assert comment_ids(author, slug) == [comment]


def test_the_author_of_an_article_can_delete_a_comment_on_it(register: Register) -> None:
    author, commenter = register(), register()
    slug = author.write_article()
    comment = commenter.write_comment(slug)

    response = author.send("DELETE", f"/api/articles/{slug}/comments/{comment}")

    assert response.status_code == httpx.codes.NO_CONTENT
    assert comment_ids(commenter, slug) == []


def test_a_user_cannot_end_another_users_session(register: Register) -> None:
    owner, attacker = register(), register()
    [session] = [session["id"] for session in owner.read("/auth/sessions/")]

    response = attacker.send("DELETE", f"/auth/sessions/{session}/")

    # The Backend refuses with a server error, which is an ordinary bug and not a Finding:
    # https://github.com/tenthousandrpm/automation-api-pytest/issues/59
    assert not response.is_success
    assert is_active(owner)
    # The same request works for the owner, so only the user was wrong.
    assert owner.send("DELETE", f"/auth/sessions/{session}/").is_success
    assert not is_active(owner)


def test_logging_out_everywhere_ends_no_other_users_session(register: Register) -> None:
    owner, attacker = register(), register()

    attacker.send("POST", "/auth/logout/all/").raise_for_status()

    assert not is_active(attacker)
    assert is_active(owner)
