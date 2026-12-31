"""Nobody gets more rights by sending fields that the Backend doesn't ask for."""

import httpx

from security.conftest import PASSWORD, Register, User

# With these, Django lets a user into its admin pages.
MORE_RIGHTS = {"is_staff": True, "is_superuser": True}


def assert_no_access_to_admin_pages(visitor: httpx.Client, user: User) -> None:
    """The API doesn't show these fields, but only staff can log in to the admin pages.

    This proves nothing about `is_superuser` alone, which has no effect without `is_staff`.
    """
    visitor.get("/admin/login/").raise_for_status()
    form = {
        "username": user.email,
        "password": PASSWORD,
        "csrfmiddlewaretoken": visitor.cookies["csrftoken"],
    }
    response = visitor.post("/admin/login/", data=form)

    # A login that works redirects. This message shows that the form was read and then refused.
    assert response.status_code == httpx.codes.OK
    assert "for a staff account" in response.text
    # Logged out, or without the right to see them, a visitor is sent back to the login.
    assert visitor.get("/admin/").is_redirect


def test_extra_fields_have_no_effect_when_registering(
    visitor: httpx.Client, register: Register
) -> None:
    user = register(**MORE_RIGHTS)

    # The password works, so the admin pages can only refuse the user for their rights.
    login = {"user": {"email": user.email, "password": PASSWORD}}
    assert visitor.post("/api/users/login", json=login).is_success
    assert_no_access_to_admin_pages(visitor, user)


def test_extra_fields_have_no_effect_when_updating_a_user(
    visitor: httpx.Client, register: Register
) -> None:
    user = register()

    changes = {"bio": "Changed", **MORE_RIGHTS}
    user.send("PUT", "/api/user", {"user": changes}).raise_for_status()

    # The request itself worked, so the extra fields were ignored and not refused.
    assert user.read("/api/user")["user"]["bio"] == "Changed"
    assert_no_access_to_admin_pages(visitor, user)
