"""One user can't run a script in another user's browser, and what such a script could steal.

Every payload calls `ran`, a function that these tests add to the browser. The reader logs in and
only clicks from page to page, because the Frontend forgets the login when a page is loaded again:
https://github.com/tenthousandrpm/automation-security-zap/issues/16

The editor also shows an article, but only its author gets a link to it. Another user would have to
open its address, which logs them out, so it isn't tested here.
"""

import os
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import BrowserContext, Page, Route, TimeoutError, expect

from framework.findings import finding
from security.conftest import PASSWORD, Register, User, unique

# Leaves an attribute if it is in one, and then runs its script without waiting for the network. A
# plain <script> would prove less, because a browser ignores one that is added to a page later.
SCRIPT = "\"><img src onerror=ran('injected')>"
# The editor asks for Markdown, which can turn this into a link that runs a script.
MARKDOWN_LINK = "[link](javascript:ran('injected'))"

IMAGE_ADDRESSES = {
    "a script as the address": "javascript:ran('injected')",
    # The address of a page is no image, so the browser reports the error that runs the script.
    "a way out of the attribute": "http://frontend/?\" onerror=\"ran('injected')",
    "an SVG with a script": (
        "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' onload='ran(\"injected\")'/>"
    ),
}

FEEDS = ["home", "home, your feed", "home, one tag", "profile", "profile, favorites"]
EVERY_PAGE = [*FEEDS, "article"]


class Reader:
    """Another user, logged in to the Frontend, who notices every script that runs."""

    def __init__(self, page: Page, user: User) -> None:
        self.page = page
        self.user = user
        self._ran: list[str] = []
        page.expose_function("ran", self._ran.append)

    def log_in(self) -> None:
        self.page.goto("/login/")
        self.page.locator("[data-test=login-email]").fill(self.user.email)
        self.page.locator("[data-test=login-password]").fill(PASSWORD)
        self.page.locator("[data-test=login-submit]").click()
        # Not `expect`: a login that fails must not look like the failed assertion of a Finding.
        profile = self.page.locator("[data-test=app-header-username]")
        profile.filter(has_text=self.user.name).wait_for()

    def visit_all_pages(self, author: User, slug: str) -> Iterator[str]:
        """Open each kind of page that shows the author's content, and name it once it does."""
        [tag] = author.read(f"/api/articles/{slug}")["article"]["tagList"]
        self.user.send("POST", f"/api/profiles/{author.name}/follow").raise_for_status()
        page = self.page
        preview = page.locator(f'a.preview-link[href="/article/{slug}/"]')

        page.get_by_role("link", name="Home", exact=True).click()
        expect(preview).to_be_visible()
        tag_button = page.locator("[data-test=tag-list]").get_by_role("button", name=tag)
        expect(tag_button).to_be_visible()
        yield "home"

        # A tab is active once its own articles are loading, and no longer those of the last tab.
        your_feed = page.locator("[data-test=your-feed-tab]")
        your_feed.click()
        expect(your_feed).to_contain_class("active")
        expect(preview).to_be_visible()
        yield "home, your feed"

        tag_button.click()
        expect(page.get_by_role("button", name=f"#{tag}")).to_be_visible()
        expect(preview).to_be_visible()
        yield "home, one tag"

        preview.click()
        expect(page.locator("[data-test=article-title]")).to_be_visible()
        expect(page.locator("[data-test=comment-item]")).to_be_visible()
        yield "article"

        page.locator("[data-test=article-author]").first.click()
        expect(page.locator("[data-test=app-header-username]")).to_have_text(author.name)
        expect(preview).to_be_visible()
        yield "profile"

        favorites = page.locator("[data-test=profile-tab-favorited-articles]")
        favorites.click()
        expect(favorites).to_contain_class("active")
        expect(preview).to_be_visible()
        yield "profile, favorites"

    def scripts_that_ran(self) -> list[str]:
        """The scripts that have run so far.

        First this runs a script of its own, in the way that `SCRIPT` does. Once that one is
        noticed, so is any that was on the page before it.
        """
        self.page.wait_for_function("[...document.images].every(image => image.complete)")
        self.page.evaluate(
            """() => new Promise(done => {
                window.controlRan = () => ran('control').then(done)
                document.createElement('div').innerHTML = '<img src onerror="controlRan()">'
            })"""
        )
        assert self._ran.pop() == "control"
        return list(self._ran)


@pytest.fixture
def browser_context_args(browser_context_args: dict[str, Any]) -> dict[str, Any]:
    return browser_context_args | {
        # ZAP finds the Frontend by this name on its own network.
        "base_url": "http://frontend",
        "proxy": {"server": f"http://localhost:{os.environ['ZAP_PORT']}"},
    }


@pytest.fixture
def context(context: BrowserContext) -> BrowserContext:
    """Contacts only the two applications, as ZAP does. The pages also ask for Google's fonts."""

    def is_elsewhere(url: str) -> bool:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and parts.hostname not in (
            "frontend",
            "backend.localhost",
        )

    def refuse(route: Route) -> None:
        route.abort()

    context.route(is_elsewhere, refuse)
    return context


@pytest.fixture
def reader(page: Page, register: Register) -> Reader:
    reader = Reader(page, register())
    reader.log_in()
    return reader


def publish(author: User, *, comment: str = "A comment", **fields: Any) -> str:
    """Publish an article that shows up on every kind of page, and return its slug."""
    slug = author.write_article(**fields)
    author.write_comment(slug, comment)
    author.send("POST", f"/api/articles/{slug}/favorite").raise_for_status()
    return slug


def with_an_image(user: User, **changes: str) -> User:
    """The Frontend can't show the comments of a user without a profile image."""
    changes = {"image": "http://frontend/favicon.ico"} | changes
    user.send("PUT", "/api/user", {"user": changes}).raise_for_status()
    return user


def visit_without_scripts(reader: Reader, author: User, slug: str) -> Iterator[str]:
    """Visit all pages, and fail on the first one that runs a script or offers a link to one."""
    for name in reader.visit_all_pages(author, slug):
        assert reader.scripts_that_ran() == [], f"a script ran on this page: {name}"
        links = reader.page.locator('a[href^="javascript:" i]')
        assert links.count() == 0, f"a link runs a script on this page: {name}"
        yield name


def assert_harmless(reader: Reader, author: User, slug: str, text: str, pages: list[str]) -> None:
    """The text is shown on these pages as it was written, and runs nothing on any page."""
    shown = {
        name
        for name in visit_without_scripts(reader, author, slug)
        if reader.page.get_by_text(text).first.is_visible()
    }
    # Without this, a page that leaves the text out would look like a safe one.
    assert shown == set(pages)


@pytest.mark.parametrize(
    ("field", "text", "pages"),
    [
        pytest.param("title", SCRIPT, EVERY_PAGE, id="title"),
        pytest.param("description", SCRIPT, FEEDS, id="description"),
        pytest.param("body", SCRIPT, ["article"], id="body"),
        pytest.param("body", MARKDOWN_LINK, ["article"], id="link in the body"),
        pytest.param("tagList", SCRIPT, EVERY_PAGE, id="tag"),
    ],
)
def test_a_script_in_an_article_does_not_run(
    register: Register, reader: Reader, field: str, text: str, pages: list[str]
) -> None:
    author = with_an_image(register())
    text += unique("text")
    fields: dict[str, Any] = {field: [text] if field == "tagList" else text}
    slug = publish(author, **fields)

    assert_harmless(reader, author, slug, text, pages)


def test_a_script_in_a_comment_does_not_run(register: Register, reader: Reader) -> None:
    author = with_an_image(register())
    comment = SCRIPT + unique("comment")
    slug = publish(author, comment=comment)

    assert_harmless(reader, author, slug, comment, ["article"])


def test_a_script_in_a_username_does_not_run(register: Register, reader: Reader) -> None:
    author = with_an_image(register(username=SCRIPT + unique("user")))
    slug = publish(author)

    assert_harmless(reader, author, slug, author.name, EVERY_PAGE)


def test_a_script_in_a_bio_does_not_run(register: Register, reader: Reader) -> None:
    bio = SCRIPT + unique("bio")
    author = with_an_image(register(), bio=bio)
    slug = publish(author)

    assert_harmless(reader, author, slug, bio, ["profile", "profile, favorites"])


@pytest.mark.parametrize("address", IMAGE_ADDRESSES.values(), ids=IMAGE_ADDRESSES.keys())
def test_a_script_in_a_profile_image_does_not_run(
    register: Register, reader: Reader, address: str
) -> None:
    author = with_an_image(register(), image=address)
    slug = publish(author)

    for name in visit_without_scripts(reader, author, slug):
        addresses = reader.page.locator("img").evaluate_all(
            "images => images.map(image => image.getAttribute('src'))"
        )
        assert address in addresses, f"the image is missing from this page: {name}"


def render_as_html(page: Page) -> None:
    """What the Frontend would do if it didn't escape the title."""
    page.locator("[data-test=article-title]").evaluate("title => title.innerHTML = title.innerText")


def test_a_script_that_does_run_is_noticed(register: Register, reader: Reader) -> None:
    """A deliberate example. Without it, the tests above could pass by noticing nothing."""
    author = with_an_image(register())
    slug = publish(author, title=SCRIPT + unique("title"))

    ran = {}
    for name in reader.visit_all_pages(author, slug):
        if name == "article":
            render_as_html(reader.page)
        ran[name] = reader.scripts_that_ran()

    assert ran["home, one tag"] == []
    assert ran["article"] == ["injected"]


@pytest.mark.parametrize("address", IMAGE_ADDRESSES.values(), ids=IMAGE_ADDRESSES.keys())
def test_the_scripts_in_image_addresses_can_run(reader: Reader, address: str) -> None:
    """Each address does run its script where that is possible, so it is a real attempt."""
    reader.page.evaluate(
        """address => new Promise(done => {
            const host = document.createElement('div')
            host.innerHTML = `<img src="${address}">`
            const frame = document.createElement('iframe')
            frame.onload = done
            frame.src = address
            document.body.append(host, frame)
        })""",
        address,
    )

    assert "injected" in reader.scripts_that_ran()


@finding(13)
def test_a_script_on_the_page_cannot_read_the_login_token(page: Page, register: Register) -> None:
    sent: list[str] = []
    page.on("request", lambda request: sent.append(request.headers.get("authorization", "")))

    # Login ends on the user's profile, which the Frontend requests with the token.
    Reader(page, register()).log_in()

    tokens = [header.removeprefix("Bearer ") for header in sent if header]
    if not tokens:
        # Not an assertion, which would look like the Finding.
        pytest.fail("the Frontend sent no login token, so there was none to look for")
    assert not is_readable(page, tokens), "a script can read the login token"


def is_readable(page: Page, tokens: list[str]) -> bool:
    """Whether a script finds one of the tokens where a browser keeps data for a page.

    The Frontend saves the login a moment after it, so this waits before it says no.
    """
    try:
        page.wait_for_function(
            """tokens => {
                const storages = [localStorage, sessionStorage].flatMap(Object.values)
                const kept = [...storages, document.cookie].join()
                return tokens.some(token => kept.includes(token))
            }""",
            arg=tokens,
            timeout=5000,
        )
    except TimeoutError:
        return False
    return True
