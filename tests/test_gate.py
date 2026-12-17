"""The Alert gate's rules (ADR 0001), checked on made-up ZAP reports and on a saved one."""

import json
from pathlib import Path
from typing import Any

import pytest

from framework.endpoints import Endpoints
from framework.gate import InvalidEntry, Verdict
from framework.gate import judge as judge_with_endpoints

# Saved from a real quick scan, and from the Frontend's source.
SAVED = Path(__file__).parent / "data"
ENDPOINTS = Endpoints(
    api_definition=json.loads((SAVED / "openapi.json").read_text()),
    frontend_router=(SAVED / "router.ts").read_text(),
)


def judge(
    report: dict[str, Any], known: list[dict[str, Any]], *, full_scan: bool = False
) -> Verdict:
    return judge_with_endpoints(report, known, ENDPOINTS, full_scan=full_scan)


def zap_report(*alerts: dict[str, Any]) -> dict[str, Any]:
    """A report in the shape of ZAP's `traditional-json` template, with only what the gate reads."""
    return {"site": [{"@name": "http://backend.localhost:8003", "alerts": list(alerts)}]}


def zap_alert(
    *,
    rule: str = "90022",
    risk: str = "1",
    method: str = "POST",
    uri: str = "http://backend.localhost:8003/auth/login/",
    param: str = "",
) -> dict[str, Any]:
    return {
        "pluginid": rule,
        "name": "Application Error Disclosure",
        "riskcode": risk,
        "instances": [{"uri": uri, "method": method, "param": param}],
    }


def test_an_alert_that_is_not_listed_fails_and_is_named() -> None:
    verdict = judge(zap_report(zap_alert()), known=[])

    assert not verdict.passed
    [new] = verdict.new
    assert (new.rule, new.method, new.endpoint, new.parameter) == (
        90022,
        "POST",
        "/auth/login/",
        "",
    )
    assert new.name == "Application Error Disclosure"


KNOWN = {
    "application": "Backend",
    "rule": 90022,
    "reason": "Only a bug",
    "alerts": [
        {"method": "POST", "endpoint": "/auth/login/"},
        {"method": "GET", "endpoint": "/api/articles", "parameter": "tag"},
    ],
}


def test_a_known_alert_passes() -> None:
    report = zap_report(
        zap_alert(),
        zap_alert(
            method="GET",
            uri="http://backend.localhost:8003/api/articles?tag=a&limit=1",
            param="tag",
        ),
    )

    assert judge(report, known=[KNOWN]).passed


@pytest.mark.parametrize(
    "difference",
    [
        {"rule": "10038"},
        {"method": "GET"},
        {"uri": "http://backend.localhost:8003/auth/refresh/"},
        {"param": "username"},
    ],
    ids=lambda difference: next(iter(difference)),
)
def test_an_alert_that_differs_from_a_known_one_in_one_part_is_new(
    difference: dict[str, str],
) -> None:
    report = zap_report(zap_alert(), zap_alert(**difference))

    assert len(judge(report, known=[KNOWN]).new) == 1


def test_an_informational_alert_never_fails() -> None:
    assert judge(zap_report(zap_alert(risk="0")), known=[]).passed


@pytest.mark.parametrize(
    ("first", "second", "pattern"),
    [
        ("/api/articles/one", "/api/articles/two", "/api/articles/{slug}"),
        ("/api/profiles/alice", "/api/profiles/bob", "/api/profiles/{username}"),
        (
            "/api/articles/one/comments/1",
            "/api/articles/two/comments/2",
            "/api/articles/{slug}/comments/{comment_id}",
        ),
    ],
    ids=["slug", "username", "slug and id"],
)
def test_addresses_that_differ_only_in_a_value_are_one_alert(
    first: str, second: str, pattern: str
) -> None:
    report = zap_report(
        *(zap_alert(uri=f"http://backend.localhost:8003{address}") for address in (first, second))
    )

    assert [alert.endpoint for alert in judge(report, known=[]).new] == [pattern]


def test_a_known_alert_passes_for_every_article() -> None:
    known = {
        "application": "Backend",
        "rule": 90022,
        "reason": "Only a bug",
        "alerts": [{"method": "POST", "endpoint": "/api/articles/{slug}"}],
    }

    assert judge(
        zap_report(zap_alert(uri="http://backend.localhost:8003/api/articles/x")), [known]
    ).passed


def test_a_fixed_address_is_not_taken_for_a_slug() -> None:
    report = zap_report(zap_alert(uri="http://backend.localhost:8003/api/articles/feed"))

    [new] = judge(report, known=[]).new
    assert new.endpoint == "/api/articles/feed"


def test_an_address_that_matches_no_pattern_is_still_judged() -> None:
    report = zap_report(zap_alert(uri="http://backend.localhost:8003/admin/login/"))

    [new] = judge(report, known=[]).new
    assert new.endpoint == "/admin/login/"


def test_a_saved_scan_is_judged_by_endpoint_pattern() -> None:
    report = json.loads((SAVED / "quick-scan-report.json").read_text())

    new = judge(report, known=[]).new

    pages = {
        "GET /",
        "GET /404/",
        "GET /article/{slug}/",
        "GET /editor/",
        "GET /editor/{slug}/",
        "GET /login/",
        "GET /profile/{username}/",
        "GET /profile/{username}/favorites/",
        "GET /register/",
        "GET /settings/",
    }
    files = {
        "GET /favicon.ico",
        "GET /main.{hash}.js",
        "GET /{number}.{hash}.js",
        "GET /css/main.{hash}.css",
        "GET /css/{number}.{hash}.css",
    }
    preflights = {
        "OPTIONS /api/articles",
        "OPTIONS /api/articles/{slug}",
        "OPTIONS /api/articles/{slug}/comments",
        "OPTIONS /api/profiles/{username}",
        "OPTIONS /api/user",
        "OPTIONS /api/users/login",
    }
    found: dict[tuple[str, int], set[str]] = {}
    for alert in new:
        found.setdefault((alert.application, alert.rule), set()).add(
            f"{alert.method} {alert.endpoint}"
        )
    assert found == {
        ("Frontend", 10003): {"GET /main.{hash}.js"},
        ("Frontend", 10020): pages,
        ("Frontend", 10021): pages | files,
        ("Frontend", 10036): pages | files,
        ("Frontend", 10038): pages,
        ("Frontend", 90003): pages,
        ("Frontend", 120001): {"GET /profile/{username}/"},
        ("Backend", 10038): preflights
        | {
            "GET /api/users/login",
            "DELETE /api/articles/{slug}",
            "DELETE /api/articles/{slug}/comments/{comment_id}",
            "DELETE /auth/sessions/{session_id}/",
            "POST /auth/login/",
            "POST /auth/logout/",
            "POST /auth/logout/all/",
            "POST /auth/refresh/",
        },
        ("Backend", 10098): preflights
        | {
            "POST /api/articles",
            "POST /api/articles/{slug}/comments",
            "GET /api/articles",
            "GET /api/articles/{slug}",
            "GET /api/articles/{slug}/comments",
            "GET /api/profiles/{username}",
            "GET /api/tags",
            "GET /api/user",
            "POST /api/users/login",
            "PUT /api/user",
        },
        ("Backend", 90022): {
            "DELETE /auth/sessions/{session_id}/",
            "POST /auth/login/",
            "POST /auth/logout/all/",
            "POST /auth/refresh/",
        },
    }


@pytest.mark.parametrize(
    "explanation",
    [{}, {"issue": None}, {"reason": ""}, {"reason": "  "}, {"issue": "TODO"}, {"issue": True}],
    ids=["neither", "empty issue", "empty reason", "blank reason", "text as issue", "yes as issue"],
)
def test_an_entry_with_neither_an_issue_nor_a_reason_is_rejected_by_name(
    explanation: dict[str, Any],
) -> None:
    entry = {
        "application": "Backend",
        "rule": 10038,
        "name": "CSP Header Not Set",
        "alerts": [{"method": "GET", "endpoint": "/api/tags"}],
    }

    with pytest.raises(InvalidEntry, match="10038 CSP Header Not Set"):
        judge(zap_report(), known=[KNOWN, entry | explanation])


@pytest.mark.parametrize(
    "alert",
    [
        {"method": "GET", "endpoint": "/api/articles", "paramter": "tag"},
        {"method": "get", "endpoint": "/api/articles"},
        {"method": "GET", "endpoint": "/api/articles/one"},
        {"method": "GET", "endpoint": "/api/articles/{id}"},
        {"method": "GET"},
    ],
    ids=["misspelled key", "lower-case method", "address", "wrong pattern", "no endpoint"],
)
def test_an_entry_that_would_match_the_wrong_alerts_or_none_is_rejected_by_name(
    alert: dict[str, str],
) -> None:
    entry = {
        "application": "Backend",
        "rule": 10038,
        "name": "CSP Header Not Set",
        "reason": "Checked",
        "alerts": [alert],
    }

    with pytest.raises(InvalidEntry, match="10038 CSP Header Not Set"):
        judge(zap_report(), known=[entry])


@pytest.mark.parametrize("missing", ["application", "rule", "alerts"])
def test_an_incomplete_entry_is_rejected_by_position(missing: str) -> None:
    entry = {key: value for key, value in KNOWN.items() if key != missing}

    with pytest.raises(InvalidEntry, match="Entry 2"):
        judge(zap_report(), known=[KNOWN, entry])


def test_an_entry_with_an_issue_needs_no_reason() -> None:
    entry = {key: value for key, value in KNOWN.items() if key != "reason"} | {"issue": 12}

    assert judge(zap_report(zap_alert()), known=[entry]).passed


def test_a_missing_known_alert_is_a_warning_after_a_full_scan() -> None:
    verdict = judge(zap_report(zap_alert()), known=[KNOWN], full_scan=True)

    assert verdict.passed
    [missing] = verdict.missing
    assert (missing.rule, missing.method, missing.endpoint, missing.parameter) == (
        90022,
        "GET",
        "/api/articles",
        "tag",
    )


def test_a_missing_known_alert_is_not_mentioned_after_a_quick_scan() -> None:
    assert judge(zap_report(), known=[KNOWN], full_scan=False).missing == []


def test_the_verdict_gives_its_reasons() -> None:
    report = zap_report(
        zap_alert(
            risk="2",
            method="GET",
            uri="http://backend.localhost:8003/api/articles?author=a",
            param="author",
        )
    )

    verdict = judge(report, known=[KNOWN], full_scan=True)

    assert verdict.reasons == [
        "New Alert (Medium): 90022 Application Error Disclosure, "
        "Backend: GET /api/articles, parameter author",
        "Warning, Known Alert not reported: 90022, Backend: POST /auth/login/",
        "Warning, Known Alert not reported: 90022, Backend: GET /api/articles, parameter tag",
    ]


def test_a_known_alert_that_became_informational_is_not_missing() -> None:
    report = zap_report(zap_alert(risk="0"))
    known = KNOWN | {"alerts": [{"method": "POST", "endpoint": "/auth/login/"}]}

    assert judge(report, known=[known], full_scan=True).missing == []


def test_an_alert_reported_with_two_risks_counts_with_the_higher_one() -> None:
    report = zap_report(zap_alert(risk="0"), zap_alert(risk="3"))

    [reason] = judge(report, known=[]).reasons
    assert reason.startswith("New Alert (High)")


@pytest.mark.parametrize(
    ("address", "endpoint"),
    [
        ("/", "/"),
        ("/settings/", "/settings/"),
        ("/settings", "/settings/"),
        ("/article/one/", "/article/{slug}/"),
        ("/editor/one/", "/editor/{slug}/"),
        ("/profile/alice/?page=1&source=global", "/profile/{username}/"),
        ("/profile/alice/favorites/", "/profile/{username}/favorites/"),
        ("/robots.txt", "/robots.txt"),
    ],
)
def test_a_frontend_route_is_an_endpoint_pattern(address: str, endpoint: str) -> None:
    [new] = judge(zap_report(zap_alert(uri=f"http://frontend{address}")), known=[]).new

    assert (new.application, new.endpoint) == ("Frontend", endpoint)


@pytest.mark.parametrize(
    ("before", "after", "endpoint"),
    [
        (
            "/main.25f5b96f427dd8b7bbbe.js",
            "/main.0c1d2e3f405162738495.js",
            "/main.{hash}.js",
        ),
        ("/css/main.ecca40fe.css", "/css/main.01234567.css", "/css/main.{hash}.css"),
        # The build also chooses these numbers, so they can change too.
        ("/748.a591d2404c891b4fcfd1.js", "/21.845eade86bce2dd19c2a.js", "/{number}.{hash}.js"),
    ],
    ids=["script", "style sheet", "numbered script"],
)
def test_a_file_with_a_hash_in_its_name_is_the_same_after_a_rebuild(
    before: str, after: str, endpoint: str
) -> None:
    report = zap_report(*(zap_alert(uri=f"http://frontend{file}") for file in (before, after)))

    assert [alert.endpoint for alert in judge(report, known=[]).new] == [endpoint]


def test_a_known_alert_of_one_script_does_not_cover_another() -> None:
    known = {
        "application": "Frontend",
        "rule": 10003,
        "reason": "Checked",
        "alerts": [{"method": "GET", "endpoint": "/main.{hash}.js"}],
    }
    report = zap_report(
        *(
            zap_alert(rule="10003", method="GET", uri=f"http://frontend{file}")
            for file in ("/main.25f5b96f427dd8b7bbbe.js", "/748.a591d2404c891b4fcfd1.js")
        )
    )

    assert [alert.endpoint for alert in judge(report, [known]).new] == ["/{number}.{hash}.js"]


def test_a_known_alert_of_one_application_does_not_cover_the_other() -> None:
    known = KNOWN | {"alerts": [{"method": "GET", "endpoint": "/robots.txt"}]}
    report = zap_report(
        *(
            zap_alert(method="GET", uri=f"http://{host}/robots.txt")
            for host in ("backend.localhost:8003", "frontend")
        )
    )

    assert [alert.application for alert in judge(report, known=[known]).new] == ["Frontend"]
