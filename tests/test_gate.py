"""The Alert gate's rules (ADR 0001), checked on made-up ZAP reports and on a saved one."""

import json
from pathlib import Path
from typing import Any

import pytest

from framework.api_definition import ApiDefinition
from framework.gate import InvalidEntry, Verdict
from framework.gate import judge as judge_with_definition

# Saved from a real quick scan of the Backend.
SAVED = Path(__file__).parent / "data"
API_DEFINITION = ApiDefinition(json.loads((SAVED / "openapi.json").read_text()))


def judge(
    report: dict[str, Any], known: list[dict[str, Any]], *, full_scan: bool = False
) -> Verdict:
    return judge_with_definition(report, known, API_DEFINITION, full_scan=full_scan)


def zap_report(*alerts: dict[str, Any]) -> dict[str, Any]:
    """A report in the shape of ZAP's `traditional-json` template, with only what the gate reads."""
    return {"site": [{"@name": "http://backend:8000", "alerts": list(alerts)}]}


def zap_alert(
    *,
    rule: str = "90022",
    risk: str = "1",
    method: str = "POST",
    uri: str = "http://backend:8000/auth/login/",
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
        zap_alert(method="GET", uri="http://backend:8000/api/articles?tag=a&limit=1", param="tag"),
    )

    assert judge(report, known=[KNOWN]).passed


@pytest.mark.parametrize(
    "difference",
    [
        {"rule": "10038"},
        {"method": "GET"},
        {"uri": "http://backend:8000/auth/refresh/"},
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
        *(zap_alert(uri=f"http://backend:8000{address}") for address in (first, second))
    )

    assert [alert.endpoint for alert in judge(report, known=[]).new] == [pattern]


def test_a_known_alert_passes_for_every_article() -> None:
    known = {
        "rule": 90022,
        "reason": "Only a bug",
        "alerts": [{"method": "POST", "endpoint": "/api/articles/{slug}"}],
    }

    assert judge(zap_report(zap_alert(uri="http://backend:8000/api/articles/x")), [known]).passed


def test_a_fixed_address_is_not_taken_for_a_slug() -> None:
    report = zap_report(zap_alert(uri="http://backend:8000/api/articles/feed"))

    [new] = judge(report, known=[]).new
    assert new.endpoint == "/api/articles/feed"


def test_an_address_that_matches_no_pattern_is_still_judged() -> None:
    report = zap_report(zap_alert(uri="http://backend:8000/admin/login/"))

    [new] = judge(report, known=[]).new
    assert new.endpoint == "/admin/login/"


def test_a_saved_scan_is_judged_by_endpoint_pattern() -> None:
    report = json.loads((SAVED / "quick-scan-report.json").read_text())

    new = judge(report, known=[]).new

    assert {(alert.rule, f"{alert.method} {alert.endpoint}") for alert in new} == {
        (10038, "DELETE /api/articles/{slug}"),
        (10038, "DELETE /api/articles/{slug}/comments/{comment_id}"),
        (10038, "DELETE /auth/sessions/{session_id}/"),
        (10038, "POST /auth/login/"),
        (10038, "POST /auth/logout/"),
        (10038, "POST /auth/logout/all/"),
        (10038, "POST /auth/refresh/"),
        (90022, "DELETE /auth/sessions/{session_id}/"),
        (90022, "POST /auth/login/"),
        (90022, "POST /auth/logout/all/"),
        (90022, "POST /auth/refresh/"),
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
    entry = {"rule": 10038, "name": "CSP Header Not Set", "reason": "Checked", "alerts": [alert]}

    with pytest.raises(InvalidEntry, match="10038 CSP Header Not Set"):
        judge(zap_report(), known=[entry])


@pytest.mark.parametrize("missing", ["rule", "alerts"])
def test_an_incomplete_entry_is_rejected_by_position(missing: str) -> None:
    entry = {key: value for key, value in KNOWN.items() if key != missing}

    with pytest.raises(InvalidEntry, match="Entry 2"):
        judge(zap_report(), known=[KNOWN, entry])


def test_an_entry_with_an_issue_needs_no_reason() -> None:
    entry = {"rule": 90022, "issue": 12, "alerts": KNOWN["alerts"]}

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
            risk="2", method="GET", uri="http://backend:8000/api/articles?author=a", param="author"
        )
    )

    verdict = judge(report, known=[KNOWN], full_scan=True)

    assert verdict.reasons == [
        "New Alert (Medium): 90022 Application Error Disclosure, "
        "GET /api/articles, parameter author",
        "Warning, Known Alert not reported: 90022, POST /auth/login/",
        "Warning, Known Alert not reported: 90022, GET /api/articles, parameter tag",
    ]


def test_a_known_alert_that_became_informational_is_not_missing() -> None:
    report = zap_report(zap_alert(risk="0"))
    known = KNOWN | {"alerts": [{"method": "POST", "endpoint": "/auth/login/"}]}

    assert judge(report, known=[known], full_scan=True).missing == []


def test_an_alert_reported_with_two_risks_counts_with_the_higher_one() -> None:
    report = zap_report(zap_alert(risk="0"), zap_alert(risk="3"))

    [reason] = judge(report, known=[]).reasons
    assert reason.startswith("New Alert (High)")
