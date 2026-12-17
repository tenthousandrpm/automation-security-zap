"""The Alert gate's rules (ADR 0001), checked on made-up ZAP reports."""

from typing import Any

import pytest

from framework.gate import judge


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
