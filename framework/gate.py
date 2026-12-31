"""The Alert gate: compares ZAP's Alerts with the list of Known Alerts (ADR 0001).

It only reads those two and the endpoints of both applications, and knows nothing about Docker, CI
or a running ZAP.
"""

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, PositiveInt, ValidationError, model_validator

from framework.endpoints import Endpoints, api_definition_from


class Risk(IntEnum):
    """ZAP's `riskcode`."""

    INFORMATIONAL = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass(frozen=True)
class Alert:
    """Two Alerts are the same if they share the rule, method, endpoint and parameter (ADR 0001).

    The application is part of the endpoint, because both have addresses such as /.
    """

    rule: int
    application: str
    method: str
    endpoint: str
    parameter: str
    # Only for people. A Known Alert has no risk, because ZAP decides it.
    name: str = field(compare=False)
    risk: Risk | None = field(compare=False, default=None)

    def __str__(self) -> str:
        parameter = f", parameter {self.parameter}" if self.parameter else ""
        label = f"{self.rule} {self.name}".strip()
        return f"{label}, {self.application}: {self.method} {self.endpoint}{parameter}"


class InvalidEntry(Exception):
    """An entry in the list of Known Alerts is unexplained, or wouldn't match what it says."""


class KnownAddress(BaseModel):
    # A misspelled key is rejected. Ignoring `paramter` would silence another Alert.
    model_config = ConfigDict(extra="forbid", strict=True)

    method: Annotated[str, Field(pattern="^[A-Z]+$")]
    endpoint: str
    parameter: str = ""


class KnownEntry(BaseModel):
    """One judgement, which can cover the same Alert at several addresses."""

    model_config = ConfigDict(extra="forbid", strict=True)

    application: Literal["Backend", "Frontend"]
    rule: int
    name: str = ""
    issue: PositiveInt | None = None
    reason: str | None = None
    alerts: Annotated[list[KnownAddress], Field(min_length=1)]

    @model_validator(mode="after")
    def is_explained(self) -> Self:
        if self.issue is None and not (self.reason or "").strip():
            raise ValueError(
                "it has neither the issue of its Finding nor the reason why it is a False Alarm"
            )
        return self


@dataclass(frozen=True)
class Verdict:
    new: list[Alert]
    # Known Alerts that a full scan no longer reported. Only a warning, because attack scans vary.
    missing: list[Alert]

    @property
    def reasons(self) -> list[str]:
        return [
            f"New Alert ({alert.risk.name.capitalize()}): {alert}"
            for alert in self.new
            if alert.risk
        ] + [f"Warning, Known Alert not reported: {alert}" for alert in self.missing]

    @property
    def passed(self) -> bool:
        return not self.new


def judge(
    report: dict[str, Any],
    known: list[dict[str, Any]],
    endpoints: Endpoints,
    *,
    full_scan: bool,
) -> Verdict:
    """Judge ZAP's `traditional-json` report against the entries of `known-alerts.yaml`."""
    listed = _known_alerts(known, endpoints)
    alerts = _alerts(report, endpoints)
    return Verdict(
        new=[alert for alert in alerts if alert.risk != Risk.INFORMATIONAL and alert not in listed],
        # A quick scan can't report the Alerts that need an attack, so it says nothing about them.
        missing=[alert for alert in listed if alert not in alerts] if full_scan else [],
    )


def _known_alerts(entries: list[dict[str, Any]], endpoints: Endpoints) -> list[Alert]:
    listed = []
    for position, content in enumerate(entries, start=1):
        label = f"Entry {position} ({content.get('rule')} {content.get('name', '')})"
        try:
            entry = KnownEntry.model_validate(content)
        except ValidationError as error:
            problems = "; ".join(
                f"{'.'.join(map(str, problem['loc']))} {problem['msg']}".strip()
                for problem in error.errors()
            )
            raise InvalidEntry(f"{label}: {problems}") from error
        for alert in entry.alerts:
            pattern = endpoints.in_application(entry.application, alert.endpoint).path
            if pattern != alert.endpoint:
                raise InvalidEntry(f"{label}: write {alert.endpoint} as {pattern}")
            listed.append(
                Alert(
                    entry.rule,
                    entry.application,
                    alert.method,
                    alert.endpoint,
                    alert.parameter,
                    entry.name,
                )
            )
    return listed


def _alerts(report: dict[str, Any], endpoints: Endpoints) -> list[Alert]:
    alerts = [
        Alert(
            rule=int(alert["pluginid"]),
            application=endpoint.application,
            method=instance["method"],
            # The query isn't part of the endpoint: the parameter already names what matters in it.
            endpoint=endpoint.path,
            parameter=instance["param"],
            name=alert["name"],
            risk=Risk(int(alert["riskcode"])),
        )
        for site in report["site"]
        for alert in site["alerts"]
        for instance in alert["instances"]
        for endpoint in [endpoints.of(instance["uri"])]
    ]
    # The same problem on two articles is one Alert. If their risks differ, the highest counts.
    return list(dict.fromkeys(sorted(alerts, key=lambda alert: alert.risk or 0, reverse=True)))


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare a scan's Alerts with the Known Alerts.")
    parser.add_argument("report", type=Path, help="ZAP's traditional-json report")
    parser.add_argument("traffic", type=Path, help="ZAP's recorded traffic, as a HAR file")
    parser.add_argument("frontend_router", type=Path, help="the Frontend's list of routes")
    parser.add_argument("known_alerts", type=Path, help="the list of Known Alerts")
    parser.add_argument(
        "--attack-report",
        type=Path,
        help="the report of a full scan's attack. Known Alerts in neither report cause a warning",
    )
    args = parser.parse_args()

    report = json.loads(args.report.read_text())
    if args.attack_report:
        report["site"] += json.loads(args.attack_report.read_text())["site"]
    requests = json.loads(args.traffic.read_text())["log"]["entries"]
    endpoints = Endpoints(api_definition_from(requests), args.frontend_router.read_text())
    known = yaml.safe_load(args.known_alerts.read_text()) or []
    try:
        verdict = judge(report, known, endpoints, full_scan=args.attack_report is not None)
    except InvalidEntry as error:
        print(f"Alert gate: FAILED. {args.known_alerts} is invalid. {error}.")
        return 1

    if verdict.passed:
        print("Alert gate: passed. Every Alert above Informational is a Known Alert.")
    else:
        print(f"Alert gate: FAILED. {len(verdict.new)} new Alerts need a person to check them.")
    for reason in verdict.reasons:
        print(f"  {reason}")
    if verdict.missing:
        print("  A missing Known Alert may be out of date. One scan doesn't prove that it is gone.")
    if verdict.new:
        print(f"Judge each new Alert as README.md says, then list it in {args.known_alerts}.")
    return 0 if verdict.passed else 1


if __name__ == "__main__":
    sys.exit(main())
