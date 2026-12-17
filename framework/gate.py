"""The Alert gate: compares ZAP's Alerts with the list of Known Alerts (ADR 0001).

It only reads those two and the Backend's API definition, and knows nothing about Docker, CI or a
running ZAP.
"""

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from framework.api_definition import endpoint_of, from_traffic

# ZAP's `riskcode` is the position in this list. An Informational Alert never fails the run.
RISKS = ["Informational", "Low", "Medium", "High"]
INFORMATIONAL = 0


@dataclass(frozen=True)
class Alert:
    """Two Alerts are the same if they share the rule, method, endpoint and parameter (ADR 0001)."""

    rule: int
    method: str
    endpoint: str
    parameter: str
    # Only for people. A Known Alert has no risk, because ZAP decides it.
    name: str = field(compare=False)
    risk: str = field(compare=False, default="")

    def __str__(self) -> str:
        parameter = f", parameter {self.parameter}" if self.parameter else ""
        return f"{f'{self.rule} {self.name}'.strip()}, {self.method} {self.endpoint}{parameter}"


class UnexplainedEntry(Exception):
    """An entry in the list of Known Alerts has neither an issue nor a reason."""


@dataclass(frozen=True)
class Verdict:
    new: list[Alert]
    # Known Alerts that a full scan no longer reported. Only a warning, because attack scans vary.
    missing: list[Alert]

    @property
    def reasons(self) -> list[str]:
        return [f"New Alert ({alert.risk}): {alert}" for alert in self.new] + [
            f"Warning, Known Alert not reported: {alert}" for alert in self.missing
        ]

    @property
    def passed(self) -> bool:
        return not self.new


def judge(
    report: dict[str, Any],
    known: list[dict[str, Any]],
    api_definition: dict[str, Any],
    *,
    full_scan: bool,
) -> Verdict:
    """Judge ZAP's `traditional-json` report against the entries of `known-alerts.yaml`."""
    listed = _known_alerts(known)
    # Without duplicates: the same problem on two articles is one Alert.
    alerts = dict.fromkeys(_alerts(report, api_definition))
    return Verdict(
        new=[alert for alert in alerts if alert not in listed],
        # A quick scan can't report the Alerts that need an attack, so it says nothing about them.
        missing=[alert for alert in listed if alert not in alerts] if full_scan else [],
    )


def _known_alerts(entries: list[dict[str, Any]]) -> list[Alert]:
    for entry in entries:
        if not entry.get("issue") and not (entry.get("reason") or "").strip():
            raise UnexplainedEntry(
                f"The entry for {entry['rule']} {entry.get('name', '')} has neither the issue of "
                "its Finding nor the reason why it is a False Alarm."
            )
    return [
        Alert(
            rule=entry["rule"],
            method=alert["method"],
            endpoint=alert["endpoint"],
            parameter=alert.get("parameter", ""),
            name=entry.get("name", ""),
        )
        for entry in entries
        for alert in entry["alerts"]
    ]


def _alerts(report: dict[str, Any], api_definition: dict[str, Any]) -> list[Alert]:
    return [
        Alert(
            rule=int(alert["pluginid"]),
            method=instance["method"],
            # The query isn't part of the endpoint: the parameter already names what matters in it.
            endpoint=endpoint_of(instance["uri"], api_definition),
            parameter=instance["param"],
            name=alert["name"],
            risk=RISKS[int(alert["riskcode"])],
        )
        for site in report["site"]
        for alert in site["alerts"]
        if int(alert["riskcode"]) > INFORMATIONAL
        for instance in alert["instances"]
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare a scan's Alerts with the Known Alerts.")
    parser.add_argument("report", type=Path, help="ZAP's traditional-json report")
    parser.add_argument("traffic", type=Path, help="ZAP's recorded traffic, as a HAR file")
    parser.add_argument("known_alerts", type=Path, help="the list of Known Alerts")
    parser.add_argument(
        "--full-scan", action="store_true", help="warn about Known Alerts that weren't reported"
    )
    args = parser.parse_args()

    report = json.loads(args.report.read_text())
    requests = json.loads(args.traffic.read_text())["log"]["entries"]
    known = yaml.safe_load(args.known_alerts.read_text()) or []
    try:
        verdict = judge(report, known, from_traffic(requests), full_scan=args.full_scan)
    except UnexplainedEntry as error:
        print(f"Alert gate: FAILED. {args.known_alerts} is invalid. {error}")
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
