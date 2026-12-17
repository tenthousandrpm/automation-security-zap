"""The Alert gate: compares ZAP's Alerts with the list of Known Alerts (ADR 0001).

It only reads the two, and knows nothing about Docker, CI or a running ZAP.
"""

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

# ZAP's `riskcode` for an Alert that never fails the run.
INFORMATIONAL = 0


@dataclass(frozen=True)
class Alert:
    """Two Alerts are the same if they share everything but the name, which is only for people."""

    rule: int
    method: str
    endpoint: str
    parameter: str
    name: str = field(compare=False)


@dataclass(frozen=True)
class Verdict:
    new: list[Alert]

    @property
    def passed(self) -> bool:
        return not self.new


def judge(report: dict[str, Any], known: list[dict[str, Any]]) -> Verdict:
    """Judge ZAP's `traditional-json` report against the entries of `known-alerts.yaml`."""
    listed = _known_alerts(known)
    return Verdict(new=[alert for alert in _alerts(report) if alert not in listed])


def _known_alerts(entries: list[dict[str, Any]]) -> set[Alert]:
    return {
        Alert(
            rule=entry["rule"],
            method=alert["method"],
            endpoint=alert["endpoint"],
            parameter=alert.get("parameter", ""),
            name=entry.get("name", ""),
        )
        for entry in entries
        for alert in entry["alerts"]
    }


def _alerts(report: dict[str, Any]) -> list[Alert]:
    return [
        Alert(
            rule=int(alert["pluginid"]),
            method=instance["method"],
            # The query isn't part of the endpoint: the parameter already names what matters in it.
            endpoint=urlsplit(instance["uri"]).path,
            parameter=instance["param"],
            name=alert["name"],
        )
        for site in report["site"]
        for alert in site["alerts"]
        if int(alert["riskcode"]) > INFORMATIONAL
        for instance in alert["instances"]
    ]


def main(report_file: str, known_alerts_file: str) -> int:
    report = json.loads(Path(report_file).read_text())
    known = yaml.safe_load(Path(known_alerts_file).read_text()) or []
    verdict = judge(report, known)
    if verdict.passed:
        print("Alert gate: passed. Every Alert above Informational is a Known Alert.")
        return 0
    print(f"Alert gate: FAILED. {len(verdict.new)} new Alerts need a person to check them:")
    for alert in verdict.new:
        parameter = f", parameter {alert.parameter}" if alert.parameter else ""
        print(f"  {alert.rule} {alert.name}: {alert.method} {alert.endpoint}{parameter}")
    print(f"Report each one as a Finding or a False Alarm, then list it in {known_alerts_file}.")
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
