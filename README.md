# automation-security-zap

[![Checks](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/checks.yml?query=branch%3Amain)

Security tests for the [RealWorld](https://github.com/realworld-apps/realworld) application, built around [ZAP](https://www.zaproxy.org/). Findings are reported, not fixed, because the application is only the target.

So far, a quick scan covers the Backend. It only observes traffic and doesn't attack.

**A passing run doesn't mean that the Backend is secure.** It means that ZAP reported nothing above Informational that a person hasn't already checked.

## Getting started

You need Git, Make, [uv](https://docs.astral.sh/uv/) and Docker with Docker Compose.

```bash
git clone https://github.com/tenthousandrpm/automation-security-zap.git
cd automation-security-zap
make setup
make scan
make report
```

Don't clone with `--recurse-submodules`: it also downloads the Backend's bundled frontends, which aren't needed.

## Commands

| Command       | What it does                                                             |
| ------------- | ------------------------------------------------------------------------ |
| `make setup`  | Fetches the Backend and installs dependencies                            |
| `make up`     | Starts the Backend and waits until it is ready                           |
| `make down`   | Stops the Backend and deletes its data                                   |
| `make scan`   | Runs the quick scan on fresh test data, and judges its Alerts            |
| `make report` | Opens ZAP's report of the last scan                                      |
| `make test`   | Runs the fast tests, which need neither Docker nor ZAP                   |
| `make lint`   | Checks lint rules, formatting and types                                  |
| `make format` | Fixes lint problems and formats the code                                 |

The Backend listens on port 8003, on this machine only. To use another port, set `BACKEND_PORT`.

## What a scan does

1. It deletes the Backend's data, starts it again, and creates two users with articles and comments through the API.
2. ZAP logs in as one of them, imports the Backend's API definition and sends a request to every endpoint, as the plan in `zap/quick-scan.yaml` says. ZAP runs on a network with no way out, so it can't contact any other host.
3. The reach check fails the run if an endpoint that needs a login never gave ZAP a successful response, or if ZAP skipped any endpoint. One can't succeed, because it needs the id of a session that the scan can't know: `DELETE /auth/sessions/{session_id}/`. Otherwise a failed login would look like a clean scan.
4. The Alert gate compares the Alerts with `known-alerts.yaml`, and fails the run if one isn't listed. Informational Alerts stay in the report, but never fail the run.

The results are in `results/`: ZAP's report as `report.html` and `report.json`, and all traffic in `traffic.har`. CI keeps them as the `zap-report` artifact of every run, even a failed one.

To see the two safeguards work:

```bash
make scan SCAN_PASSWORD=wrong   # the login fails, so the run fails
make scan PAUSE=00:06:00        # the token expires after 5 minutes, and ZAP logs in again
```

## When the gate fails

Each new Alert needs a person to reproduce and judge it:

- **A security problem in the Backend's code or configuration** is a Finding. Report it as an issue labelled [`finding`](https://github.com/tenthousandrpm/automation-security-zap/issues?q=label%3Afinding), with its severity, OWASP Top 10 category, affected version, evidence, effect and steps to repeat it.
- **Anything else** is a False Alarm. A server error without a security effect is one too, and its reason links to the bug.

Then add an entry to `known-alerts.yaml`, with the number of the `issue` or the `reason` for the False Alarm. The gate rejects an entry with neither, and one with a misspelled key or an endpoint that could never match:

```yaml
- rule: 10038 # ZAP's rule number
  name: Content Security Policy (CSP) Header Not Set
  reason: Why this isn't a security problem
  alerts:
    - { method: POST, endpoint: /auth/login/ }
    - { method: GET, endpoint: "/api/articles/{slug}" }
    - { method: GET, endpoint: /api/articles, parameter: tag }
```

Write the endpoint as the gate prints it. Addresses that differ only in a slug, username or id are one endpoint, and the patterns come from the Backend's API definition. An address that matches none of them is listed as it is.

After a full scan, which doesn't exist yet, the gate also warns about Known Alerts that ZAP no longer reports. That doesn't fail the run, because attack scans vary.

## Further reading

- [Glossary](GLOSSARY.md): what Backend, Alert, Finding, False Alarm and Known Alert mean
- [Fail CI only on new Alerts](docs/adr/0001-fail-ci-only-on-new-alerts.md)
- [Test each fork as it would be deployed](docs/adr/0002-test-each-fork-as-it-would-be-deployed.md)
