# automation-security-zap

[![Checks](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/checks.yml?query=branch%3Amain)

Security tests for the [RealWorld](https://github.com/realworld-apps/realworld) application, built around [ZAP](https://www.zaproxy.org/). Findings are reported, not fixed, because the application is only the target.

A quick scan covers the Backend and the Frontend on every pull request. It only observes traffic and doesn't attack. A full scan adds real attacks, every week and on demand. Security tests check what a scanner can't judge, such as whether one user can change what belongs to another.

**A passing run doesn't mean that the applications are secure.** It means that ZAP reported nothing above Informational that a person hasn't already checked, and that the security tests found nothing new.

## Getting started

You need Git, Make, [uv](https://docs.astral.sh/uv/) and Docker with Docker Compose.

```bash
git clone https://github.com/tenthousandrpm/automation-security-zap.git
cd automation-security-zap
make setup
make quick-scan
make security
make report
```

Don't clone with `--recurse-submodules`: it also downloads the Backend's bundled frontends, which aren't needed.

## Commands

| Command           | What it does                                                          |
| ----------------- | --------------------------------------------------------------------- |
| `make setup`      | Fetches both applications, and installs dependencies and a browser    |
| `make up`         | Starts both applications and waits until they are ready               |
| `make down`       | Stops both applications and deletes their data                        |
| `make quick-scan` | Observes both applications without attacking, and judges ZAP's Alerts |
| `make scan`       | Runs the quick scan and then attacks, in about 7 minutes              |
| `make security`   | Runs the security tests through ZAP, and judges its Alerts            |
| `make report`     | Opens ZAP's report of the last scan, attack or security tests         |
| `make test`       | Runs the fast tests, which need neither Docker nor ZAP                |
| `make lint`       | Checks lint rules, formatting and types                               |
| `make format`     | Fixes lint problems and formats the code                              |

After `make up`, the Frontend is at <http://localhost:3003> and the Backend at <http://backend.localhost:8003/api>, on this machine only. To use other ports, set `FRONTEND_PORT`, `BACKEND_PORT` and, for the security tests, `ZAP_PORT`.

## What the quick scan does

1. It deletes the old data, starts both applications, and creates two users with articles and comments through the API.
2. ZAP logs in as one of them, imports the Backend's API definition and sends a request to every endpoint, as the plan in `zap/quick-scan.yaml` says. ZAP runs on a network with no way out, so it can't contact any other host.
3. ZAP's browser crawls the Frontend's public pages, for at most 3 minutes. It then logs in, saves the settings, publishes an article and comments on it. These steps are fixed, because the Frontend forgets the login when a page is loaded again, as a crawl does.
4. The reach check fails the run if an endpoint that needs a login never gave ZAP a successful response, or if ZAP skipped any endpoint. One can't succeed, because it needs the id of a session that the scan can't know: `DELETE /auth/sessions/{session_id}/`. It also fails the run if the Frontend's settings and editor forms didn't each send a successful request while logged in. Otherwise a failed login would look like a clean scan.
5. The Alert gate compares the Alerts with `known-alerts.yaml`, and fails the run if one isn't listed. Informational Alerts stay in the report, but never fail the run.

The results are in `results/quick-scan/`: ZAP's report as `report.html` and `report.json`, and all traffic in `traffic.har`. CI keeps them as the `zap-report` artifact of every run, even a failed one.

To see the two safeguards work:

```bash
make quick-scan SCAN_PASSWORD=wrong   # the login fails, so the run fails
make quick-scan PAUSE=00:06:00        # the token expires after 5 minutes, and ZAP logs in again
```

## What the full scan adds

`make scan` runs the quick scan first and then the attack in `zap/full-scan.yaml`, on the same data. It takes about 7 minutes, and fails if its attacks take longer than about half an hour. CI runs it [every Monday and on demand](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/full-scan.yml), but not on pull requests.

- **What it attacks**: mostly the Backend, logged in as Alice. ZAP puts attacks into parameters, JSON fields and parts of addresses: SQL, command and template injection, script injection, path traversal and more. It also provokes errors, to see whether they leak anything. The Frontend's server only returns static files, so its attack is short.
- **Missing headers and cross-origin settings** need no attack. ZAP judges them from the traffic it observes, in both parts.
- **What it can't reach**: like the quick scan, it runs on a network with no way out.
- **What it leaves out**: attacks meant for other databases and languages, and the email address and password in `PUT /api/user`. An attack would change them and lock ZAP out. Registration attacks the same two fields. An article's title is only attacked when creating one, because it decides the address. The Backend also isn't checked for script injection in a browser, because its API returns no pages.

Attacks can end a login, so ZAP logs in again whenever the Backend refuses its token. The run fails if one of those logins is refused, because ZAP would otherwise continue logged out without a word. On the Backend, attacks on the logout endpoints come last.

The gate then judges the Alerts of both parts together. It also warns about Known Alerts that ZAP no longer reports. That doesn't fail the run, because attack scans vary. Alerts that don't appear every time are noted in `known-alerts.yaml`.

The attack's results are in `results/full-scan/`, next to those of the quick scan. `make report` opens the attack's. CI keeps both as the `full-scan-reports` artifact.

## What the security tests check

The tests in `security/` state what a secure application should do, whatever the applications do now:

- **Access between users**: a user can't edit or delete another user's article, delete another user's comment, or end another user's session. The author of an article can delete any comment on it.
- **Login**: every endpoint refuses a request without a token, except those meant for everyone. The list of endpoints is compared with the Backend's API definition, so a new one can't be missed.
- **Extra fields**: sending `is_staff` and `is_superuser` when registering or updating a user gives no access to Django's admin pages. The API doesn't show these fields. HTTP can't show whether `is_superuser` alone was stored, because it has no effect without `is_staff`.
- **Login tokens**: the Backend accepts only tokens it issued, and only while they should be valid. Expired, tampered and unsigned tokens are refused, a token stops working after logout, a token can't be forged for another user with the key committed in the fork, and a login from before a password change stops working. The forged tokens are built from the committed key with the standard library alone, so no five-minute wait or stolen session is needed.
- **Script injection**: a script in an article, a comment, a username, a bio or the address of a profile image doesn't run when another user opens the pages that show it. The tests use a real browser, and one deliberate example shows that they notice a script that does run. Another test checks that a script on the page can't read the login token.

Where a request must be refused, the test also checks that nothing changed. Each test creates its own users and content.

Three tests expose Findings and are expected failures linked to their issues: forging a token for another user ([#20](https://github.com/tenthousandrpm/automation-security-zap/issues/20)), a login surviving a password change ([#21](https://github.com/tenthousandrpm/automation-security-zap/issues/21)) and a script reading the login token ([#13](https://github.com/tenthousandrpm/automation-security-zap/issues/13)).

`make security` starts both applications without data and runs the tests on your machine. Their requests, and those of their browser, go through ZAP, which observes them. The Alert gate then judges ZAP's Alerts, even if a test failed. The results are in `results/security-tests/`, and in CI's `security-tests-report` artifact. A failed browser test also leaves a screenshot and a trace in `browser/`, which `uv run playwright show-trace <trace.zip>` replays step by step.

A test that exposes a Finding is marked with the number of its issue. It is then expected to fail, and fails the run once the problem is gone, until the mark is removed:

```python
from framework.findings import finding

@finding(123)
def test_a_user_cannot_do_something(register: Register) -> None:
```

## When the gate fails

Each new Alert needs a person to reproduce and judge it:

- **A security problem in an application's code or configuration** is a Finding. Report it as an issue labelled [`finding`](https://github.com/tenthousandrpm/automation-security-zap/issues?q=label%3Afinding), with its severity, OWASP Top 10 category, affected version, evidence, effect and steps to repeat it.
- **Anything else** is a False Alarm. A server error without a security effect is one too, and its reason links to the bug.

Then add an entry to `known-alerts.yaml`, with the number of the `issue` or the `reason` for the False Alarm. The gate rejects an entry with neither, and one with a misspelled key or an endpoint that could never match:

```yaml
- application: Backend # or Frontend
  rule: 10038 # ZAP's rule number
  name: Content Security Policy (CSP) Header Not Set
  reason: Why this isn't a security problem
  alerts:
    - { method: POST, endpoint: /auth/login/ }
    - { method: GET, endpoint: "/api/articles/{slug}" }
    - { method: GET, endpoint: /api/articles, parameter: tag }
```

Write the endpoint as the gate prints it. Addresses that differ only in a slug, username or id are one endpoint, and the patterns come from the Backend's API definition and the Frontend's list of routes. The Frontend's built files are written without the parts of their names that a build can change, such as `/main.{hash}.js` and `/{number}.{hash}.js`. An address that matches no pattern is listed as it is.

## Further reading

- [Glossary](GLOSSARY.md): what Frontend, Backend, Alert, Finding, False Alarm and Known Alert mean
- [Fail CI only on new Alerts](docs/adr/0001-fail-ci-only-on-new-alerts.md)
- [Test each fork as it would be deployed](docs/adr/0002-test-each-fork-as-it-would-be-deployed.md)
