# automation-security-zap

[![Checks](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/tenthousandrpm/automation-security-zap/actions/workflows/checks.yml?query=branch%3Amain)

Security tests for the [RealWorld](https://github.com/realworld-apps/realworld) application, a blogging site, built around [ZAP](https://www.zaproxy.org/). They look for security problems in its [React Frontend](https://github.com/tenthousandrpm/realworld-react-fsd) and its [Django Backend](https://github.com/tenthousandrpm/realworld-django-ninja).

## Results

**Five Findings, one of them High: anyone with an account can take over every other account.**

| Finding                                                                                                                                                        | Severity | OWASP Top 10:2025                                       | Found by                 |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------------------------------------------------------- | ------------------------ |
| [#20 Any registered user can forge a login token for any other user](https://github.com/tenthousandrpm/automation-security-zap/issues/20)                      | High     | A07 Authentication Failures, A04 Cryptographic Failures | Security tests           |
| [#13 A script on the Frontend's pages can read the login token and take over the account](https://github.com/tenthousandrpm/automation-security-zap/issues/13) | Medium   | A01 Broken Access Control                               | ZAP, confirmed by a test |
| [#21 Changing a password does not end existing logins](https://github.com/tenthousandrpm/automation-security-zap/issues/21)                                    | Medium   | A07 Authentication Failures                             | Security tests           |
| [#12 The Frontend's web server sends no security headers and shows its version](https://github.com/tenthousandrpm/automation-security-zap/issues/12)           | Low      | A02 Security Misconfiguration                           | ZAP                      |
| [#14 The Frontend ships an outdated axios with known vulnerabilities](https://github.com/tenthousandrpm/automation-security-zap/issues/14)                     | Low      | A03 Software Supply Chain Failures                      | ZAP                      |

Each issue holds the evidence, the effect and the steps to repeat it. A person sets the severity, which can differ from ZAP's: ZAP rates the outdated axios High, but no way to use its vulnerabilities here was found. Findings are reported, not fixed, because the applications are only targets.

The results belong to these versions, last checked on 31 December 2026:

- **Frontend**: `realworld-react-fsd` at [`c2aeb8a`](https://github.com/tenthousandrpm/realworld-react-fsd/tree/c2aeb8a85db02b89d948817f4aee974228f64ec1)
- **Backend**: `realworld-django-ninja` at [`576276f`](https://github.com/tenthousandrpm/realworld-django-ninja/tree/576276fe0d2a76351b7c83e400d657373807310e)
- **ZAP**: 2.17.0

### What ZAP found, and what the security tests added

**ZAP found three of the five** (#12, #13 and #14), all by only observing traffic. Its attacks on both applications led to no further Finding. Its other Alerts above Informational were judged to be False Alarms, each with its reason in [`known-alerts.yaml`](known-alerts.yaml).

**The suite's own security tests found the other two** (#20 and #21), including the most serious one. ZAP can't judge these: a forged token gets an ordinary, successful response, and only someone who knows whose account it is can tell that it's wrong. The tests also confirm #13.

In the cases they cover, they found no problem in what else they check: access to other users' articles, comments and sessions, endpoints without a login, extra fields, expired, tampered and unsigned tokens, logout, and scripts in what users write.

### How far to trust them

**A passing run means that nothing new was found, not that the applications are secure.** The Findings above are still there when a run passes, because they are already known.

These aren't covered:

- Password guessing and denial of service
- A check of all dependencies for known vulnerabilities. ZAP only recognises some JavaScript libraries in the Frontend's built files, such as axios
- Analysis of the source code
- How a real deployment is set up, such as HTTPS. Both applications run [as they would be deployed](docs/adr/0002-test-each-fork-as-it-would-be-deployed.md), but on one machine and over plain HTTP
- Some inputs that the attack [leaves out](#what-the-full-scan-adds)
- Scripts in an article that its author opens in the editor

The results also have limits. A second problem with the same ZAP rule, method, endpoint and parameter as a Known Alert [isn't noticed](docs/adr/0001-fail-ci-only-on-new-alerts.md). Informational Alerts stay in ZAP's report, but nobody has to check them. Attack scans vary a little between runs.

## Only for the local applications

> [!WARNING]
> This suite attacks the applications it runs against: it sends injection attacks, forges logins, and changes and deletes data. It is only meant for the two local applications that it starts itself. Never point it at anything else, and never at a system you have no permission to attack.

Both applications have known security problems, so they are only reachable from your own machine. ZAP runs on networks with no way out, so its attacks can't reach any other host.

## Getting started

You need Git, Make and Docker with Docker Compose.

```bash
git clone https://github.com/tenthousandrpm/automation-security-zap.git
cd automation-security-zap
make test
make report
```

`make test` runs everything: the quick scan and then the security tests, even if the scan failed. It takes about four minutes, and longer the first time, when it fetches both applications, and Docker downloads and builds the images. It should pass, and otherwise ends by naming the part that failed. It doesn't include the [attack of the full scan](#what-the-full-scan-adds) or this repository's own fast tests (`make test-fast`). Tests that [expose Findings](#what-the-security-tests-check) are counted as `xfailed`, which means that they failed as expected.

`make report` then opens ZAP's report of the security tests. The quick scan's is `results/quick-scan/report.html`.

Don't clone with `--recurse-submodules`: it also downloads the Backend's bundled frontends, which aren't needed.

## Commands

| Command           | What it does                                                          |
| ----------------- | --------------------------------------------------------------------- |
| `make setup`      | Prepares for development with uv: installs dependencies and a browser |
| `make up`         | Starts both applications and waits until they are ready               |
| `make down`       | Stops both applications and deletes their data                        |
| `make data`       | Starts both applications again with only the test data                |
| `make quick-scan` | Observes both applications without attacking, and judges ZAP's Alerts |
| `make scan`       | Runs the quick scan and then attacks, in about 7 minutes              |
| `make security`   | Runs the security tests through ZAP, and judges its Alerts            |
| `make test`       | Runs everything: the quick scan and then the security tests           |
| `make report`     | Opens ZAP's report of the last scan, attack or security tests         |
| `make test-fast`  | Runs the fast tests, which need neither Docker nor ZAP                |
| `make lint`       | Checks lint rules, formatting and types                               |
| `make format`     | Fixes lint problems and formats the code                              |

`make help` lists them too. On every pull request, CI runs `make lint` and `make test-fast`, and the two parts of `make test` in separate jobs: `make quick-scan` and `make security`.

The scans and the security tests run in containers. The first run also fetches the two applications, and later runs leave those copies as they are. After pulling a change to their versions, run `git submodule update backend frontend`.

The containers that write results run as your own user. With rootless Docker, that user is root inside a container, so add `RUN_AS=0:0` to the scan and test commands.

After `make up`, the Frontend is at <http://localhost:3003> and the Backend at <http://backend.localhost:8003/api>, on this machine only. After `make data`, you can log in as `alice@example.com` or `bob@example.com` with the password `correct-horse-battery`. To use other ports, set `FRONTEND_PORT`, `BACKEND_PORT` and, for the security tests, `ZAP_PORT`.

### Development with uv

`make setup`, `make test-fast`, `make lint` and `make format` need [uv](https://docs.astral.sh/uv/). With `USE_UV=1`, the Python tools and the security tests also run on your machine instead of in a container, for example to debug them:

```bash
make setup
make security USE_UV=1
```

If the browser doesn't start on Linux, it may lack system libraries. `uv run playwright install-deps chromium` installs them.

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

`make security` starts both applications without data and runs the tests in a container. Their requests, and those of their browser, go through ZAP, which observes them. The container shares a network only with ZAP, so nothing can go around it. The Alert gate then judges ZAP's Alerts, even if a test failed. The results are in `results/security-tests/`, and in CI's `security-tests-report` artifact. A failed browser test also leaves a screenshot and a trace in `browser/`, which `uv run playwright show-trace <trace.zip>` or <https://trace.playwright.dev> replays step by step.

A test that exposes a Finding is marked with the number of its issue. It is then expected to fail, and fails the run once the problem is gone, until the mark is removed:

```python
from framework.findings import finding

@finding(123)
def test_a_user_cannot_do_something(register: Register) -> None:
```

## How an Alert becomes a Finding or a False Alarm

ZAP's Alerts prove nothing by themselves. The Alert gate fails the run on each new one above Informational, and a person then reproduces and judges it:

- **A security problem in an application's code or configuration** is a Finding. Report it as an issue labelled [`finding`](https://github.com/tenthousandrpm/automation-security-zap/issues?q=label%3Afinding), with its severity, OWASP Top 10 category, affected version, evidence, effect and steps to repeat it.
- **Anything else** is a False Alarm, including a problem that only this repository's setup causes. A server error without a security effect is one too, and its reason links to the bug.

To list it, add an entry to [`known-alerts.yaml`](known-alerts.yaml), with the number of the `issue` or the `reason` for the False Alarm. It is then a Known Alert, and no longer fails the run. The gate rejects an entry with neither, and one with a misspelled key or an endpoint that could never match:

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

These sibling repositories test the same RealWorld application in other ways:

- [automation-api-pytest](https://github.com/tenthousandrpm/automation-api-pytest): whether the Backend follows the RealWorld API
- [automation-contract-pact](https://github.com/tenthousandrpm/automation-contract-pact): whether the Frontend and the Backend can work together
- [automation-performance-k6](https://github.com/tenthousandrpm/automation-performance-k6): how much load the Backend can take
- [automation-ui-playwright-typescript](https://github.com/tenthousandrpm/automation-ui-playwright-typescript): whether the main user journeys work in a browser
