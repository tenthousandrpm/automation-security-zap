# Fail CI only on new Alerts

Findings are never fixed here, because both applications are only targets. Failing on every Alert would keep CI red forever and hide new problems. CI instead compares the Alerts from each scan with a list of Known Alerts, and fails only on those that aren't listed. Each entry links to the issue of its Finding, or gives the reason it is a False Alarm.

Two Alerts are the same if they share the ZAP rule, the HTTP method, the endpoint pattern (such as `/api/articles/{slug}`) and the parameter. The endpoint includes the application, because both have addresses such as `/robots.txt`.

## Considered Options

- **Fail on every Alert above a severity**: the usual choice, but CI would stay red from the first Finding.
- **Never fail, only publish the report**: new Alerts would go unnoticed.

## Consequences

- A passing run means that nothing new was found, not that the applications are secure. The README has to say so.
- A Known Alert that stops appearing only causes a warning. Attack scans vary between runs, so its absence doesn't prove a fix.
- A second problem with the same rule, method, endpoint and parameter as a Known Alert is not noticed.
- Informational Alerts stay in the report, but never fail CI or need a person to check them.
