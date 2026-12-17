# Test each fork as it would be deployed

Many Alerts, such as missing security headers, depend on how an application is served. Both forks run with their code unmodified, and with their own deployment files where those are fit to deploy. The Frontend has such files, a production build served by nginx, so we use them and set only the API address. The Backend's own setup runs Django's development server, so we replace it with Gunicorn, with debug mode off and PostgreSQL.

This decides what can be a Finding: a problem in a fork's code or configuration can, and one caused only by our Docker Compose file or Backend image can't.

## Considered Options

- **Run both development servers**: less to build, but many Alerts would be about servers nobody would deploy.
- **Put a hardened proxy in front of both**: closer to a real production setup, but it would hide the forks' own problems, such as missing headers.

## Consequences

- An Alert caused only by our setup is listed as a False Alarm.
- The secret key committed in the Backend's settings is in scope, so we don't override it.
