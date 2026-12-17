# The Backend's own Dockerfile runs a development server, so this repo has its own (ADR 0002).
# The build context is the unmodified `backend` submodule.
FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# psycopg2 is compiled during installation.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=image-files requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --requirement /tmp/requirements.txt

COPY . .

# The port is the same inside and outside the container, so that one API address works everywhere.
ENV PORT=8000
CMD ["sh", "-c", "python manage.py migrate && exec gunicorn config.wsgi:application --bind \"0.0.0.0:$PORT\" --workers 4"]
