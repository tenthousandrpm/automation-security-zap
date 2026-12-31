# The Python tools and the security tests with their browser, so that running them needs only Docker.
# The code isn't in the image: the whole repository is mounted when a container starts.
FROM ghcr.io/astral-sh/uv:0.13.15-python3.13-trixie-slim@sha256:38698d254ca91aa02369aafb0d5eddad6b1a0efae58c9cbd692b2668a7f5ea24

# Outside the repository, which may hold an environment of your own machine.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv UV_PYTHON_DOWNLOADS=never PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
WORKDIR /repo

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-cache

ENV PATH=/opt/venv/bin:$PATH
# Playwright's own Node.js needs libatomic1 before it can install anything.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && playwright install --with-deps --only-shell chromium \
    && rm -rf /var/lib/apt/lists/*

# Containers run as your own user, who has no home here. Python and pytest leave no caches behind.
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTEST_ADDOPTS="-p no:cacheprovider"
