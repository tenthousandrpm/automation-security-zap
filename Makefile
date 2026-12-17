.DEFAULT_GOAL := help
# The steps of `make scan` depend on each other, so they never run in parallel.
.NOTPARALLEL:

BACKEND_PORT ?= 8003
FRONTEND_PORT ?= 3003
export BACKEND_PORT FRONTEND_PORT
# The file in which the Frontend lists its routes.
ROUTES := frontend/src/shared/router.ts

.PHONY: help setup up down data scan report test lint format

help: ## Show the available commands
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-7s %s\n", $$1, $$2}'

setup: ## Fetch both applications and install dependencies
	git submodule update --init backend frontend
	uv sync

up: ## Start both applications and wait until they are ready
	docker compose up --build --detach --wait

down: ## Stop both applications and delete their data
	docker compose --profile zap down --volumes --remove-orphans

# Other tools may have changed the data since the last scan, so each scan starts from nothing.
data: down up
	uv run python -m framework.test_data

# ZAP runs as its own user, so anyone may write to the results. Old ones are deleted first, so that
# a failed scan can't be judged by them. ZAP fails if one of the plan's own requests does. The reach
# check then still runs, because it explains a failed login better.
scan: data ## Run the quick scan on fresh test data, and judge its Alerts
	rm -rf results && mkdir -m 777 results
	docker compose run --rm zap || { uv run python -m framework.reach results/traffic.har $(ROUTES); exit 1; }
	uv run python -m framework.reach results/traffic.har $(ROUTES)
	uv run python -m framework.gate results/report.json results/traffic.har $(ROUTES) known-alerts.yaml

report: ## Open ZAP's report of the last scan
	uv run python -m webbrowser "file://$(CURDIR)/results/report.html"

test: ## Run the fast tests, which need neither Docker nor ZAP
	uv run pytest

lint: ## Check lint rules, formatting and types
	uv run ruff check
	uv run ruff format --check
	uv run mypy

format: ## Fix lint problems and format the code
	uv run ruff check --fix
	uv run ruff format
