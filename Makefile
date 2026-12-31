.DEFAULT_GOAL := help
# The steps of a scan depend on each other, so they never run in parallel.
.NOTPARALLEL:

BACKEND_PORT ?= 8003
FRONTEND_PORT ?= 3003
ZAP_PORT ?= 8093
export BACKEND_PORT FRONTEND_PORT ZAP_PORT
# Containers that write results run as you, so that the results are yours.
export RUN_AS := $(shell id -u):$(shell id -g)
# The file in which the Frontend lists its routes.
ROUTES := frontend/src/shared/router.ts

# The Python tools and the security tests run in containers. With USE_UV=1 they run on this machine
# instead, which needs uv and `make setup`.
ifdef USE_UV
# Where the test data is created. The security tests find the Backend through ZAP instead.
export BACKEND_ADDRESS := http://localhost:$(BACKEND_PORT)
export ZAP_ADDRESS := http://localhost:$(ZAP_PORT)
TOOLS := uv run
TESTS := uv run
else
TOOLS := docker compose run --rm tools
TESTS := docker compose run --rm security-tests
endif

.PHONY: help setup tools up down data quick-scan scan security test report test-fast lint format

help: ## Show the available commands
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

setup: ## Prepare for development with uv: install dependencies and a browser
	uv sync
	uv run playwright install --only-shell chromium

# Fetches an application only if it is missing, and never touches one that is there. One of its own
# files shows that, because Git creates others before a fetch has finished.
backend/manage.py $(ROUTES):
	git submodule update --init $(firstword $(subst /, ,$@))

tools:
ifndef USE_UV
	docker compose build tools
endif

up: backend/manage.py $(ROUTES) ## Start both applications and wait until they are ready
	docker compose up --build --detach --wait

down: ## Stop both applications and delete their data
	docker compose --profile zap down --volumes --remove-orphans

# Other tools may have changed the data since the last scan, so each scan starts from nothing.
data: down up tools ## Start both applications again with only the test data
	$(TOOLS) python -m framework.test_data

# Runs a plan of `zap/` and checks that ZAP was logged in: $(call run-plan,<plan>,<routes if no attack>).
# ZAP fails if one of the plan's own requests does. The reach check then still runs, because it
# explains a failed login better.
define run-plan
	mkdir -p results/$(1)
	PLAN=$(1) docker compose run --rm zap || { $(TOOLS) python -m framework.reach results/$(1)/traffic.har $(2); exit 1; }
	$(TOOLS) python -m framework.reach results/$(1)/traffic.har $(2)
endef
GATE := $(TOOLS) python -m framework.gate results/quick-scan/report.json results/quick-scan/traffic.har $(ROUTES) known-alerts.yaml

# Old results are deleted first, so that a failed scan can't be judged by them.
quick-scan: data ## Observe both applications without attacking, and judge ZAP's Alerts
	rm -rf results/quick-scan
	$(call run-plan,quick-scan,$(ROUTES))
	$(GATE)

# The quick scan comes first, because most Known Alerts need no attack and only it reports them.
scan: data ## Observe and attack both applications, and judge ZAP's Alerts (about 7 minutes)
	rm -rf results/quick-scan results/full-scan
	$(call run-plan,quick-scan,$(ROUTES))
	$(call run-plan,full-scan)
	$(GATE) --attack-report results/full-scan/report.json

# What a failed browser test leaves behind. A trace replays the test, step by step.
EVIDENCE := --screenshot only-on-failure --tracing retain-on-failure --output results/security-tests/browser

# The gate also judges the Alerts of a run whose tests failed, so that one run shows everything.
security: down up tools ## Run the security tests through ZAP, and judge its Alerts
	rm -rf results/security-tests && mkdir -p results/security-tests
	docker compose up --detach --wait zap-proxy
	status=0; \
	$(TESTS) pytest security $(EVIDENCE) || status=1; \
	touch results/security-tests/finished; \
	test "$$(docker wait $$(docker compose ps --all --quiet zap-proxy))" = 0 || { docker compose logs zap-proxy; status=1; }; \
	$(TOOLS) python -m framework.gate results/security-tests/report.json results/security-tests/traffic.har $(ROUTES) known-alerts.yaml || status=1; \
	exit $$status

# The security tests also run after a failed scan, so that one run shows everything. Each part deletes
# the data of the one before, so they are separate runs of make.
test: ## Run everything: the quick scan and then the security tests (about 4 minutes)
	@failed=; \
	$(MAKE) quick-scan || failed="$$failed quick-scan"; \
	$(MAKE) security || failed="$$failed security"; \
	test -z "$$failed" || { echo "Failed:$$failed" >&2; exit 1; }

report: ## Open ZAP's report of the last scan, attack or security tests
	@report="$(CURDIR)/$$(ls -t results/*/report.html | head -1)"; \
	xdg-open "$$report" 2>/dev/null || open "$$report" 2>/dev/null || echo "Open $$report in a browser."

test-fast: ## Run the fast tests, which need neither Docker nor ZAP
	uv run pytest

lint: ## Check lint rules, formatting and types
	uv run ruff check
	uv run ruff format --check
	uv run mypy

format: ## Fix lint problems and format the code
	uv run ruff check --fix
	uv run ruff format
