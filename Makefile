# Short commands for running silver scan. Run make help to list them.

COMPOSE := $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo "docker-compose")
PYTHON  ?= $(shell command -v python3)
s ?=

.DEFAULT_GOAL := help
.PHONY: help setup check up up-tools up-re down status logs errors restart rebuild misp-key mongo-app-user test lint security purge backup restore docker-clean

help: ## Show this list
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-15s %s\n", $$1, $$2}'

setup: ## Create .env and generate local secrets (never overwrites real values)
	@./scripts/setup.sh init

check: ## Report missing or placeholder settings without printing secrets
	@./scripts/setup.sh check

up: check ## Start the core stack (api, worker, intel, misp, databases)
	$(COMPOSE) --profile intel up -d --build
	@echo "Dashboard http://127.0.0.1:8000  Living Intel http://127.0.0.1:8080  MISP https://127.0.0.1:8443"

up-tools: ## Start the scanner tools one by one, a failing tool does not stop the rest
	@for svc in $$($(COMPOSE) --profile tools config --services); do \
	  $(COMPOSE) --profile tools up -d "$$svc" || echo "SKIPPED $$svc (failed to start)"; \
	done

up-re: ## Start the reverse engineering profile (ghidra)
	$(COMPOSE) --profile re up -d --build

down: ## Stop everything, data volumes are kept
	$(COMPOSE) --profile intel --profile tools --profile re down

status: ## Show running services
	$(COMPOSE) --profile intel --profile tools --profile re ps

logs: ## Last 100 lines, add f=1 to follow, for example make logs s=api f=1
	$(COMPOSE) --profile intel --profile tools --profile re logs --tail=100 $(if $(f),-f) $(s)

errors: ## Only WARNING and ERROR lines of the last 10 minutes, optional s=<service>
	@$(COMPOSE) --profile intel --profile tools --profile re logs --since 10m --no-color $(s) 2>&1 | grep -aE 'WARN|ERROR|CRITICAL|Traceback|Exception|FATAL' || echo "No warnings or errors in the last 10 minutes"

restart: ## Recreate a service so new env values apply, for example make restart s=api
	@test -n "$(s)" || { echo "Usage make restart s=<service>"; exit 2; }
	$(COMPOSE) --profile intel up -d --force-recreate $(s)

rebuild: ## Rebuild images without cache and recreate, optional s=<service>
	$(COMPOSE) --profile intel build --no-cache $(s)
	$(COMPOSE) --profile intel up -d --force-recreate $(s)

misp-key: ## Generate a MISP admin API key and store it in .env
	@./scripts/setup.sh misp-key

mongo-app-user: ## Create the least privilege MongoDB user in the running mongo and store it in .env
	@./scripts/setup.sh mongo-app-user

test: ## Run the tests that need no Docker
	"$(PYTHON)" -m pytest living_intel app -q

lint: ## Run ruff for real errors only
	ruff check app living_intel scripts --select E9,F63,F7,F82

security: ## Run bandit and pip-audit when installed, then the secret and privacy check
	@if command -v bandit >/dev/null 2>&1; then bandit -q -r app living_intel scripts -x '*/test_*.py,*/conftest.py' || true; else echo "bandit not installed, run pip install bandit"; fi
	@if command -v pip-audit >/dev/null 2>&1; then for f in requirements.txt requirements-demo.txt requirements-dev.txt living_intel/requirements.txt; do pip-audit -r "$$f" || true; done; else echo "pip-audit not installed, run pip install pip-audit"; fi
	@./scripts/setup.sh check

purge: ## Run the retention purge now (expired uploads, artifacts, scans, audit entries)
	$(COMPOSE) --profile intel exec -T worker python -c "from app.tasks import run_retention; print(run_retention())"

backup: ## Back up scan results and threat intel data to backups/, keeping the newest 7
	@./scripts/backup.sh backup

restore: ## Restore a backup, for example make restore d=backups/20261204T030000Z
	@./scripts/backup.sh restore "$(d)"

docker-clean: ## Free disk space Docker no longer needs, never touches data volumes
	@./scripts/docker-clean.sh
