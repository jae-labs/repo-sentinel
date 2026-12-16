.DEFAULT_GOAL := help

.PHONY: help ci lint test fmt

help: ## Show available targets.
	@awk 'BEGIN {FS = ":.*##[[:space:]]*"} /^[a-zA-Z0-9_-]+:.*##/ {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

ci: ## Sync locked environment, lint, and test.
	uv sync --locked
	$(MAKE) lint test

lint: ## Run Ruff lint, format check, and mypy.
	uv run --locked ruff check
	uv run --locked ruff format --check
	uv run --locked mypy

test: ## Run unit tests.
	uv run --locked python -m unittest discover -s tests -v

fmt: ## Format code with Ruff.
	uv run --locked ruff format .
