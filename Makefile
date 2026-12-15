.PHONY: ci lint test fmt

ci:
	uv sync --locked
	$(MAKE) lint test

lint:
	uv run --locked ruff check
	uv run --locked ruff format --check
	uv run --locked mypy

test:
	uv run --locked python -m unittest discover -s tests -v

fmt:
	uv run --locked ruff format .
