.PHONY: ci

ci:
	uv sync --locked --python "$$(command -v python3)"
	uv run --locked ruff check
	uv run --locked ruff format --check
	uv run --locked mypy
	uv run --locked python -m unittest discover -s tests -v
