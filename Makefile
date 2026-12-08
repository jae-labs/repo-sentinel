.PHONY: ci

ci:
	python3 -m pip install --group dev
	ruff check && ruff format --check
	mypy
	pytest
