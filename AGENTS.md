# AGENTS.md

## Overview

- Python 3.14 security scanning orchestrator (`sentinel/`) that scans public GitHub repositories and container images using Trivy, OSV-Scanner, Semgrep, Bandit, and Hadolint via GitHub Actions.
- Scan targets live in `inventories/` (Home Assistant, GitHub Actions, and Terraform providers); unit tests live in `tests/`; workflows live in `.github/workflows/`.

## Commands

- `python3 -m pip install --group dev` — install development dependencies
- `ruff check && ruff format --check` — lint and format check
- `mypy` — type-check `sentinel/`
- `python3 -m unittest discover -s tests -v` — run unit tests
- `GITHUB_OUTPUT=/dev/null python3 -m sentinel inventory inventories/github-actions.json` — validate an inventory locally
- `lefthook run pre-commit` — run configured pre-commit checks (`lefthook.yml`)

## Constraints

- Target Python 3.14 and keep `pyproject.toml` dependency groups and Ruff/mypy settings intact.
- Inventory targets require `repo` (`owner/repository`) and `version`; pin `source_commit` to a full SHA when no matching tag exists.
- Keep missing/invalid required scan reports failing the run after the combined summary is written.
- Validate `.github/workflows/*.yml` changes with `actionlint` before finishing.
- All code changes must go through a pull request with passing CI checks; merge only after CI passes.
- Every time code changes, scan and update affected docs, tests, and CI workflows in the same change.
