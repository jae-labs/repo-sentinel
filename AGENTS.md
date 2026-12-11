# AGENTS.md

## Overview

- Python 3.14 security scanning orchestrator (`sentinel/`) that scans public GitHub repositories and container images using Trivy, OSV-Scanner, Semgrep, Bandit, and Hadolint via GitHub Actions.
- Scan targets live in `inventories/` (Home Assistant and CI tools); unit tests live in `tests/`; workflows live in `.github/workflows/`.

## Commands

- `python3 -m pip install --group dev` — install development dependencies
- `ruff check && ruff format --check` — lint and format check
- `mypy` — type-check `sentinel/`
- `python3 -m unittest discover -s tests -v` — run unit tests
- `GITHUB_OUTPUT=/dev/null python3 -m sentinel inventory inventories/ci-tools.json` — validate an inventory locally
- `lefthook run pre-commit` — run configured pre-commit checks (`lefthook.yml`)

## Constraints

- Target Python 3.14 and keep `pyproject.toml` dependency groups and Ruff/mypy settings intact.
- Inventory targets require `repo` (`owner/repository`) and `version`; pin `source_commit` to a full SHA when no matching tag exists.
- Keep missing/invalid required scan reports failing the run after the combined summary is written.
- Validate `.github/workflows/*.yml` changes with `actionlint` before finishing.
- All code changes must go through a pull request with passing CI checks; merge only after CI passes.
- Every time code changes, scan and update affected docs and CI workflows in the same change.
- Keep tests aligned with behavior changes. Add tests for new behavior, update tests when behavior changes, and remove tests for deleted behavior while keeping coverage for behavior that remains. Use synthetic fixtures, assert observable outcomes, and run the relevant tests before submitting changes.

## Engineering Principles & Org Standards

This repository follows the shared `jae-labs` engineering principles and baseline standards:

- **Principles**:
  - **Reusability**: Centralize shared CI/CD, security, auditing, and telemetry in `jae-labs/.github` (`@main`); keep consumer workflows thin and declarative.
  - **Predictability**: Pin toolchains, lockfiles, and third-party action commit SHAs; fail closed on missing checks or ambiguous inputs.
  - **Consistency**: Keep `README.md` structure (title, badges, overview, quick start, contributing, agent notes, license), `Makefile` (`make ci`), `lefthook.yml`, `.gitignore`, `CODEOWNERS` (`* @jae-labs/maintainers`), `.markdownlint-cli2.yaml`, and daily grouped `.github/dependabot.yml` aligned across `jae-labs`.
  - **Idempotency**: Scripts, hooks, builds, and CI steps must produce the same result on re-run without side effects.
  - **Correctness**: All changes go through pull requests with passing `CI Gate` (`ci-gate-results@main`) and strict branch protection; never bypass checks.
  - **Simplicity**: Avoid unnecessary abstractions, dead code, comments in workflow YAML files, and standalone `docs/` folders outside complex multi-service projects (`jobpulse`).
- **Central `.github` CI/CD**: `jae-labs/.github` hosts org-wide community health files (`profile/`, `CODEOWNERS`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`) and shared `reusable-{ci,cd,ops}-*.yml` / `repo-*.yml` workflows. Consumer repos keep the 5 canonical callers (`ci.yml`, `ci-telemetry.yml`, `dependabot-auto-merge.yml`, `license-report.yml`, `security-advisory.yml`) with `permissions: {}`, `pull_request.types: [opened, synchronize, reopened, ready_for_review]` (no `edited`), `concurrency.cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, path-filtered change detection, and zero comments in workflow YAML files.
- **Repo Basics**:
  - Run `lefthook install` to enable local pre-commit checks (`markdownlint-cli2`, `actionlint`, `gitleaks`, plus ecosystem linters).
  - Keep `.gitignore` tailored to the repo's stack (build artifacts, caches, OS/IDE files, `.env*` with `!.env.example`, AI tooling state).
  - Never commit secrets; use Doppler or GitHub Secrets for runtime credentials.
  - Squash-merge PRs (branches auto-delete on merge) and keep `AGENTS.md`, `README.md`, and `Makefile` in sync when structure or commands change.
