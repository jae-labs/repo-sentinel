# Repo Sentinel

[![Test scanner](https://github.com/jae-labs/repo-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jae-labs/repo-sentinel/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/jae-labs/repo-sentinel)](LICENSE)
[![GitHub issues](https://img.shields.io/github/issues/jae-labs/repo-sentinel)](https://github.com/jae-labs/repo-sentinel/issues)

Repo Sentinel scans public GitHub repositories and container images for dependency vulnerabilities, insecure configuration, and source-code issues. It uses Trivy, OSV-Scanner, Semgrep, Bandit, and Hadolint.

## Quick Start

1. Add targets to [`inventories/generic.json`](inventories/generic.json). The inventory is initially empty; see [`inventories/homeassistant.json`](inventories/homeassistant.json) for existing targets.
2. Commit and push the inventory changes to the branch you intend to scan.
3. In GitHub Actions, run [Generic repository scan](https://github.com/jae-labs/repo-sentinel/actions/workflows/generic.yml) on that branch.
4. Open the workflow run's summary and artifacts for the results.

The [Home Assistant dependencies](https://github.com/jae-labs/repo-sentinel/actions/workflows/homeassistant.yml) scan uses [`inventories/homeassistant.json`](inventories/homeassistant.json). It runs daily, on pushes to `main`, and on demand.

## Inventory

Inventories are JSON arrays. Targets require `repo` (`owner/repository`) and `version` (a tag or commit).

- `source_commit` pins a full commit SHA when the component version has no matching repository tag.
- `image` and `platform` select a published container image and architecture.
- `osv_resolve: false` skips transitive resolution for that target.

Unresolved versions fall back to the default branch. An unavailable `source_commit` fails the source checkout.

## Results

Each run publishes one summary with CISA KEV matches, grouped critical and high findings, and coverage gaps. Per-target Markdown, JSON, and SARIF artifacts and the combined Markdown report are retained for 30 days.

Missing or invalid required reports fail the run after the combined summary is written. Semgrep artifacts record the registry ruleset digest.

## Local Development

Use Python 3.14 and install the development dependencies:

```sh
python3 -m pip install --group dev
```

Run the local checks:

```sh
ruff check
ruff format --check
mypy
python3 -m unittest discover -s tests -v
```

Validate an inventory locally by supplying the output file expected by the GitHub Actions CLI:

```sh
GITHUB_OUTPUT=/dev/null python3 -m sentinel inventory inventories/generic.json
```

CI also validates workflows with actionlint. Honeycomb build events are optional and do not block CI.

## Contributing

Open an issue or pull request on GitHub, and run the local checks above for changes.

## License

Licensed under the [MIT License](LICENSE).
