# Repo Sentinel

<p align="center">
<a href="https://github.com/jae-labs/repo-sentinel/actions/workflows/ci.yml"><img src="https://github.com/jae-labs/repo-sentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/jae-labs/repo-sentinel" alt="License"></a>
<a href="https://github.com/jae-labs/repo-sentinel/issues"><img src="https://img.shields.io/github/issues/jae-labs/repo-sentinel" alt="GitHub issues"></a>
<a href="https://github.com/jae-labs/repo-sentinel/stargazers"><img src="https://img.shields.io/github/stars/jae-labs/repo-sentinel" alt="GitHub stars"></a>
<a href="https://github.com/jae-labs/repo-sentinel/network"><img src="https://img.shields.io/github/forks/jae-labs/repo-sentinel" alt="GitHub forks"></a>
<a href="https://buymeacoffee.com/luiz1361"><img src="https://img.shields.io/badge/Buy%20Me%20A%20Coffee-donate-orange.svg?logo=buymeacoffee" alt="Buy Me A Coffee"></a>
</p>

Repo Sentinel scans public GitHub repositories and container images for dependency vulnerabilities, insecure configuration, and source-code issues. It uses Trivy, OSV-Scanner, Semgrep, Bandit, and Hadolint.

## Stack

- **Runtime:** Python
- **Scanners:** Trivy, OSV-Scanner, Semgrep, Bandit, Hadolint

## Quick Start

1. Choose an inventory in `inventories/`: Home Assistant or CI tools.
2. In GitHub Actions, run the matching workflow on the branch you intend to scan.
3. Open the workflow run's summary and artifacts for the results.

| Scan | Inventory | Triggers |
| --- | --- | --- |
| [Home Assistant dependencies](.github/workflows/homeassistant.yml) | [Home Assistant](inventories/homeassistant.json) | Manual |
| [CI tools](.github/workflows/ci-tools.yml) | [CI tools](inventories/ci-tools.json) | Manual |

The CI tools inventory tracks selected tools installed directly in shared workflows. It is a snapshot and needs updating when tool versions change. It scans source repositories, not published binaries; the scanner currently permits one revision per repository, so it does not cover every version when the same tool is installed at multiple versions.

## Inventory

Inventories are JSON arrays. Targets require `repo` (`owner/repository`) and `version` (a tag or commit).

- `source_commit` pins a full commit SHA when the component version has no matching repository tag.
- `image` and `platform` select a published container image and architecture.
- `osv_resolve: false` skips transitive resolution for that target.
- `skip_dirs` lists relative paths or globs (such as test fixtures) to exclude from source scanning.

Unresolved versions fall back to the default branch. An unavailable `source_commit` fails the source checkout.

## Results

Each run publishes one summary with CISA KEV matches, high-EPSS vulnerabilities, grouped critical and high findings, and coverage gaps. Per-target Markdown, JSON, and SARIF artifacts and the combined Markdown report are retained for 7 days.

Missing or invalid required reports fail the run after the combined summary is written. Semgrep artifacts record the registry ruleset digest.

## Project Structure

```text
sentinel/                            scanner orchestration, reports, and aggregation
inventories/                         scan target inventories
tests/                               unit tests
.github/workflows/ci.yml             quality checks
.github/workflows/ci-tools.yml       daily CI tools scan
.github/workflows/homeassistant.yml  daily Home Assistant dependency scan
pyproject.toml                       Python dependencies and tool configuration
```

## Local checks

Run `make ci` to sync the locked Python environment, run Ruff and mypy, and execute offline tests. Use `make lint`, `make test` or `make fmt` for individual tasks.

## Contributing

See [CONTRIBUTING.md](https://github.com/jae-labs/repo-sentinel?tab=contributing-ov-file).

## Agent Notes

See [AGENTS.md](AGENTS.md).

## License

See [LICENSE](LICENSE).

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=jae-labs/repo-sentinel&type=date&legend=top-left)](https://www.star-history.com/#jae-labs/repo-sentinel&type=date&legend=top-left)

## Report compatibility

Evaluators can keep reading `combined-report/combined-report.md`. The separate
`sentinel-coverage` artifact contains schema v1 `manifest.json` and
`combined-report.json` with the same manifest, grouped severity counts and
per-target coverage. Findings remain in the existing reports. Use the run ID,
attempt and Markdown SHA-256 to match the files. Run identifiers are strings
and can be null outside Actions.

Coverage is `empty` for zero targets, `incomplete` for missing required evidence,
`degraded` for other reported gaps and `complete` otherwise. The gap count includes
incomplete targets. Coverage reflects the existing Markdown checks only.
Use Actions for the final workflow conclusion. Missing metadata means unknown
coverage, including runs produced by older versions. Never infer resolution
from missing evidence.
