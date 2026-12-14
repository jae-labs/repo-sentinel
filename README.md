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

- Python and CVSS
- Trivy, OSV-Scanner, Semgrep, Bandit, and Hadolint
- unittest, Ruff, and mypy
- GitHub Actions

## Quick Start

1. Choose an inventory in `inventories/`: Home Assistant or CI tools.
2. In GitHub Actions, run the matching workflow on the branch you intend to scan.
3. Open the workflow run's summary and artifacts for the results.

| Scan | Inventory | Dot schedule (UTC) | Other triggers |
| --- | --- | --- | --- |
| [Home Assistant dependencies](.github/workflows/homeassistant.yml) | [Home Assistant](inventories/homeassistant.json) | Daily at 09:00 | Push to `main`, manual |
| [CI tools](.github/workflows/ci-tools.yml) | [CI tools](inventories/ci-tools.json) | Daily at 09:00 | Manual |

Both scans can be dispatched on `main` by the [Dot dispatcher](.github/workflows/dot-scan-dispatch.yml). It uses the repository's short-lived GitHub token only to start these two workflows; each scan run's title includes the dispatcher run ID. The Dot starts the launcher daily at 09:00 UTC after the 08:00 UTC inventory sync. The 10:00 UTC health report checks both correlated runs. Neither scan uses a GitHub cron; manual dispatch and Home Assistant's push trigger remain available.

The CI tools inventory tracks selected tools installed directly in shared workflows. It is a snapshot and needs updating when tool versions change. It scans source repositories, not published binaries; the scanner currently permits one revision per repository, so it does not cover every version when the same tool is installed at multiple versions.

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

Use the Python version in [`.python-version`](.python-version). Use uv to install from the committed `uv.lock`. Requirements and development dependencies are in
[`pyproject.toml`](pyproject.toml):

```sh
uv sync --locked --group dev
```

Run the local checks:

```sh
uv run --locked ruff check
uv run --locked ruff format --check
uv run --locked mypy
uv run --locked python -m unittest discover -s tests -v
```

Validate both inventories locally by supplying the output file expected by the GitHub Actions CLI:

```sh
for inventory in inventories/*.json; do
  GITHUB_OUTPUT=/dev/null uv run --locked python -m sentinel inventory "$inventory"
done
```

CI also validates workflows with actionlint. Honeycomb build events are optional and do not block CI.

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

## Contributing

See [CONTRIBUTING.md](https://github.com/jae-labs/repo-sentinel?tab=contributing-ov-file).

## Agent Notes

See [AGENTS.md](AGENTS.md).

## License

See [LICENSE](LICENSE).

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=jae-labs/repo-sentinel&type=date&legend=top-left)](https://www.star-history.com/#jae-labs/repo-sentinel&type=date&legend=top-left)
