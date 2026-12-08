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

1. Add targets to [`inventories/generic.json`](inventories/generic.json). The inventory is initially empty; see [`inventories/homeassistant.json`](inventories/homeassistant.json) for existing targets.
2. Commit and push the inventory changes to the branch you intend to scan.
3. In GitHub Actions, run [Generic repository scan](https://github.com/jae-labs/repo-sentinel/actions/workflows/generic.yml) on that branch.
4. Open the workflow run's summary and artifacts for the results.

The [Home Assistant dependencies](https://github.com/jae-labs/repo-sentinel/actions/workflows/homeassistant.yml) scan uses [`inventories/homeassistant.json`](inventories/homeassistant.json). It runs daily, on pushes to `main`, and on demand.


The [GitHub Actions dependencies](.github/workflows/github-actions.yml) and [Terraform provider dependencies](.github/workflows/terraform-providers.yml) workflows scan separate inventories on demand. The action inventory is a snapshot of repository references observed in the default-branch workflows and composite actions of the accessible jae-labs and luiz1361 repositories on 2026-12-08. It pins a single observed revision per source repository, so it does not cover every revision when a repository is used at multiple revisions. Review and update it when workflow dependencies change. The provider inventory records the locked versions in jae-labs/terraform; example Terraform files without a lock are excluded. Both inventories scan source repositories, not published action bundles or provider binaries.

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

Validate an inventory locally by supplying the output file expected by the GitHub Actions CLI:

```sh
GITHUB_OUTPUT=/dev/null uv run --locked python -m sentinel inventory inventories/generic.json
```

CI also validates workflows with actionlint. Honeycomb build events are optional and do not block CI.

## Project Structure

```text
sentinel/                            scanner orchestration, reports, and aggregation
inventories/                         scan target inventories
tests/                               unit tests
.github/workflows/ci.yml             quality checks
.github/workflows/generic.yml        on-demand generic repository scan
.github/workflows/homeassistant.yml  Home Assistant dependency scan
.github/workflows/reusable-scan.yml  reusable scanning workflow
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
