"""Offline CLI checks for report and artifact failure handling."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from sentinel.__main__ import main
from sentinel.scanner import Target


class CliArtifactBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def cli(self, *args, **env):
        return subprocess.run(
            [sys.executable, '-m', 'sentinel', *args],
            cwd=self.root,
            env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]), **env),
            text=True,
            capture_output=True,
            check=False,
        )

    def write_json(self, filename, data):
        (self.root / filename).write_text(json.dumps(data), encoding='utf-8')

    def test_inventory_exports_nonempty_scan_matrix(self):
        pin = 'A' * 40
        self.write_json(
            'inventory.json',
            [
                {'repo': 'example/one', 'version': 'v1'},
                {
                    'repo': 'example/two',
                    'version': 'v2',
                    'source_commit': pin,
                    'image': 'ghcr.io/example/two@sha256:' + 'b' * 64,
                    'platform': 'linux/arm64',
                    'osv_resolve': False,
                },
            ],
        )
        output = self.root / 'github-output'
        result = self.cli('inventory', 'inventory.json', GITHUB_OUTPUT=str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        entries = dict(line.split('=', 1) for line in output.read_text().splitlines())
        self.assertEqual(entries['has_targets'], 'true')
        targets = json.loads(entries['targets'])
        self.assertEqual(len(targets), 2)
        self.assertEqual((targets[0]['repo'], targets[0]['version']), ('example/one', 'v1'))
        self.assertIs(targets[0]['osv_resolve'], True)
        self.assertEqual((targets[1]['repo'], targets[1]['version']), ('example/two', 'v2'))
        self.assertIs(targets[1]['osv_resolve'], False)
        self.assertEqual(targets[1]['source_commit'], pin.lower())
        self.assertEqual(targets[1]['image'], 'ghcr.io/example/two@sha256:' + 'b' * 64)
        self.assertEqual(targets[1]['platform'], 'linux/arm64')

    def test_summary_surfaces_partial_scanner_and_image_diagnostics(self):
        self.write_json('results.json', {'SchemaVersion': 2, 'Results': []})
        self.write_json('image-results.json', {'SchemaVersion': 2, 'Results': []})
        self.write_json('semgrep.json', {'scanner': 'semgrep', 'errors': 2, 'findings': []})
        self.write_json(
            'specialized.json',
            {
                'scanner': 'specialized',
                'findings': [],
                'coverage': [
                    {'scanner': 'OSV-Scanner', 'status': 'partial', 'detail': 'No lockfile'},
                    {'scanner': 'Bandit', 'status': 'completed', 'detail': 'Checked'},
                    {'scanner': 'Hadolint', 'status': 'not applicable', 'detail': 'No Dockerfile'},
                ],
            },
        )
        (self.root / 'scan.log').write_text('ERROR synthetic scan failure\n', encoding='utf-8')
        result = self.cli(
            'summary',
            TARGET_REPO='example/project',
            TARGET_VERSION='v1',
            CLONE_OUTCOME='success',
            SCAN_OUTCOME='success',
            SEMGREP_OUTCOME='success',
            SPECIALIZED_OUTCOME='success',
            IMAGE_OUTCOME='success',
            IMAGE_REF='example/image:v1',
            IMAGE_PLATFORM='',
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Trivy reported scan errors', result.stdout)
        markdown = (self.root / 'scan-report.md').read_text(encoding='utf-8')
        self.assertIn('Semgrep reported scan errors, OSV-Scanner partial', markdown)
        self.assertIn('runner default platform', markdown)
        self.assertIn('Image scan diagnostics are incomplete', markdown)

    def test_summary_distinguishes_unavailable_reports_from_clean_scan(self):
        result = self.cli(
            'summary',
            TARGET_REPO='example/project',
            TARGET_VERSION='v1',
            CLONE_OUTCOME='failed',
            SCAN_OUTCOME='failed',
            SEMGREP_OUTCOME='failed',
            SPECIALIZED_OUTCOME='failed',
            IMAGE_OUTCOME='skipped',
            IMAGE_REF='',
            IMAGE_PLATFORM='',
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Scan did not complete successfully', result.stdout)
        markdown = (self.root / 'scan-report.md').read_text(encoding='utf-8')
        self.assertIn('Semgrep report unavailable, Specialized report unavailable', markdown)
        self.assertIn('Not scanned: no image configured', markdown)

    def test_sarif_cli_writes_only_valid_sanitized_artifacts(self):
        self.write_json('input.json', {'version': '2.1.0', 'runs': [{'results': [{'ruleId': 'example.rule'}]}]})
        result = self.cli('sanitize-sarif', 'input.json', 'output.json')
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads((self.root / 'output.json').read_text(encoding='utf-8'))
        self.assertEqual(report['runs'][0]['results'][0]['ruleId'], 'example.rule')
        self.write_json('input.json', {'version': '2.0'})
        result = self.cli('sanitize-sarif', 'input.json', 'invalid-output.json')
        self.assertEqual(result.returncode, 1)
        self.assertIn('Error: Invalid SARIF', result.stderr)
        self.assertFalse((self.root / 'invalid-output.json').exists())

    def test_clone_records_fallback_and_source_warnings(self):
        revision = {'matched_version': False, 'source_warnings': ['Unexpanded local fixture']}
        stdout = StringIO()
        with (
            chdir(self.root),
            patch.dict(os.environ, {'TARGET_REPO': 'example/project', 'TARGET_VERSION': 'v1', 'SOURCE_COMMIT': ''}),
            patch.object(sys, 'argv', ['sentinel', 'clone']),
            patch('sentinel.__main__.clone_target', return_value=revision) as clone,
            redirect_stdout(stdout),
        ):
            self.assertEqual(main(), 0)
        clone.assert_called_once_with(Target('example/project', 'v1'), Path('target'))
        self.assertEqual(json.loads((self.root / 'revision.json').read_text(encoding='utf-8')), revision)
        self.assertIn('Source coverage warning', stdout.getvalue())
        self.assertIn('Scanning the default branch', stdout.getvalue())
