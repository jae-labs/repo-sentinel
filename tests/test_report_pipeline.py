import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class TestReportPipeline(unittest.TestCase):
    def test_reports_are_combined_without_secret_values(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / 'target'
            target.mkdir()
            bins = root / 'bin'
            bins.mkdir()
            (target / 'code.py').write_text('eval(input())\n')
            (target / 'Dockerfile').write_text('FROM ubuntu:latest\n')
            (target / 'requirements.txt').write_text('example==1\n')
            fake = {
                'osv-scanner': {
                    'results': [
                        {
                            'source': {'path': 'requirements.txt'},
                            'packages': [
                                {
                                    'package': {'name': 'example', 'version': '1'},
                                    'vulnerabilities': [{'id': 'CVE-2026-1000', 'summary': 'Example advisory'}],
                                }
                            ],
                        }
                    ]
                },
                'bandit': {
                    'results': [
                        {
                            'test_id': 'B307',
                            'test_name': 'blacklist',
                            'filename': 'code.py',
                            'line_number': 1,
                            'issue_severity': 'HIGH',
                        },
                        {
                            'test_id': 'B101',
                            'filename': 'tests/test_code.py',
                            'line_number': 2,
                            'issue_severity': 'LOW',
                        },
                    ],
                    'errors': [],
                },
                'hadolint': [{'code': 'DL3007', 'line': 1, 'level': 'warning'}],
            }
            for name, data in fake.items():
                executable = bins / name
                check_args = 'import sys\nassert "--no-resolve" in sys.argv\n' if name == 'osv-scanner' else ''
                executable.write_text(
                    '#!/usr/bin/env python3\n' + check_args + 'print(' + repr(json.dumps(data)) + ')\n'
                )
                executable.chmod(0o755)
            env = dict(
                os.environ,
                PYTHONPATH=str(source),
                PATH=str(bins) + os.pathsep + os.environ['PATH'],
                PYTHONDONTWRITEBYTECODE='1',
            )

            def cli(*args, extra=None, check=True):
                return subprocess.run(
                    [sys.executable, '-m', 'sentinel', *map(str, args)],
                    cwd=root,
                    env=dict(env, **(extra or {})),
                    text=True,
                    capture_output=True,
                    check=check,
                )

            cli('specialized', target, extra={'OSV_RESOLVE': 'false'})
            self.assertEqual(len(json.loads((root / 'specialized.json').read_text())['findings']), 4)
            raw = root / 'semgrep-raw.json'
            raw.write_text(
                json.dumps(
                    {
                        'results': [
                            {
                                'check_id': 'python.security.example',
                                'path': 'code.py',
                                'start': {'line': 1},
                                'extra': {'severity': 'ERROR', 'message': 'redaction-sentinel'},
                            }
                        ],
                        'errors': [],
                        'paths': {'scanned': ['code.py']},
                    }
                )
            )
            cli('normalize', 'semgrep', raw, root / 'semgrep.json')
            self.assertNotIn('redaction-sentinel', (root / 'semgrep.json').read_text())
            (root / 'revision.json').write_text(
                json.dumps(
                    {
                        'repository': 'a/b',
                        'requested_version': 'v1',
                        'commit': 'abcdef',
                        'matched_version': True,
                        'source_warnings': [],
                    }
                )
            )
            (root / 'results.json').write_text(
                json.dumps(
                    {
                        'SchemaVersion': 2,
                        'Results': [
                            {
                                'Target': 'requirements.txt',
                                'Vulnerabilities': [
                                    {
                                        'VulnerabilityID': 'CVE-2026-1000',
                                        'Severity': 'HIGH',
                                        'PkgName': 'example',
                                        'InstalledVersion': '1',
                                    }
                                ],
                            }
                        ],
                    }
                )
            )
            (root / 'scan.log').write_text('INFO Number of language-specific files num=1\n')
            summary = root / 'summary.md'
            status = {
                'TARGET_REPO': 'a/b',
                'TARGET_VERSION': 'v1',
                'SCAN_OUTCOME': 'success',
                'CLONE_OUTCOME': 'success',
                'SEMGREP_OUTCOME': 'success',
                'SPECIALIZED_OUTCOME': 'success',
                'IMAGE_OUTCOME': 'skipped',
                'IMAGE_REF': '',
                'IMAGE_PLATFORM': '',
                'GITHUB_STEP_SUMMARY': str(summary),
            }
            cli('summary', extra=status)
            self.assertFalse(summary.exists())
            scan_report = (root / 'scan-report.md').read_text()
            self.assertIn('B307', scan_report)
            self.assertNotIn('B101', scan_report)
            inventory = root / 'inventory.json'
            inventory.write_text(json.dumps([{'repo': 'a/b', 'version': 'v1', 'osv_resolve': False}]))
            artifact = root / 'artifacts' / 'scan-0'
            artifact.mkdir(parents=True)
            for name in (
                'revision.json',
                'results.json',
                'status.json',
                'diagnostics.json',
                'specialized.json',
                'semgrep.json',
            ):
                (artifact / name).write_bytes((root / name).read_bytes())
            catalog = root / 'cisa.json'
            catalog.write_text(
                json.dumps(
                    {
                        'dateReleased': '2026-11-15',
                        'vulnerabilities': [{'cveID': 'CVE-2026-1000', 'dateAdded': '2026-01-01'}],
                    }
                )
            )
            aggregation = cli(
                'aggregate',
                inventory,
                root / 'artifacts',
                '--cisa-catalog',
                catalog,
                extra={'GITHUB_STEP_SUMMARY': str(summary)},
            )
            self.assertIn('::warning::Degraded coverage on 1/1 targets', aggregation.stdout)
            combined = (root / 'combined-report.md').read_text()
            self.assertEqual(summary.read_text(), combined)
            metadata = root / 'manifest.json'
            report = root / 'combined-report.json'
            manifest = json.loads(metadata.read_text())
            self.assertEqual(manifest['coverage_status'], 'degraded')
            self.assertEqual(manifest['markdown_sha256'], hashlib.sha256(combined.encode()).hexdigest())
            self.assertEqual(manifest['targets_with_coverage_gaps'], 1)
            self.assertEqual(manifest['incomplete_targets'], 0)
            self.assertEqual(manifest['received_source_reports'], 1)
            self.assertEqual(json.loads(report.read_text())['manifest'], manifest)
            self.assertEqual(json.loads(report.read_text())['grouped_counts'], {'critical': 0, 'high': 2})
            self.assertNotIn('redaction-sentinel', report.read_text())
            before = report.read_bytes()
            summary.unlink()
            cli(
                'aggregate',
                inventory,
                root / 'artifacts',
                '--cisa-catalog',
                catalog,
                extra={'GITHUB_STEP_SUMMARY': str(summary)},
            )
            self.assertEqual(before, report.read_bytes())
            self.assertEqual(summary.read_text(), combined)
            self.assertIn('OSV transitive resolution disabled', combined)
            for expected in (
                '0 critical and 2 high',
                '1 unrated OSV entries',
                'Repository/CVE matches: 1',
                '1 Semgrep ERROR results',
                '`scan-0`',
            ):
                self.assertIn(expected, combined)
            self.assertNotIn('redaction-sentinel', combined)
            self.assertNotIn('B101', combined)
            (artifact / 'specialized.json').write_text('{"scanner":"specialized","coverage":null,"findings":[]}')
            summary.unlink()
            result = cli(
                'aggregate',
                inventory,
                root / 'artifacts',
                '--cisa-catalog',
                catalog,
                extra={'GITHUB_STEP_SUMMARY': str(summary)},
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            combined = (root / 'combined-report.md').read_text()
            self.assertEqual(summary.read_text(), combined)
            failed = json.loads(report.read_text())
            self.assertEqual(failed['manifest'], json.loads(metadata.read_text()))
            self.assertEqual(failed['manifest']['coverage_status'], 'incomplete')
            self.assertEqual(failed['manifest']['incomplete_targets'], 1)
            self.assertIn('specialized scans unavailable', failed['targets'][0]['missing_required'])
            self.assertIn('specialized scans unavailable', combined)
            self.assertIn('0 critical and 1 high', combined)


if __name__ == '__main__':
    unittest.main()
