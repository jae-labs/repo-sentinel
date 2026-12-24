import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml


class TestSarifWorkflow(unittest.TestCase):
    def test_scanner_callers_share_central_main(self):
        workflows = Path(__file__).resolve().parents[1] / '.github/workflows'
        pattern = r'^jae-labs/\.github/\.github/workflows/repo-sentinel-scan\.yml@(?:main|[a-f0-9]{40})$'
        refs = []
        for caller in ('ci-tools.yml', 'homeassistant.yml'):
            with self.subTest(caller=caller):
                workflow = yaml.safe_load((workflows / caller).read_text(encoding='utf-8'))
                uses = workflow['jobs']['scan']['uses']
                self.assertRegex(uses, pattern)
                refs.append(uses)
        self.assertEqual(len(set(refs)), 1, f'scanner callers diverged: {refs}')

    def test_exports_available_findings_without_rerunning_scanners(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bins = root / 'bin'
            bins.mkdir()
            for name in ('osv-scanner', 'bandit'):
                executable = bins / name
                executable.write_text('#!/bin/bash\ntouch unexpectedly-reran\nexit 127\n')
                executable.chmod(0o755)
            env = dict(
                os.environ,
                PATH=str(bins) + os.pathsep + os.environ['PATH'],
                PYTHONPATH=str(repo),
                RUNNER_TEMP=str(root),
                PYTHONDONTWRITEBYTECODE='1',
            )
            for osv_status in ('completed', 'incomplete'):
                with self.subTest(osv_status=osv_status):
                    (root / 'osv.sarif').unlink(missing_ok=True)
                    (root / 'specialized.json').write_text(
                        json.dumps(
                            {
                                'coverage': [
                                    {'scanner': 'OSV-Scanner', 'status': osv_status},
                                    {'scanner': 'Bandit', 'status': 'completed'},
                                ],
                                'findings': [
                                    {
                                        'scanner': 'Bandit',
                                        'rule': 'B101',
                                        'path': './target/test_sample.py',
                                        'line': 7,
                                        'severity': 'LOW',
                                        'description': 'omitted scan text',
                                    },
                                    {'scanner': 'OSV-Scanner', 'rule': 'GHSA-test', 'severity': 'HIGH'},
                                ],
                            }
                        )
                    )
                    subprocess.run(
                        [sys.executable, '-m', 'sentinel', 'export-specialized-sarif', 'specialized.json'],
                        cwd=root,
                        env=env,
                        text=True,
                        capture_output=True,
                        check=True,
                    )
                    self.assertFalse((root / 'unexpectedly-reran').exists())
                    self.assertEqual((root / 'osv.sarif').exists(), osv_status == 'completed')
                    payload = (root / 'bandit.sarif').read_text()
                    self.assertNotIn('omitted scan text', payload)
                    result = json.loads(payload)['runs'][0]['results'][0]
                    self.assertEqual(result['ruleId'], 'B101')
                    self.assertEqual(
                        result['locations'][0]['physicalLocation']['artifactLocation']['uri'], 'test_sample.py'
                    )
