import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class SarifWorkflowTests(unittest.TestCase):
    def test_scanner_callers_share_one_exact_central_revision(self):
        workflows = Path(__file__).resolve().parents[1] / '.github/workflows'
        shared = re.compile(
            r'    uses: jae-labs/\.github/\.github/workflows/repo-sentinel-scan\.yml@([0-9a-f]{40})'
        )
        pins = []
        for caller in ('generic.yml', 'homeassistant.yml'):
            content = (workflows / caller).read_text(encoding='utf-8')
            matches = [match[1] for line in content.splitlines() if (match := shared.fullmatch(line))]
            self.assertEqual(len(matches), 1, f'{caller} must use one exact scanner revision')
            pins.extend(matches)
        self.assertEqual(len(set(pins)), 1, 'Both callers must use the same scanner revision')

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
