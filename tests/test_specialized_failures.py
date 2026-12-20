import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from sentinel.__main__ import main
from sentinel.specialized import advisory_severity, fixed_versions, scan


class TestSpecializedFailure(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_partial_osv_uses_safe_category_and_records_go_analysis(self):
        self.root.joinpath('go.mod').touch()
        result = subprocess.CompletedProcess(
            [], 0, '{"results":[]}', 'warning: network operation failed on /example/private/path'
        )
        with (
            patch('sentinel.specialized.shutil.which', return_value='/mock/osv'),
            patch('sentinel.specialized.timed_run', return_value=result),
            patch('sentinel.specialized.time.sleep') as sleep,
        ):
            report = scan(self.root)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [15, 45])
        osv = report['coverage'][0]
        self.assertEqual(osv['status'], 'partial')
        self.assertIn('1 diagnostic lines (network or DNS)', osv['detail'])
        self.assertIn('Go call analysis enabled', osv['detail'])
        self.assertNotIn('/example/private/path', osv['detail'])

    def test_retry_preserves_findings_and_budget(self):
        package = {'package': {'name': 'demo', 'version': '1'}, 'vulnerabilities': [{'id': 'TEST-1'}]}
        data = json.dumps({'results': [{'packages': [package]}]})
        partial = subprocess.CompletedProcess([], 1, data, 'ERROR deadline exceeded')
        for last, expected in (
            (subprocess.CompletedProcess([], 0, '{"results":[]}', ''), 'completed'),
            (subprocess.CompletedProcess([], 1, data, ''), 'completed'),
            (subprocess.CompletedProcess([], 0, '{}', ''), 'partial'),
            (subprocess.CompletedProcess([], 128, '', ''), 'partial'),
            (subprocess.TimeoutExpired([], 464), 'partial'),
        ):
            with (
                self.subTest(last=last),
                patch('sentinel.specialized.shutil.which', return_value='/mock/osv'),
                patch('sentinel.specialized.time.monotonic', side_effect=[0, 121, 136]),
                patch('sentinel.specialized.time.sleep') as sleep,
                patch('sentinel.specialized.timed_run', side_effect=[partial, last]) as run,
            ):
                report = scan(self.root)
            self.assertEqual(report['coverage'][0]['status'], expected)
            self.assertEqual([f['rule'] for f in report['findings']], ['TEST-1'])
            self.assertEqual([c.kwargs['timeout'] for c in run.call_args_list], [600, 464])
            sleep.assert_called_once_with(15)

    def test_timeout_with_generic_summary_retries_without_disclosing_stderr(self):
        partial = subprocess.CompletedProcess(
            [], 0, '{"results":[]}', 'ERROR deadline exceeded\nERROR failed to resolve /private/path'
        )
        clean = subprocess.CompletedProcess([], 0, '{"results":[]}', '')
        with (
            patch('sentinel.specialized.shutil.which', return_value='/mock/osv'),
            patch('sentinel.specialized.time.sleep') as sleep,
            patch('sentinel.specialized.timed_run', side_effect=[partial, clean]) as run,
        ):
            report = scan(self.root)
        self.assertEqual(run.call_count, 2)
        sleep.assert_called_once_with(15)
        self.assertEqual(report['coverage'][0]['status'], 'completed')
        self.assertIn('Retries after transient diagnostics: 1', report['coverage'][0]['detail'])
        self.assertNotIn('/private/path', str(report))

    def test_no_retry_for_insufficient_budget_or_persistent_errors(self):
        for message in (
            'ERROR timeout',
            'ERROR input parsing',
            'ERROR failed to resolve',
            'ERROR timeout\nERROR access denied',
            'ERROR timeout\nwarning: invalid format',
        ):
            result = subprocess.CompletedProcess([], 0, '{"results":[]}', message)
            with (
                self.subTest(message=message),
                patch('sentinel.specialized.shutil.which', return_value='/mock/osv'),
                patch('sentinel.specialized.time.monotonic', side_effect=[0, 590 if message == 'ERROR timeout' else 1]),
                patch('sentinel.specialized.time.sleep') as sleep,
                patch('sentinel.specialized.timed_run', return_value=result) as run,
            ):
                report = scan(self.root)
            run.assert_called_once()
            sleep.assert_not_called()
            self.assertEqual(report['coverage'][0]['status'], 'partial')

    def test_osv_missing_results_and_unknown_exit_are_incomplete(self):
        for code, output in ((0, '{}'), (2, '{"results":[]}')):
            with (
                self.subTest(code=code),
                patch('sentinel.specialized.shutil.which', return_value='/mock/osv'),
                patch('sentinel.specialized.timed_run', return_value=subprocess.CompletedProcess([], code, output, '')),
            ):
                report = scan(self.root)
            self.assertEqual(report['coverage'][0]['status'], 'incomplete')
            self.assertIn('Unable to finish or parse report: ValueError', report['coverage'][0]['detail'])
            self.assertEqual(report['findings'], [])

    def test_bad_bandit_batches_distinguish_error_categories_without_raw_output(self):
        for index in range(401):
            self.root.joinpath(f'file_{index:03d}.py').touch()
        bandit_responses = iter(
            [
                subprocess.CompletedProcess([], 0, '{"results":[]}', ''),
                subprocess.TimeoutExpired(['bandit'], 1),
                subprocess.CompletedProcess([], 0, 'not JSON', ''),
                subprocess.CompletedProcess([], 0, '{"results":{}}', ''),
                OSError('/example/private/path'),
            ]
        )

        def mock_run(args, **_kwargs):
            if args[0] == 'osv-scanner':
                return subprocess.CompletedProcess(args, 0, '{"results":[]}', '')
            result = next(bandit_responses)
            if isinstance(result, Exception):
                raise result
            return result

        with (
            patch('sentinel.specialized.shutil.which', return_value='/mock/tool'),
            patch('sentinel.specialized.timed_run', side_effect=mock_run),
        ):
            report = scan(self.root)
        bandit = next(entry for entry in report['coverage'] if entry['scanner'] == 'Bandit')
        self.assertEqual(bandit['status'], 'partial')
        for category in (
            '301 file or scanner error(s)',
            'batch timed out',
            'invalid or empty JSON output',
            'invalid JSON report',
            'OSError',
        ):
            self.assertIn(category, bandit['detail'])
        self.assertNotIn('/example/private/path', bandit['detail'])

    def test_missing_and_invalid_hadolint_are_not_clean(self):
        self.root.joinpath('Dockerfile').touch()
        with patch('sentinel.specialized.shutil.which', return_value=None):
            report = scan(self.root)
        self.assertEqual(report['coverage'][-1]['status'], 'incomplete')
        self.assertEqual(report['coverage'][-1]['detail'], 'Scanner unavailable.')
        result = subprocess.CompletedProcess([], 0, '{"results":[]}', '')
        with (
            patch('sentinel.specialized.shutil.which', return_value='/mock/tool'),
            patch('sentinel.specialized.timed_run', return_value=result),
        ):
            report = scan(self.root)
        self.assertEqual(report['coverage'][-1]['status'], 'incomplete')
        self.assertEqual(report['findings'], [])

    def test_ignores_invalid_advisory_metadata_and_uses_supported_score_label(self):
        package = {'ecosystem': 'PyPI', 'name': 'example'}
        advisory = {
            'affected': [None, {'package': []}],
            'severity': [None, {'type': 'OTHER', 'score': '1'}, {'type': 'CVSS_V3', 'score': None}],
            'database_specific': {'severity': 'moderate'},
        }
        self.assertEqual(fixed_versions(advisory, package), [])
        self.assertEqual(advisory_severity(advisory, package), 'MODERATE')

    def test_cli_writes_report_and_warns_when_coverage_is_partial(self):
        report = {
            'scanner': 'specialized',
            'coverage': [
                {'scanner': 'Bandit', 'status': 'partial', 'detail': 'Batch timed out'},
            ],
            'findings': [],
        }
        output = io.StringIO()
        with (
            patch('sys.argv', ['sentinel', 'specialized', str(self.root)]),
            patch('sentinel.specialized.scan', return_value=report),
            patch('sentinel.__main__.Path.write_text', autospec=True) as write,
            redirect_stdout(output),
        ):
            main()
        destination, content = write.call_args.args
        self.assertEqual(destination, Path('specialized.json'))
        self.assertEqual(json.loads(content), report)
        self.assertIn('::warning::Incomplete scanner coverage.', output.getvalue())
