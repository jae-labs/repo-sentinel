import unittest

from sentinel.extra_scanners import dependency_scope, grouped_findings, normalize_semgrep, render_extra
from sentinel.reports import parse_semgrep


class TestExtraScanner(unittest.TestCase):
    def test_sast_results_drop_source_and_note_errors(self):
        raw = {
            'results': [
                {
                    'check_id': 'rule.id',
                    'path': 'a.py',
                    'start': {'line': 8},
                    'extra': {'severity': 'ERROR', 'message': 'sensitive-value', 'lines': 'sensitive-value'},
                }
            ],
            'errors': [{'message': 'sensitive-value'}],
        }
        result = normalize_semgrep(raw)
        self.assertNotIn('sensitive-value', str(result))
        rendered = render_extra('Semgrep', 'success', result)
        self.assertIn('a.py:8', rendered)
        self.assertIn('Partial: 1 scanner error', rendered)

    def test_safe_error_counts_and_artifact_validation(self):
        errors = [
            {'type': ['PartialParsing', 'private'], 'path': 'private.py'},
            {'type': 'Timeout', 'path': 'private.py'},
            {'type': 'OutOfMemory', 'path': 'secret.private'},
            {'type': 'private', 'message': 'private'},
        ]
        report = normalize_semgrep({'results': [], 'errors': errors})
        self.assertEqual(report['error_kinds'], {'parse': 1, 'timeout': 1, 'resource': 1, 'other': 1})
        self.assertEqual(report['error_files'], {'py': 2, 'other': 2})
        self.assertNotIn('private', str(report))
        self.assertIn('timeout 1', render_extra('Semgrep', 'success', report))
        self.assertIsNotNone(parse_semgrep(report))
        for bad in ({'private': 4}, {'parse': 3}, {'parse': True}, []):
            self.assertIsNone(parse_semgrep(dict(report, error_kinds=bad)))

    def test_scope_and_alias_grouping_preserve_source_boundaries(self):
        self.assertEqual(dependency_scope('target/requirements_dev.txt'), 'development/test')
        self.assertEqual(dependency_scope('target/requirements.txt'), 'unclassified')
        base = {'scanner': 'OSV-Scanner', 'package': 'pkg', 'version': '1', 'path': 'requirements.txt'}
        rows = [
            dict(base, rule='GHSA-one', aliases=['CVE-2026-1234']),
            dict(base, rule='CVE-2026-1234', aliases=[]),
            dict(base, rule='CVE-2026-1234', aliases=[], path='tests/requirements.txt'),
        ]
        grouped = grouped_findings(rows)
        self.assertEqual(len(grouped), 2)
        self.assertIn('GHSA-one', grouped[0]['description'])
        self.assertEqual(len(rows), 3)

    def test_invalid_and_missing(self):
        with self.assertRaises(ValueError):
            normalize_semgrep({'results': []})
        self.assertIn('Incomplete', render_extra('Semgrep', 'failure', None))


if __name__ == '__main__':
    unittest.main()
