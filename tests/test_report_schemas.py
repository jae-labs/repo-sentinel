"""Contracts for accepting normalized artifacts and rejecting malformed reports."""

import unittest

from sentinel.reports import parse_semgrep, parse_specialized, valid_findings, valid_trivy_report


class ReportSchemaTests(unittest.TestCase):
    def setUp(self):
        self.finding = {'rule': 'example.rule', 'severity': 'LOW', 'path': 'example.py'}
        self.coverage = [
            {'scanner': scanner, 'status': 'completed', 'detail': 'Checked'}
            for scanner in ('OSV-Scanner', 'Bandit', 'Hadolint')
        ]

    def test_findings_accept_optional_metadata_without_normalizing_it(self):
        row = dict(self.finding, line=4, aliases=['example.alias'], fixed=['2.0.0'])
        self.assertTrue(valid_findings([row]))
        self.assertTrue(valid_findings([self.finding, dict(self.finding, line=None)]))
        self.assertTrue(valid_findings([]))

    def test_findings_reject_malformed_fields(self):
        for findings in (
            {},
            [None],
            [dict(self.finding, rule=None)],
            [dict(self.finding, description=1)],
            [dict(self.finding, line=True)],
            [dict(self.finding, aliases='one')],
            [dict(self.finding, fixed=['2.0.0', 3])],
        ):
            with self.subTest(findings=findings):
                self.assertFalse(valid_findings(findings))

    def test_specialized_report_requires_exactly_one_entry_per_expected_scanner(self):
        report = {'scanner': 'specialized', 'coverage': self.coverage, 'findings': [self.finding]}
        self.assertIs(parse_specialized(report), report)
        variants = [
            {'scanner': 'semgrep'},
            {'findings': None},
            {'coverage': {}},
            {'coverage': [*self.coverage[:2], dict(self.coverage[2], scanner='Other')]},
            {'coverage': [*self.coverage[:2], dict(self.coverage[0])]},
            {'coverage': self.coverage[:2]},
            {'coverage': [dict(self.coverage[0], status='success'), *self.coverage[1:]]},
            {'coverage': [dict(self.coverage[0], detail=None), *self.coverage[1:]]},
            {'coverage': [dict(self.coverage[0], transitive_resolution='yes'), *self.coverage[1:]]},
        ]
        for change in variants:
            with self.subTest(change=change):
                self.assertIsNone(parse_specialized(dict(report, **change)))

    def test_semgrep_report_requires_nonnegative_integer_counts(self):
        report = {'scanner': 'semgrep', 'errors': 0, 'findings': [self.finding]}
        self.assertIs(parse_semgrep(report), report)
        with_counts = dict(report, scanned_files=2, skipped_files=None, skipped_rules=0)
        self.assertIs(parse_semgrep(with_counts), with_counts)
        for changes in ({'errors': None}, {'errors': True}, {'scanned_files': -1}, {'skipped_files': '2'}):
            with self.subTest(changes=changes):
                self.assertIsNone(parse_semgrep(dict(report, **changes)))

    def test_trivy_report_accepts_empty_results_but_rejects_malformed_rows(self):
        self.assertTrue(valid_trivy_report({'SchemaVersion': 2}))
        self.assertTrue(valid_trivy_report({'SchemaVersion': 2, 'Results': [{'Vulnerabilities': []}]}))
        for report in (
            {'SchemaVersion': 1},
            {'SchemaVersion': 2, 'Results': None},
            {'SchemaVersion': 2, 'Results': ['example']},
            {'SchemaVersion': 2, 'Results': [{'Vulnerabilities': None}]},
            {'SchemaVersion': 2, 'Results': [{'Misconfigurations': [False]}]},
        ):
            with self.subTest(report=report):
                self.assertFalse(valid_trivy_report(report))
