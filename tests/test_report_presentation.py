"""Assert ordinary rendering contracts for GitHub Markdown summaries."""

import unittest

from sentinel.aggregate import priority_table, summary_excerpt


class ReportPresentationTests(unittest.TestCase):
    def test_literal_labels_preserve_markdown_table_columns(self):
        row = {
            'repo': 'fixture/repo',
            'evidence': 'Source',
            'kind': 'rule',
            'scanner': 'fixture',
            'id': 'fixture-note',
            'target': 'fixture.txt',
            'severity': 'HIGH',
            'title': 'A & B < C > D',
            'package': 'Linux | macOS',
            'installed': '1',
            'fixed': '2',
        }
        rendered = [line for line in priority_table([row]).splitlines() if line.startswith('| HIGH |')]

        expected = (
            '| HIGH | fixture/repo | Source | fixture-note | A &amp; B &lt; C &gt; D | Linux &#124; macOS | 1 → 2 |'
        )
        self.assertEqual(rendered, [expected])

    def test_excerpt_keeps_a_complete_table_row_and_points_to_the_artifact(self):
        complete = '## Repository coverage\n\n| Café | verified |'
        later = '| Béta | ' + ('additional output ' * 12) + '|'
        report = f'{complete}\n{later}\n'
        notice = '\n\n**Summary truncated. Download the combined report artifact for the complete report.**\n'

        self.assertEqual(summary_excerpt(report, byte_limit=len(report.encode())), report)
        # Without the whole-line cutoff, this budget would keep part of the next row.
        budget = len(f'{complete}\n| Béta | {notice}'.encode())
        self.assertEqual(summary_excerpt(report, byte_limit=budget), complete + notice)

    def test_priority_table_limits_each_repository_per_severity(self):
        def row(repo, severity, label):
            return {
                'repo': repo,
                'evidence': 'Source',
                'severity': severity,
                'id': label,
                'title': 'Fixture note',
                'package': 'fixture.txt',
                'installed': '1',
                'fixed': '2',
            }

        report = priority_table(
            [
                row('fixture/a', 'CRITICAL', 'note-3'),
                row('fixture/a', 'HIGH', 'note-4'),
                row('fixture/b', 'CRITICAL', 'note-5'),
                row('fixture/a', 'CRITICAL', 'note-1'),
                row('fixture/a', 'CRITICAL', 'note-2'),
            ]
        )

        self.assertIn('Showing 4 of 5 grouped findings.', report)
        rows = [
            line.split(' | ', 4)[3] for line in report.splitlines() if line.startswith(('| CRITICAL |', '| HIGH |'))
        ]
        self.assertEqual(rows, ['note-1', 'note-2', 'note-5', 'note-4'])
