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
            '| HIGH | fixture/repo | Source | fixture-note | '
            'A &amp; B &lt; C &gt; D | Linux &#124; macOS | 1 → 2 |'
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
