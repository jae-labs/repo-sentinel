import json
import tempfile
import unittest
from itertools import permutations
from pathlib import Path

from sentinel.aggregate import aggregate_reports, combined_report, group_priorities, priority_table, summary_excerpt
from sentinel.scanner import Target


class CombinedReportTests(unittest.TestCase):
    def test_results_incomplete_mismatch_and_details(self):
        targets = [Target('a/one', 'v1'), Target('b/two', 'v2'), Target('c/three', 'v3')]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in (0, 1):
                folder = root / f'scan-{index}'
                folder.mkdir()
                target = targets[index]
                (folder / 'status.json').write_text(
                    json.dumps(
                        {
                            'repository': target.repo,
                            'version': target.version,
                            'clone_outcome': 'success',
                            'scan_outcome': 'success',
                        }
                    )
                )
                (folder / 'diagnostics.json').write_text(
                    json.dumps(
                        {
                            'available': True,
                            'errors': ['scanner ERROR test'] if index == 0 else [],
                            'dependency_files': 0 if index == 0 else 3,
                        }
                    )
                )
                (folder / 'revision.json').write_text(
                    json.dumps(
                        {
                            'repository': target.repo,
                            'requested_version': target.version,
                            'commit': 'abcd',
                            'matched_version': index == 0,
                        }
                    )
                )
                (folder / 'results.json').write_text(
                    json.dumps(
                        {
                            'SchemaVersion': 2,
                            'Results': [
                                {
                                    'Target': 'Dockerfile',
                                    'Misconfigurations': [
                                        {'ID': 'DS-1', 'Severity': 'HIGH', 'Message': 'Container runs as root'}
                                    ],
                                }
                            ],
                        }
                    )
                )
            report = combined_report(targets, root)
            self.assertIn('2/3 Trivy source reports · 3 targets with coverage gaps · default branch used for 1', report)
            self.assertIn('0 critical and 2 high', report)
            self.assertIn('Trivy detected no dependency files', report)
            self.assertIn('Trivy source scanner errors', report)
            self.assertIn('Container runs as root', report)
            self.assertIn('| c/three | v3 | **revision unavailable, Trivy source unavailable', report)
            (root / 'scan-1' / 'results.json').write_text('{broken')
            self.assertIn('1/3 Trivy source reports', combined_report(targets, root))

    def test_scanner_counts_image_and_advisory_aliases(self):
        target = Target('a/b', 'v1', 'example/image:1', 'linux/arm64')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / 'scan-0'
            folder.mkdir()
            status = {
                'repository': 'a/b',
                'version': 'v1',
                'clone_outcome': 'success',
                'scan_outcome': 'success',
                'image_outcome': 'success',
                'image': target.image,
                'platform': target.platform,
                'specialized_outcome': 'success',
            }
            (folder / 'status.json').write_text(json.dumps(status))
            (folder / 'revision.json').write_text(
                json.dumps(
                    {
                        'repository': 'a/b',
                        'requested_version': 'v1',
                        'commit': 'abc',
                        'matched_version': True,
                        'source_warnings': ['LFS unknown'],
                    }
                )
            )
            (folder / 'diagnostics.json').write_text(
                json.dumps({'available': True, 'errors': [], 'dependency_files': 1})
            )
            finding = {
                'VulnerabilityID': 'CVE-2026-1234',
                'Severity': 'HIGH',
                'PkgName': 'pkg',
                'InstalledVersion': '1',
            }
            (folder / 'results.json').write_text(
                json.dumps({'SchemaVersion': 2, 'Results': [{'Target': 'lock', 'Vulnerabilities': [finding]}]})
            )
            (folder / 'image-results.json').write_text(
                json.dumps({'SchemaVersion': 2, 'Results': [{'Target': 'image', 'Vulnerabilities': [finding]}]})
            )
            (folder / 'image-scan.log').write_text('INFO complete')
            coverage = [
                {'scanner': name, 'status': 'completed', 'detail': 'Checked.'}
                for name in ('OSV-Scanner', 'Bandit', 'Hadolint')
            ]
            extra = {
                'scanner': 'specialized',
                'coverage': coverage,
                'findings': [
                    {
                        'scanner': 'OSV-Scanner',
                        'rule': 'GHSA-test',
                        'aliases': ['CVE-2026-1234'],
                        'package': 'pkg',
                        'version': '1',
                        'path': 'lock',
                        'severity': 'UNRATED',
                    }
                ],
            }
            (folder / 'specialized.json').write_text(json.dumps(extra))
            report = combined_report([target], root)
            self.assertIn('1 unrated OSV entries', report)
            self.assertIn('| HIGH | a/b | Image | CVE-2026-1234', report)
            self.assertIn('mutable image tag', report)
            self.assertIn('source coverage warning', report)

    def test_other_scanners_survive_trivy_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / 'scan-0'
            folder.mkdir()
            (folder / 'status.json').write_text(
                json.dumps(
                    {
                        'repository': 'a/b',
                        'version': 'v1',
                        'clone_outcome': 'success',
                        'scan_outcome': 'failure',
                        'semgrep_outcome': 'success',
                    }
                )
            )
            (folder / 'semgrep.json').write_text(
                json.dumps(
                    {
                        'scanner': 'semgrep',
                        'errors': 0,
                        'findings': [{'rule': 'test-rule', 'path': 'file', 'line': 2, 'severity': 'ERROR'}],
                    }
                )
            )
            report = combined_report([Target('a/b', 'v1')], Path(tmp))
            self.assertIn('Trivy source unavailable', report)
            self.assertIn('1 Semgrep ERROR results', report)
            self.assertNotIn('Semgrep unavailable', report)

    def test_status_failure_not_treated_as_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / 'scan-0'
            folder.mkdir()
            (folder / 'status.json').write_text(
                json.dumps(
                    {'repository': 'a/b', 'version': 'v1', 'clone_outcome': 'success', 'scan_outcome': 'failure'}
                )
            )
            (folder / 'revision.json').write_text(
                json.dumps({'repository': 'a/b', 'requested_version': 'v1', 'commit': 'abcd', 'matched_version': True})
            )
            (folder / 'results.json').write_text(json.dumps({'Results': []}))
            self.assertIn('0/1 Trivy source reports', combined_report([Target('a/b', 'v1')], Path(tmp)))

    def test_priority_groups_evidence_before_applying_severity_limits(self):
        advisory = {
            'repo': 'z/image',
            'scanner': 'Trivy image',
            'kind': 'advisory',
            'severity': 'CRITICAL',
            'id': 'CVE-2026-1000',
            'target': 'registry/image:1',
            'package': 'pkg',
            'installed': '1',
            'fixed': '2',
            'title': 'Example',
        }
        source = dict(advisory, repo='a/source', scanner='Trivy source', target='requirements.txt')
        rows = [
            advisory,
            advisory,
            dict(advisory, package='pkg-bin'),
            source,
            dict(source, id='GHSA-example', advisory_key=source['id'], scanner='OSV-Scanner'),
            dict(source, target='requirements-dev.txt'),
            *(dict(source, repo=f'b/{n}') for n in range(12)),
            dict(source, severity='HIGH', id='CVE-2026-2000'),
        ]
        grouped = group_priorities(rows)
        self.assertEqual(len(grouped), 16)
        self.assertEqual(grouped[0]['package'], 'pkg (+1)')
        self.assertEqual({row['evidence'] for row in grouped if row['repo'] == 'a/source'}, {'Source', 'Dev/test'})
        table = priority_table(grouped)
        self.assertEqual(table.count('| CRITICAL | z/image | Image | CVE-2026-1000 |'), 1)
        self.assertEqual(table.count('| CRITICAL |'), 8)
        self.assertIn('| HIGH | a/source | Source | CVE-2026-2000 |', table)
        self.assertLess(table.index('| CRITICAL | z/image |'), table.index('| CRITICAL | a/source |'))

    def test_priority_advisory_summary_is_independent_of_report_order(self):
        advisory = {
            'repo': 'example/project',
            'scanner': 'Trivy source',
            'kind': 'advisory',
            'severity': 'CRITICAL',
            'id': 'CVE-2099-0010',
            'target': 'requirements.txt',
            'package': 'package-a',
            'installed': '1',
            'fixed': '2',
            'title': 'First package report',
        }
        other = dict(advisory, package='package-b', title='Second package report')
        missing_fix = dict(advisory, package='package-0', fixed='—')
        high = dict(advisory, severity='HIGH', package='another-package', fixed='3')
        expected = priority_table(group_priorities([advisory, other, missing_fix, high]))

        self.assertIn('First package report | package-a (+3) | 1 → 2', expected)
        for ordered in permutations([advisory, other, missing_fix, high]):
            self.assertEqual(priority_table(group_priorities(list(ordered))), expected)

    def test_priority_cutoff_is_stable_when_distinct_rules_share_display_columns(self):
        finding = {
            'repo': 'fixture/project',
            'scanner': 'Fixture scanner',
            'kind': 'rule',
            'severity': 'HIGH',
            'id': 'fixture-rule',
            'package': 'example package',
            'installed': '1',
            'fixed': '2',
        }
        rows = [
            dict(finding, target=f'fixture/{name}.txt', title=f'{name} display detail')
            for name in ('alpha', 'bravo', 'charlie')
        ]

        expected = priority_table(group_priorities(rows))
        self.assertIn('Showing 2 of 3 grouped findings.', expected)
        self.assertIn('alpha display detail', expected)
        self.assertIn('bravo display detail', expected)
        self.assertNotIn('charlie display detail', expected)
        for ordered in permutations(rows):
            self.assertEqual(priority_table(group_priorities(list(ordered))), expected)

    def test_excerpt_is_bounded_and_utf8_safe(self):
        excerpt = summary_excerpt(('hello é\n' * 100), byte_limit=200)
        self.assertLessEqual(len(excerpt.encode()), 200)
        self.assertIn('Summary truncated', excerpt)

    def test_excerpt_closes_repository_coverage_before_artifact_notice(self):
        targets = [Target(f'example/project-{index}', 'vé1') for index in range(8)]
        with tempfile.TemporaryDirectory() as tmp:
            report = combined_report(targets, Path(tmp))

        first_row_end = report.index('\n', report.index('| example/project-0'))
        limit = len(report[:first_row_end].encode()) + 130
        excerpt = summary_excerpt(report, byte_limit=limit)

        self.assertIn('<summary>Repository coverage</summary>', excerpt)
        self.assertIn('| example/project-0 | vé1 |', excerpt)
        self.assertNotIn('example/project-7', excerpt)
        self.assertIn('</details>\n\n**Summary truncated.', excerpt)
        self.assertLessEqual(len(excerpt.encode()), limit)
        self.assertEqual(summary_excerpt(report, byte_limit=len(report.encode())), report)

    def test_excerpt_respects_budgets_smaller_than_the_artifact_notice(self):
        report = 'Summary with UTF-8: café\n' * 40
        for limit in (0, 1, 16, 20, 40, 80):
            with self.subTest(limit=limit):
                self.assertLessEqual(len(summary_excerpt(report, byte_limit=limit).encode()), limit)
        self.assertIn('Summary truncated', summary_excerpt(report, byte_limit=40))

    def test_empty_inventory(self):
        self.assertIn('No targets configured', combined_report([], Path('/nonexistent')))

    def test_missing_artifacts_fail_a_configured_inventory(self):
        result = aggregate_reports([Target('a/b', 'v1')], Path('/nonexistent'))
        self.assertEqual(result.incomplete_targets, 1)
        self.assertIn('0/1 Trivy source reports', result.markdown)
        self.assertIn('Coverage gaps mean no clean result can be inferred.', result.markdown)

    def test_empty_shortlist_distinguishes_complete_reports_from_coverage_gaps(self):
        target = Target('fixture/project', 'v1')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / 'scan-0'
            folder.mkdir()
            reports = {
                'status.json': {
                    'repository': target.repo,
                    'version': target.version,
                    'clone_outcome': 'success',
                    'scan_outcome': 'success',
                    'semgrep_outcome': 'success',
                    'specialized_outcome': 'success',
                },
                'revision.json': {
                    'repository': target.repo,
                    'requested_version': target.version,
                    'commit': 'abc',
                    'matched_version': True,
                },
                'results.json': {'SchemaVersion': 2, 'Results': []},
                'diagnostics.json': {'available': True, 'errors': [], 'dependency_files': 1},
                'semgrep.json': {'scanner': 'semgrep', 'errors': 0, 'findings': [], 'skipped_files': 0},
                'specialized.json': {
                    'scanner': 'specialized',
                    'findings': [],
                    'coverage': [
                        {'scanner': name, 'status': 'completed', 'detail': 'Checked.'}
                        for name in ('OSV-Scanner', 'Bandit', 'Hadolint')
                    ],
                },
            }
            for filename, report in reports.items():
                (folder / filename).write_text(json.dumps(report), encoding='utf-8')
            for filename in ('results.sarif', 'semgrep.sarif', 'osv.sarif', 'bandit.sarif'):
                (folder / filename).touch()

            complete = aggregate_reports([target], root)
            self.assertEqual(complete.incomplete_targets, 0)
            self.assertIn('0 targets with coverage gaps', complete.markdown)
            self.assertIn('No critical or high findings reported.', complete.markdown)

            (folder / 'diagnostics.json').write_text(
                json.dumps({'available': True, 'errors': ['Synthetic scanner error'], 'dependency_files': 1}),
                encoding='utf-8',
            )
            partial = aggregate_reports([target], root)
            self.assertEqual(partial.incomplete_targets, 0)
            self.assertIn('1 targets with coverage gaps', partial.markdown)
            self.assertIn('Coverage gaps mean no clean result can be inferred.', partial.markdown)
            self.assertNotIn('No critical or high findings reported.', partial.markdown)

    def test_incomplete_source_diagnostics_do_not_look_like_a_clean_report(self):
        target = Target('fixture/project', 'v1')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / 'scan-0'
            folder.mkdir()
            reports = {
                'status.json': {
                    'repository': target.repo,
                    'version': target.version,
                    'clone_outcome': 'success',
                    'scan_outcome': 'success',
                    'semgrep_outcome': 'success',
                    'specialized_outcome': 'success',
                },
                'revision.json': {
                    'repository': target.repo,
                    'requested_version': target.version,
                    'commit': 'fixture',
                    'matched_version': True,
                },
                'results.json': {'SchemaVersion': 2, 'Results': []},
                'semgrep.json': {'scanner': 'semgrep', 'errors': 0, 'findings': [], 'skipped_files': 0},
                'specialized.json': {
                    'scanner': 'specialized',
                    'findings': [],
                    'coverage': [
                        {'scanner': name, 'status': 'not applicable', 'detail': 'Fixture.'}
                        for name in ('OSV-Scanner', 'Bandit', 'Hadolint')
                    ],
                },
            }
            for filename, report in reports.items():
                (folder / filename).write_text(json.dumps(report), encoding='utf-8')
            for filename in ('results.sarif', 'semgrep.sarif'):
                (folder / filename).touch()
            diagnostics = folder / 'diagnostics.json'
            for malformed in (
                {'available': True},
                {'available': True, 'errors': 0, 'dependency_files': 1},
                {'available': True, 'errors': [0], 'dependency_files': 1},
                {'available': True, 'errors': [], 'dependency_files': False},
                {'available': True, 'errors': [], 'dependency_files': -1},
                {'available': True, 'errors': []},
            ):
                with self.subTest(diagnostics=malformed):
                    diagnostics.write_text(json.dumps(malformed), encoding='utf-8')
                    result = aggregate_reports([target], root)
                    self.assertEqual(result.incomplete_targets, 1)
                    self.assertIn('Trivy source diagnostics unavailable', result.markdown)
                    self.assertIn('Coverage gaps mean no clean result can be inferred.', result.markdown)
                    self.assertNotIn('Trivy detected no dependency files', result.markdown)

            diagnostics.write_text(
                json.dumps({'available': True, 'errors': [], 'dependency_files': None}), encoding='utf-8'
            )
            unknown_count = aggregate_reports([target], root)
            self.assertEqual(unknown_count.incomplete_targets, 0)
            self.assertIn('0 targets with coverage gaps', unknown_count.markdown)
            self.assertNotIn('Trivy detected no dependency files', unknown_count.markdown)


if __name__ == '__main__':
    unittest.main()
