import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from sentinel.aggregate import aggregate_reports
from sentinel.extra_scanners import grouped_findings, normalize_file, normalize_semgrep, render_extra
from sentinel.kev import kev_section, load_catalog
from sentinel.scanner import Target, clone_target, diagnostics_summary, render_summary, resolve_revision


def write_json(path, value):
    path.write_text(json.dumps(value), encoding='utf-8')


class OfflineReportsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / 'scan-0'
        self.folder.mkdir()
        self.target = Target('example/demo', 'v1', 'example/demo:1', 'linux/arm64', source_commit='a' * 40)
        self.status = {
            'repository': self.target.repo,
            'version': self.target.version,
            'image': self.target.image,
            'platform': self.target.platform,
            'clone_outcome': 'success',
            'scan_outcome': 'success',
            'image_outcome': 'success',
            'semgrep_outcome': 'success',
            'specialized_outcome': 'success',
        }
        self.revision = {
            'repository': self.target.repo,
            'requested_version': self.target.version,
            'matched_version': True,
            'commit': self.target.source_commit,
        }
        write_json(self.folder / 'status.json', self.status)
        write_json(self.folder / 'revision.json', self.revision)

    def test_aggregate_distinguishes_partial_scanners_from_missing_reports(self):
        plain_report = {'SchemaVersion': 2, 'Results': []}
        write_json(self.folder / 'results.json', plain_report)
        write_json(
            self.folder / 'image-results.json',
            {
                'SchemaVersion': 2,
                'Results': [
                    {
                        'Target': 'test-image',
                        'Vulnerabilities': [
                            {
                                'VulnerabilityID': 'ADVISORY-TEST',
                                'Severity': 'HIGH',
                                'PrimaryURL': 'https://example.invalid/advisories/ADVISORY-TEST',
                            }
                        ],
                    }
                ],
            },
        )
        self.folder.joinpath('image-scan.log').write_text('2026-01-01T00:00:00Z\tERROR\tSynthetic scanner error\n')
        write_json(self.folder / 'diagnostics.json', [])
        write_json(self.folder / 'semgrep.json', {'scanner': 'semgrep', 'findings': [], 'errors': 1})
        write_json(
            self.folder / 'specialized.json',
            {
                'scanner': 'specialized',
                'findings': [],
                'coverage': [
                    {'scanner': 'OSV-Scanner', 'status': 'incomplete', 'detail': 'TimeoutExpired'},
                    {'scanner': 'Bandit', 'status': 'partial', 'detail': 'Skipped optional tests'},
                    {'scanner': 'Hadolint', 'status': 'completed', 'detail': 'Checked.'},
                ],
            },
        )
        report = aggregate_reports([self.target], self.root)
        self.assertEqual(report.incomplete_targets, 1)
        for expected in (
            'Trivy source diagnostics unavailable',
            'Trivy image scanner errors',
            'Semgrep partial',
            'OSV-Scanner timed out',
            'Bandit partial',
            '[ADVISORY-TEST](https://example.invalid/advisories/ADVISORY-TEST)',
        ):
            self.assertIn(expected, report.markdown)
        for value in (None, {}, []):
            with self.subTest(value=value):
                write_json(self.folder / 'image-results.json', value)
                self.assertIn(
                    'Trivy image report or diagnostics unavailable',
                    aggregate_reports([self.target], self.root).markdown,
                )
        write_json(self.folder / 'status.json', dict(self.status, platform='linux/amd64'))
        self.assertIn('Trivy image unavailable', aggregate_reports([self.target], self.root).markdown)

    def test_missing_sarif_notes_only_expect_accepted_specialized_reports(self):
        for filename in ('results.json', 'image-results.json'):
            write_json(self.folder / filename, {'SchemaVersion': 2, 'Results': []})
        (self.folder / 'image-scan.log').write_text('Synthetic image log.', encoding='utf-8')
        write_json(self.folder / 'diagnostics.json', {'available': True, 'errors': [], 'dependency_files': 1})
        write_json(
            self.folder / 'semgrep.json', {'scanner': 'semgrep', 'findings': [], 'errors': 0, 'skipped_files': 0}
        )
        write_json(
            self.folder / 'specialized.json',
            {
                'scanner': 'specialized',
                'findings': [],
                'coverage': [
                    {'scanner': 'OSV-Scanner', 'status': 'completed', 'detail': 'Checked.'},
                    {'scanner': 'Bandit', 'status': 'partial', 'detail': 'Partial fixture.'},
                    {'scanner': 'Hadolint', 'status': 'not applicable', 'detail': 'No input.'},
                ],
            },
        )
        for filename in ('results.sarif', 'image-results.sarif'):
            (self.folder / filename).touch()

        write_json(self.folder / 'status.json', dict(self.status, specialized_outcome='failure'))
        failed = aggregate_reports([self.target], self.root)
        self.assertEqual(failed.incomplete_targets, 1)
        self.assertIn('specialized scans unavailable', failed.markdown)
        self.assertIn('SARIF missing: semgrep.sarif', failed.markdown)
        self.assertNotIn('bandit.sarif', failed.markdown)
        self.assertNotIn('osv.sarif', failed.markdown)

        write_json(self.folder / 'status.json', self.status)
        accepted = aggregate_reports([self.target], self.root)
        self.assertEqual(accepted.incomplete_targets, 0)
        self.assertIn('Bandit partial', accepted.markdown)
        self.assertIn('SARIF missing: bandit.sarif, osv.sarif, semgrep.sarif', accepted.markdown)

    def test_aggregate_rejects_stale_pinned_source_but_keeps_verified_image(self):
        def report(identifier):
            return {
                'SchemaVersion': 2,
                'Results': [{'Vulnerabilities': [{'VulnerabilityID': identifier, 'Severity': 'HIGH'}]}],
            }

        write_json(self.folder / 'results.json', report('CVE-2099-11111'))
        write_json(self.folder / 'image-results.json', report('CVE-2099-22222'))
        write_json(self.folder / 'diagnostics.json', {'available': True, 'errors': [], 'dependency_files': 1})
        self.folder.joinpath('image-scan.log').write_text('INFO complete')
        write_json(self.folder / 'semgrep.json', {'scanner': 'semgrep', 'findings': [], 'errors': 0})
        write_json(
            self.folder / 'specialized.json',
            {
                'scanner': 'specialized',
                'findings': [{'scanner': 'OSV-Scanner', 'rule': 'CVE-2099-33333', 'path': 'lock', 'severity': 'HIGH'}],
                'coverage': [
                    {'scanner': name, 'status': 'completed', 'detail': 'Checked.'}
                    for name in ('OSV-Scanner', 'Bandit', 'Hadolint')
                ],
            },
        )

        verified = aggregate_reports([self.target], self.root)
        self.assertEqual(verified.incomplete_targets, 0)
        self.assertIn('0 critical and 3 high', verified.markdown)
        for revision in (
            dict(self.revision, commit='b' * 40),
            dict(self.revision, matched_version=False),
        ):
            with self.subTest(revision=revision):
                write_json(self.folder / 'revision.json', revision)
                stale = aggregate_reports([self.target], self.root)
                self.assertEqual(stale.incomplete_targets, 1)
                self.assertIn('0 critical and 1 high', stale.markdown)
                self.assertIn('CVE-2099-22222', stale.markdown)
                self.assertNotIn('CVE-2099-11111', stale.markdown)
                self.assertNotIn('CVE-2099-33333', stale.markdown)
                self.assertIn('Trivy source unavailable', stale.markdown)
                self.assertIn('specialized scans unavailable', stale.markdown)

    def test_kev_only_counts_matching_artifact_identity_and_revision(self):
        cve = 'CVE-2099-11111'
        catalog = self.root / 'catalog.json'
        entry = {'vulnerabilities': [{'cveID': cve.lower()}]}
        write_json(catalog, entry)
        with self.assertRaisesRegex(ValueError, 'Missing CISA catalog release date'):
            load_catalog(catalog)
        write_json(catalog, dict(entry, dateReleased='2099-01-02T00:00:00Z'))
        entries, _ = load_catalog(catalog)
        self.assertEqual(list(entries), [cve])
        unavailable = 'No CISA matches in the available findings'
        self.assertIn('CISA catalog unavailable', kev_section([], self.root, None))
        raw = {
            'SchemaVersion': 2,
            'Results': [
                {
                    'Target': '/workspace/target/tests/requirements.txt',
                    'Vulnerabilities': [{'VulnerabilityID': 'ALIAS-TEST', 'CveIDs': [cve], 'Severity': 'HIGH'}],
                }
            ],
        }
        write_json(self.folder / 'results.json', raw)
        self.assertIn('Dev/test · tests/requirements.txt', kev_section([self.target], self.root, catalog))
        write_json(self.folder / 'revision.json', [])
        self.assertIn(unavailable, kev_section([self.target], self.root, catalog))
        write_json(self.folder / 'image-results.json', raw)
        self.assertIn('Image · tests/requirements.txt', kev_section([self.target], self.root, catalog))
        write_json(self.folder / 'status.json', dict(self.status, image='example/other:1'))
        self.assertIn(unavailable, kev_section([self.target], self.root, catalog))
        write_json(self.folder / 'revision.json', self.revision)
        write_json(self.folder / 'status.json', dict(self.status, scan_outcome='failure', image_outcome='failure'))
        self.assertIn(unavailable, kev_section([self.target], self.root, catalog))
        write_json(self.folder / 'status.json', self.status)
        write_json(self.folder / 'results.json', [])
        self.folder.joinpath('image-results.json').unlink()
        write_json(self.folder / 'specialized.json', [])
        self.assertIn(unavailable, kev_section([self.target], self.root, catalog))
        self.folder.joinpath('specialized.json').unlink()
        self.assertIn(unavailable, kev_section([self.target], self.root, catalog))
        self.folder.joinpath('status.json').unlink()
        self.assertIn(unavailable, kev_section([self.target], self.root, catalog))


class OfflineScannerTests(unittest.TestCase):
    def test_remote_revision_is_only_accepted_after_verification(self):
        pin = 'a' * 40

        def result(code=0, stdout=''):
            return subprocess.CompletedProcess([], code, stdout, '')

        path = Path('mock-checkout')
        for actual, expected in ((pin, (pin, True)), ('b' * 40, ('local-head', False))):
            with self.subTest(actual=actual):
                git = Mock(
                    side_effect=[
                        result(1),
                        result(1),
                        result(1),
                        result(),
                        result(stdout=actual),
                        result(stdout='local-head'),
                    ]
                )
                self.assertEqual(resolve_revision(path, pin, git), expected)
                git.assert_any_call(path, 'fetch', '--no-tags', 'origin', pin)
        with self.assertRaisesRegex(RuntimeError, 'Unable to resolve default branch revision'):
            resolve_revision(path, 'v1', Mock(return_value=result(1)))

    def test_clone_failure_and_checkout_failure_are_fatal(self):
        path = Path('mock-checkout')
        success = subprocess.CompletedProcess([], 0, '', '')
        failure = subprocess.CompletedProcess([], 1, '', 'synthetic git error')
        cases = (([failure], 'Clone failed'), ([success, success, failure], 'Checkout failed'))
        for calls, message in cases:
            with (
                self.subTest(message=message),
                patch('sentinel.scanner.run_git', side_effect=calls),
                patch('sentinel.scanner.resolve_revision', return_value=('abc', True)),
                self.assertRaisesRegex(RuntimeError, message),
            ):
                clone_target(Target('example/demo', 'v1'), path)

    def test_optional_git_troubles_are_represented_as_coverage_warnings(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.joinpath('.gitmodules').touch()
        root.joinpath('.semgrepignore').touch()
        cases = (
            (False, ('Tag fetch failed.', 'Submodule Git LFS coverage is unverified.', 'Git LFS fetch failed.')),
            (True, ('Tag fetch timed out.', 'Submodule fetch timed out.', 'Git LFS operation timed out.')),
        )

        for timeout, warnings in cases:

            def fake_git(_path, *args):
                label = args[:2]
                if timeout and (label in {('fetch', '--tags'), ('submodule', 'update')} or args[0] == 'lfs'):
                    raise subprocess.TimeoutExpired(args, 1)
                if label == ('lfs', 'ls-files'):
                    return subprocess.CompletedProcess(args, 0, 'tracked.bin', '')
                failure = label in {('fetch', '--tags'), ('lfs', 'pull')}
                return subprocess.CompletedProcess(args, int(failure), '', '')

            with (
                self.subTest(timeout=timeout),
                patch('sentinel.scanner.run_git', side_effect=fake_git),
                patch('sentinel.scanner.resolve_revision', return_value=('abc', True)),
            ):
                revision = clone_target(Target('example/demo', 'v1'), root)
            self.assertEqual(revision['source_warnings'], [*warnings, 'Semgrep ignore files detected.'])
            report = render_summary('example/demo', 'v1', revision, {'Results': []}, 'success')
            self.assertIn('**Source coverage:** Semgrep ignore files detected.', report)
        self.assertIn(
            '2 additional errors in scan.log',
            diagnostics_summary({'available': True, 'errors': ['Synthetic error'] * 7}),
        )

    def test_normalizers_reject_wrong_input_without_output(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source, destination = root / 'report.json', root / 'normalized.json'
        malformed = {'results': [None], 'errors': []}
        write_json(source, malformed)
        with self.assertRaisesRegex(ValueError, 'Invalid Semgrep finding'):
            normalize_semgrep(malformed)
        with self.assertRaisesRegex(ValueError, 'Unsupported scanner'):
            normalize_file('example', source, destination)
        self.assertFalse(destination.exists())
        with self.assertRaisesRegex(ValueError, 'Invalid Semgrep report'):
            render_extra('Semgrep', 'success', {'scanner': 'semgrep', 'findings': None})

    def test_alias_bridge_merges_only_equivalent_packages_and_versions(self):
        base = {
            'ecosystem': 'PyPI',
            'scanner': 'OSV-Scanner',
            'package': 'demo',
            'version': '1',
            'path': 'tests/requirements.txt',
            'severity': 'HIGH',
            'fixed': ['2'],
        }
        rows = [
            dict(base, rule='ADVISORY-A', url='https://osv.dev/vulnerability/ADVISORY-A'),
            dict(base, rule='ADVISORY-B'),
            dict(base, rule='ADVISORY-C', aliases=['ADVISORY-A', 'ADVISORY-B']),
            dict(base, rule='ADVISORY-B', version='3'),
        ]
        grouped = grouped_findings(rows)
        self.assertEqual([row['version'] for row in grouped], ['1', '3'])
        self.assertIn('grouped advisories: ADVISORY-A, ADVISORY-B, ADVISORY-C', grouped[0]['description'])
        self.assertNotIn('description', rows[0])
        report = render_extra('Specialized', 'success', {'scanner': 'specialized', 'findings': rows}, limit=1)
        for expected in (
            '[ADVISORY-A](https://osv.dev/vulnerability/ADVISORY-A)',
            'scope: development/test',
            'advisory fixed version(s): 2',
            'Showing 1 of 2 displayed findings',
        ):
            self.assertIn(expected, report)
