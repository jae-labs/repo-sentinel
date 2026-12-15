import gzip
import json
import tempfile
import unittest
from pathlib import Path

from sentinel.kev import epss_section, kev_section, load_catalog, load_epss_catalog
from sentinel.scanner import Target


class TestKev(unittest.TestCase):
    def test_matches_cve_and_aliases_across_scanners_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            catalog = root / 'catalog.json'
            catalog.write_text(
                json.dumps(
                    {
                        'dateReleased': '2026-11-15T00:00:00Z',
                        'vulnerabilities': [
                            {'cveID': 'CVE-2024-12345', 'dateAdded': '2024-02-01'},
                            {'cveID': 'CVE-2025-54321', 'dateAdded': '2025-03-02'},
                            {'cveID': 'CVE-2026-12345', 'dateAdded': '2026-02-01'},
                        ],
                    }
                )
            )
            target = Target('a/b', 'v1', 'example:1', 'linux/arm64')
            artifact = root / 'scan-0'
            artifact.mkdir()
            (artifact / 'status.json').write_text(
                json.dumps(
                    {
                        'repository': 'a/b',
                        'version': 'v1',
                        'scan_outcome': 'success',
                        'image_outcome': 'success',
                        'image': target.image,
                        'platform': target.platform,
                        'specialized_outcome': 'success',
                    }
                )
            )
            (artifact / 'results.json').write_text(
                json.dumps(
                    {
                        'SchemaVersion': 2,
                        'Results': [
                            {
                                'Vulnerabilities': [
                                    {
                                        'VulnerabilityID': 'CVE-2024-12345',
                                        'Severity': 'HIGH',
                                        'PkgName': 'example',
                                        'InstalledVersion': '1',
                                        'FixedVersion': '2',
                                    },
                                    {'VulnerabilityID': 'CVE-2025-54321', 'Severity': 'LOW'},
                                    {'VulnerabilityID': 'CVE-2026-12345', 'Severity': 'MEDIUM'},
                                    {'VulnerabilityID': 'CVE-2026-54321', 'Severity': 'MEDIUM'},
                                ]
                            }
                        ],
                    }
                )
            )
            (artifact / 'image-results.json').write_text(
                json.dumps(
                    {
                        'SchemaVersion': 2,
                        'Results': [
                            {'Vulnerabilities': [{'VulnerabilityID': 'CVE-2024-12345', 'Severity': 'CRITICAL'}]}
                        ],
                    }
                )
            )
            coverage = [
                {'scanner': name, 'status': 'completed', 'detail': 'Checked.'}
                for name in ('OSV-Scanner', 'Bandit', 'Hadolint')
            ]
            (artifact / 'specialized.json').write_text(
                json.dumps(
                    {
                        'scanner': 'specialized',
                        'coverage': coverage,
                        'findings': [
                            {
                                'scanner': 'OSV-Scanner',
                                'rule': 'GHSA-example',
                                'path': '—',
                                'severity': 'UNRATED',
                                'aliases': ['CVE-2024-12345', 'CVE-2025-54321'],
                            },
                            {'scanner': 'Bandit', 'rule': 'CVE-2024-12345', 'path': '—', 'severity': 'LOW'},
                        ],
                    }
                )
            )
            result = kev_section([target], root, catalog)
            self.assertIn('Repository/CVE matches: 3', result)
            self.assertIn('Image<br>Source', result)
            self.assertIn('example 1 → 2', result)
            self.assertNotIn('Bandit', result)
            self.assertIn('CVE-2025-54321', result)
            self.assertIn('CVE-2026-12345', result)
            self.assertNotIn('CVE-2026-54321', result)
            (artifact / 'status.json').write_text(
                json.dumps({'repository': 'a/b', 'version': 'wrong', 'scan_outcome': 'success'})
            )
            self.assertIn('No CISA matches in the available findings', kev_section([target], root, catalog))

    def test_unavailable_or_invalid_catalog_is_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertIn('catalog unavailable', kev_section([], root, root / 'missing'))
            for data in (
                {},
                {'dateReleased': 'now', 'vulnerabilities': []},
                {'dateReleased': 'now', 'vulnerabilities': [{'cveID': 'bad'}]},
            ):
                path = root / 'catalog'
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    load_catalog(path)
                self.assertIn('catalog unavailable', kev_section([], root, path))

    def test_epss_section_filters_and_sorts_gzipped_scores(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            epss_path = root / 'epss.csv.gz'
            with gzip.open(epss_path, 'wt', encoding='utf-8') as handle:
                handle.write('#model_version:v2025.03.14,score_date:2026-12-15T00:00:00+0000\n')
                handle.write('cve,epss,percentile\n')
                handle.write('CVE-2024-12345,0.85,0.99\n')
                handle.write('CVE-2025-54321,0.02,0.50\n')
            scores, score_date = load_epss_catalog(epss_path)
            self.assertEqual(score_date, '2026-12-15')
            self.assertAlmostEqual(scores['CVE-2024-12345'][0], 0.85)
            target = Target('a/b', 'v1')
            artifact = root / 'scan-0'
            artifact.mkdir()
            (artifact / 'status.json').write_text(
                json.dumps({'repository': 'a/b', 'version': 'v1', 'scan_outcome': 'success'})
            )
            (artifact / 'results.json').write_text(
                json.dumps(
                    {
                        'SchemaVersion': 2,
                        'Results': [
                            {
                                'Vulnerabilities': [
                                    {
                                        'VulnerabilityID': 'CVE-2024-12345',
                                        'PkgName': 'pkg',
                                        'InstalledVersion': '1',
                                        'FixedVersion': '2',
                                    },
                                    {
                                        'VulnerabilityID': 'CVE-2025-54321',
                                        'PkgName': 'low',
                                        'InstalledVersion': '1',
                                        'FixedVersion': '2',
                                    },
                                ]
                            }
                        ],
                    }
                )
            )
            section = epss_section([target], root, epss_path)
            self.assertIn('2026-12-15', section)
            self.assertIn('85.0%', section)
            self.assertIn('CVE-2024-12345', section)
            self.assertNotIn('CVE-2025-54321', section)
            self.assertEqual(epss_section([target], root, None), '')
            self.assertIn('EPSS catalog unavailable', epss_section([target], root, root / 'missing.csv.gz'))


if __name__ == '__main__':
    unittest.main()
