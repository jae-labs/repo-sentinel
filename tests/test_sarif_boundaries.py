"""Verify defensive SARIF parsing with synthetic scanner metadata."""

import unittest

from sentinel.sarif import sanitized_sarif


class SarifBoundaryTests(unittest.TestCase):
    def test_rejects_non_object_runs_and_results(self):
        for run, message in (
            (None, 'Invalid SARIF run'),
            ({'results': {}}, 'Invalid SARIF run'),
            ({'results': [None]}, 'Invalid SARIF result'),
        ):
            with self.subTest(run=run), self.assertRaisesRegex(ValueError, message):
                sanitized_sarif({'version': '2.1.0', 'runs': [run]})

    def test_resolves_rule_index_and_uses_fallback_for_invalid_identifiers(self):
        safe = sanitized_sarif(
            {
                'version': '2.1.0',
                'runs': [
                    {
                        'tool': {'driver': {'name': 'invalid scanner!', 'rules': [{'id': 'example.rule'}]}},
                        'results': [{'ruleIndex': 0}, {'ruleId': 'invalid rule!'}, {'ruleIndex': 9}],
                    }
                ],
            }
        )
        run = safe['runs'][0]
        self.assertEqual(
            run['tool']['driver'], {'name': 'scanner', 'rules': [{'id': 'example.rule'}, {'id': 'unknown'}]}
        )
        self.assertEqual([result['ruleId'] for result in run['results']], ['example.rule', 'unknown', 'unknown'])

    def test_keeps_only_well_formed_locations_and_positive_line_numbers(self):
        safe = sanitized_sarif(
            {
                'version': '2.1.0',
                'runs': [
                    {
                        'results': [
                            {
                                'ruleId': 'example.rule',
                                'level': 'not-a-sarif-level',
                                'locations': [
                                    None,
                                    {'physicalLocation': 'invalid'},
                                    {'physicalLocation': {'artifactLocation': 'invalid'}},
                                    {'physicalLocation': {'artifactLocation': {'uri': '/other/file.py'}}},
                                    {
                                        'physicalLocation': {
                                            'artifactLocation': {'uri': 'target/example.py'},
                                            'region': {'startLine': True},
                                        }
                                    },
                                ],
                            }
                        ]
                    }
                ],
            }
        )
        result = safe['runs'][0]['results'][0]
        self.assertNotIn('level', result)
        self.assertEqual(result['locations'], [{'physicalLocation': {'artifactLocation': {'uri': 'example.py'}}}])
