"""Config loading and routing-rule tests for ``yahp_common``."""

import os
import tempfile
import unittest

import yaml

from yahp_common import Config, match_rule


def _write_config(directory: str, data: dict) -> str:
    path = os.path.join(directory, 'config.yaml')
    with open(path, 'w') as f:
        yaml.safe_dump(data, f)
    return path


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.logs_path = os.path.join(self._tmp.name, 'logs')

    def test_loads_rules_and_logs_path(self):
        rules = [{'name': 'r', 'when': {'protocol': 'anthropic'},
                  'then': {'host': 'example.com'}}]
        path = _write_config(self._tmp.name, {
            'rules': rules, 'logs-path': self.logs_path,
        })
        config = Config(path)
        self.assertEqual(config.rules, rules)
        self.assertEqual(config.logs_path, self.logs_path)
        self.assertTrue(os.path.isdir(self.logs_path))

    def test_defaults_to_empty_rules(self):
        path = _write_config(self._tmp.name, {'logs-path': self.logs_path})
        config = Config(path)
        self.assertEqual(config.rules, [])

    def test_missing_file_exits(self):
        with self.assertRaises(SystemExit) as ctx:
            Config(os.path.join(self._tmp.name, 'nope.yaml'))
        self.assertEqual(ctx.exception.code, 1)

    def test_invalid_yaml_exits(self):
        path = os.path.join(self._tmp.name, 'broken.yaml')
        with open(path, 'w') as f:
            f.write('rules: [unclosed\n')
        with self.assertRaises(SystemExit) as ctx:
            Config(path)
        self.assertEqual(ctx.exception.code, 1)

    def test_logs_path_is_expanded(self):
        path = _write_config(self._tmp.name, {
            'rules': [], 'logs-path': '~/some-yahp-test-logs',
        })
        config = Config(path)
        self.assertNotIn('~', config.logs_path)
        # Do not leave the home-directory artifact behind.
        try:
            os.rmdir(config.logs_path)
        except OSError:
            pass

    def test_get_rule_id_is_stable_eight_hex_chars(self):
        config = Config(_write_config(self._tmp.name, {
            'rules': [], 'logs-path': self.logs_path,
        }))
        rule = {'name': 'r', 'when': {'protocol': 'openai'},
                'then': {'host': 'example.com'}}
        first = config.get_rule_id(rule)
        second = config.get_rule_id(dict(rule))
        self.assertEqual(first, second)
        self.assertEqual(len(first), 8)
        self.assertTrue(all(c in '0123456789abcdef' for c in first))
        self.assertNotEqual(first, config.get_rule_id({**rule, 'name': 'other'}))


class MatchRuleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.logs_path = os.path.join(self._tmp.name, 'logs')

    def _config(self, rules):
        path = _write_config(self._tmp.name, {
            'rules': rules, 'logs-path': self.logs_path,
        })
        return Config(path)

    @staticmethod
    def _headers(path='/proxy/v1/messages', **extra):
        headers = {':path': path, ':method': 'POST'}
        headers.update(extra)
        return headers

    def test_no_rules_returns_no_match(self):
        config = self._config([])
        headers = self._headers()
        matched, host, scheme, modified = match_rule(config, headers)
        self.assertIsNone(matched)
        self.assertIsNone(host)
        self.assertIsNone(scheme)
        self.assertEqual(modified, headers)

    def test_path_prefix_match(self):
        rule = {'name': 'r', 'when': {'path_prefix': '/proxy/',
                                      'protocol': 'anthropic'},
                'then': {'host': 'api.anthropic.com'}}
        config = self._config([rule])
        matched, host, scheme, _ = match_rule(config, self._headers())
        self.assertEqual(matched, rule)
        self.assertEqual(host, 'api.anthropic.com')
        self.assertEqual(scheme, 'https')

    def test_path_prefix_mismatch(self):
        rule = {'name': 'r', 'when': {'path_prefix': '/other/',
                                      'protocol': 'anthropic'},
                'then': {'host': 'api.anthropic.com'}}
        config = self._config([rule])
        self.assertIsNone(match_rule(config, self._headers())[0])

    def test_first_matching_rule_wins(self):
        broad = {'name': 'broad', 'when': {'path_prefix': '/proxy/'},
                 'then': {'host': 'broad.example'}}
        narrow = {'name': 'narrow', 'when': {'path_prefix': '/proxy/v1/'},
                  'then': {'host': 'narrow.example'}}
        config = self._config([broad, narrow])
        matched, host, _, _ = match_rule(config, self._headers())
        self.assertEqual(matched, broad)
        self.assertEqual(host, 'broad.example')

    def test_disabled_rule_is_skipped(self):
        disabled = {'name': 'off', 'enabled': False,
                    'when': {'path_prefix': '/proxy/'},
                    'then': {'host': 'off.example'}}
        enabled = {'name': 'on', 'when': {'path_prefix': '/proxy/'},
                   'then': {'host': 'on.example'}}
        config = self._config([disabled, enabled])
        matched, host, _, _ = match_rule(config, self._headers())
        self.assertEqual(matched, enabled)
        self.assertEqual(host, 'on.example')

    def test_model_condition_requires_exact_match(self):
        rule = {'name': 'r', 'when': {'path_prefix': '/proxy/',
                                      'protocol': 'anthropic',
                                      'model': 'haiku'},
                'then': {'host': 'example.com'}}
        config = self._config([rule])
        self.assertIsNone(match_rule(config, self._headers(), model='sonnet')[0])
        self.assertIsNone(match_rule(config, self._headers(), model=None)[0])
        self.assertEqual(match_rule(config, self._headers(), model='haiku')[0], rule)

    def test_secure_true_and_false(self):
        https_rule = {'name': 'h', 'when': {'path_prefix': '/proxy/'},
                      'then': {'host': 'example.com', 'secure': True}}
        http_rule = {'name': 'p', 'when': {'path_prefix': '/proxy/'},
                     'then': {'host': 'example.com', 'secure': False}}
        self.assertEqual(match_rule(self._config([https_rule]), self._headers())[2], 'https')
        self.assertEqual(match_rule(self._config([http_rule]), self._headers())[2], 'http')

    def test_scheme_auto_detects_localhost(self):
        for host in ('localhost:8080', '127.0.0.1:9000'):
            with self.subTest(host=host):
                rule = {'name': 'r', 'when': {'path_prefix': '/proxy/'},
                        'then': {'host': host}}
                self.assertEqual(
                    match_rule(self._config([rule]), self._headers())[2], 'http')

    def test_path_prefix_is_rewritten(self):
        rule = {'name': 'r', 'when': {'path_prefix': '/proxy/'},
                'then': {'host': 'example.com', 'path_prefix': '/'}}
        _, _, _, modified = match_rule(config=self._config([rule]),
                                       headers=self._headers('/proxy/v1/messages'))
        self.assertEqual(modified[':path'], '/v1/messages')

    def test_headers_are_added_overridden_and_removed(self):
        rule = {
            'name': 'r',
            'when': {'path_prefix': '/proxy/'},
            'then': {
                'host': 'example.com',
                'headers': [
                    {'name': 'X-Added', 'value': 'new'},
                    {'name': 'X-Existing', 'value': 'overridden'},
                    {'name': 'X-Remove', 'value': ''},
                    {'name': 'X-Missing-Remove', 'value': ''},
                ],
            },
        }
        headers = self._headers(**{'X-Existing': 'old', 'X-Remove': 'gone'})
        _, _, _, modified = match_rule(self._config([rule]), headers)
        self.assertEqual(modified['X-Added'], 'new')
        self.assertEqual(modified['X-Existing'], 'overridden')
        self.assertNotIn('X-Remove', modified)
        self.assertNotIn('X-Missing-Remove', modified)
        # The original dict must not be mutated.
        self.assertEqual(headers['X-Existing'], 'old')
        self.assertIn('X-Remove', headers)

    def test_rule_without_host_yields_no_target(self):
        rule = {'name': 'r', 'when': {'path_prefix': '/proxy/'}, 'then': {}}
        matched, host, scheme, _ = match_rule(self._config([rule]), self._headers())
        self.assertEqual(matched, rule)
        self.assertIsNone(host)
        self.assertEqual(scheme, 'https')


if __name__ == '__main__':
    unittest.main()
