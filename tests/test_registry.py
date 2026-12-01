"""Registry and rule-validation tests."""

import unittest

from strategies import (
    REGISTRY, ConfigError, available_protocols, get_strategy,
    resolve_protocols, validate_rules,
)


class RegistryTests(unittest.TestCase):
    def test_known_protocols_are_registered(self):
        self.assertIn('anthropic', available_protocols())
        self.assertIn('openai', available_protocols())

    def test_get_strategy(self):
        self.assertEqual(get_strategy('openai').name, 'openai')
        self.assertEqual(get_strategy('anthropic').name, 'anthropic')
        self.assertIsNone(get_strategy('does-not-exist'))

    def test_available_protocols_is_sorted(self):
        protocols = available_protocols()
        self.assertEqual(protocols, sorted(protocols))

    def test_each_registry_entry_names_its_strategy(self):
        for name, strategy in REGISTRY.items():
            with self.subTest(protocol=name):
                self.assertEqual(strategy.name, name)


class ResolveProtocolTests(unittest.TestCase):
    def test_outbound_defaults_to_inbound(self):
        self.assertEqual(
            resolve_protocols({'when': {'protocol': 'anthropic'}, 'then': {}}),
            ('anthropic', 'anthropic'),
        )

    def test_explicit_outbound(self):
        self.assertEqual(
            resolve_protocols({
                'when': {'protocol': 'anthropic'},
                'then': {'protocol': 'openai'},
            }),
            ('anthropic', 'openai'),
        )

    def test_missing_inbound(self):
        self.assertEqual(resolve_protocols({'then': {'protocol': 'openai'}}),
                         (None, 'openai'))


class ValidateRulesTests(unittest.TestCase):
    def _rule(self, **overrides):
        rule = {
            'name': 'test-rule',
            'when': {'protocol': 'anthropic'},
            'then': {'protocol': 'openai', 'host': 'example.com'},
        }
        rule.update(overrides)
        return rule

    def test_valid_rule(self):
        validate_rules([self._rule()])

    def test_missing_inbound_protocol(self):
        with self.assertRaisesRegex(ConfigError, 'missing required when.protocol'):
            validate_rules([{'name': 'r', 'when': {}, 'then': {}}])

    def test_unknown_inbound_protocol(self):
        with self.assertRaisesRegex(ConfigError, "when.protocol 'gemini'"):
            validate_rules([self._rule(when={'protocol': 'gemini'})])

    def test_unknown_outbound_protocol(self):
        with self.assertRaisesRegex(ConfigError, "then.protocol 'gemini'"):
            validate_rules([self._rule(then={'protocol': 'gemini'})])

    def test_missing_rule_name(self):
        with self.assertRaisesRegex(ConfigError, 'name is missing'):
            validate_rules([self._rule(name='')])

    def test_invalid_rule_name_characters(self):
        for name in ('bad name', 'bad/name', 'bad:name'):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ConfigError, 'invalid characters'):
                    validate_rules([self._rule(name=name)])

    def test_allowed_rule_name_characters(self):
        validate_rules([self._rule(name='a-Z_0.9')])

    def test_invalid_enabled_type(self):
        with self.assertRaisesRegex(ConfigError, 'enabled'):
            validate_rules([self._rule(enabled='yes')])

    def test_disabled_rule_is_still_validated(self):
        validate_rules([self._rule(enabled=False)])
