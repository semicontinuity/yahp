"""Protocol conformance suite.

Every strategy registered in ``strategies.REGISTRY`` is exercised through the
complete ``Strategy`` contract using the wire samples in ``tests.fixtures``.
The test is deliberately protocol-agnostic: adding a protocol means adding a
fixture, not writing a new copy of these assertions.
"""

import unittest

from strategies import REGISTRY, available_protocols
from strategies.base import (
    Strategy, MalformedRequestError, OP_MESSAGES, OP_MODELS, OP_OTHER,
)
from tests.fixtures import FIXTURES
from tests.helpers import normalize_events, normalize_request, normalize_response


class FixtureCoverageTests(unittest.TestCase):
    def test_every_registered_protocol_has_fixtures(self):
        missing = set(available_protocols()) - set(FIXTURES)
        self.assertEqual(
            missing, set(),
            'Registered protocols need wire fixtures in tests/fixtures.py: '
            f'{sorted(missing)}',
        )

    def test_no_stale_fixtures(self):
        stale = set(FIXTURES) - set(REGISTRY)
        self.assertEqual(
            stale, set(),
            f'Fixtures exist for unregistered protocols: {sorted(stale)}',
        )


class StrategyContractTests(unittest.TestCase):
    def test_all_strategies_implement_the_abstract_contract(self):
        for name, strategy in REGISTRY.items():
            with self.subTest(protocol=name):
                self.assertIsInstance(strategy, Strategy)
                self.assertEqual(strategy.name, name)
                for method in (
                    'classify', 'endpoint_suffix', 'parse_request',
                    'serialize_request', 'parse_response', 'serialize_response',
                    'iter_parse_stream', 'iter_serialize_stream',
                    'parse_model_list', 'serialize_model_list',
                ):
                    self.assertTrue(callable(getattr(strategy, method, None)), method)


class EndpointTests(unittest.TestCase):
    def test_operations_map_to_their_endpoint_suffix(self):
        for name, strategy in REGISTRY.items():
            with self.subTest(protocol=name):
                for operation in (OP_MESSAGES, OP_MODELS):
                    suffix = strategy.endpoint_suffix(operation)
                    self.assertTrue(suffix.startswith('/'), suffix)
                    self.assertEqual(strategy.classify(suffix), operation)
                    self.assertEqual(strategy.classify('/tenant' + suffix), operation)
                    self.assertEqual(strategy.classify(suffix + '?beta=true'), operation)

    def test_unknown_path_is_other(self):
        for name, strategy in REGISTRY.items():
            with self.subTest(protocol=name):
                self.assertEqual(strategy.classify('/v1/embeddings'), OP_OTHER)
                self.assertEqual(strategy.endpoint_suffix(OP_OTHER), '')


class RequestRoundTripTests(unittest.TestCase):
    def test_request_round_trips_through_canonical(self):
        for name, strategy in REGISTRY.items():
            fixture = FIXTURES[name]
            with self.subTest(protocol=name):
                canonical = strategy.parse_request(fixture['request'])
                wire = strategy.serialize_request(canonical)
                reparsed = strategy.parse_request(wire)

                self.assertEqual(normalize_request(canonical), normalize_request(reparsed))
                self.assertEqual(canonical.stream, fixture['request']['stream'])
                self.assertEqual(canonical.model, fixture['request']['model'])
                # Unknown fields must survive translation and be surfaced as extra.
                self.assertIn(fixture['extra_field'], canonical.extra)

    def test_malformed_requests_are_rejected(self):
        for name, strategy in REGISTRY.items():
            with self.subTest(protocol=name, case='non_object'):
                with self.assertRaises(MalformedRequestError):
                    strategy.parse_request(['not', 'an', 'object'])
            with self.subTest(protocol=name, case='messages_not_list'):
                with self.assertRaises(MalformedRequestError):
                    strategy.parse_request({'model': 'x', 'messages': 'nope'})


class ResponseRoundTripTests(unittest.TestCase):
    def test_response_round_trips_through_canonical(self):
        for name, strategy in REGISTRY.items():
            fixture = FIXTURES[name]
            with self.subTest(protocol=name):
                canonical = strategy.parse_response(fixture['response'])
                wire = strategy.serialize_response(canonical)
                reparsed = strategy.parse_response(wire)

                self.assertEqual(normalize_response(canonical), normalize_response(reparsed))
                self.assertTrue(canonical.id)
                self.assertTrue(canonical.model)
                self.assertIsNotNone(canonical.stop_reason)


class ModelListRoundTripTests(unittest.TestCase):
    def test_model_list_round_trips_through_canonical(self):
        for name, strategy in REGISTRY.items():
            fixture = FIXTURES[name]
            with self.subTest(protocol=name):
                canonical = strategy.parse_model_list(fixture['model_list'])
                wire = strategy.serialize_model_list(canonical)
                reparsed = strategy.parse_model_list(wire)

                self.assertEqual([m.id for m in canonical.models],
                                 [m.id for m in reparsed.models])


class StreamRoundTripTests(unittest.TestCase):
    def test_stream_round_trips_through_canonical(self):
        for name, strategy in REGISTRY.items():
            fixture = FIXTURES[name]
            with self.subTest(protocol=name):
                first = list(strategy.iter_parse_stream(iter(fixture['stream'].splitlines())))
                payload = b''.join(strategy.iter_serialize_stream(iter(first)))
                second = list(strategy.iter_parse_stream(iter(payload.decode().splitlines())))

                self.assertTrue(first, 'fixture should yield canonical events')
                # Usage framing differs (OpenAI sends usage after finish and has
                # no separate usage event when re-serialized); compare content.
                self.assertEqual(normalize_events(first, include_usage=False),
                                 normalize_events(second, include_usage=False))

    def test_stream_parser_ignores_unknown_and_malformed_lines(self):
        for name, strategy in REGISTRY.items():
            with self.subTest(protocol=name):
                bogus = [': comment', 'event: unknown_event', 'data: not-json',
                         'data: {"type": "unknown", "mystery": true}', '']
                self.assertEqual(list(strategy.iter_parse_stream(iter(bogus))), [])
