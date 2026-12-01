"""Translation matrix: every registered inbound -> outbound protocol pair.

These tests are what protects existing protocols when a new one is added: the
matrix grows automatically, so a new protocol must translate to and from every
existing protocol while preserving canonical semantics.
"""

import unittest

from strategies import REGISTRY
from tests.fixtures import FIXTURES
from tests.helpers import normalize_events, normalize_request, normalize_response


class TranslationMatrixTests(unittest.TestCase):
    def _pairs(self):
        names = sorted(REGISTRY)
        for inbound in names:
            for outbound in names:
                yield inbound, outbound

    def test_request_translation_preserves_semantics(self):
        for inbound, outbound in self._pairs():
            with self.subTest(inbound=inbound, outbound=outbound):
                source = REGISTRY[inbound].parse_request(FIXTURES[inbound]['request'])
                wire = REGISTRY[outbound].serialize_request(source)
                target = REGISTRY[outbound].parse_request(wire)
                self.assertEqual(normalize_request(source), normalize_request(target))

    def test_response_translation_preserves_semantics(self):
        for inbound, outbound in self._pairs():
            with self.subTest(inbound=inbound, outbound=outbound):
                # `inbound` is the protocol that will serialize the response and
                # `outbound` is the upstream protocol that produced it.
                source = REGISTRY[outbound].parse_response(FIXTURES[outbound]['response'])
                wire = REGISTRY[inbound].serialize_response(source)
                target = REGISTRY[inbound].parse_response(wire)
                self.assertEqual(normalize_response(source), normalize_response(target))

    def test_model_list_translation_preserves_ids(self):
        for inbound, outbound in self._pairs():
            with self.subTest(inbound=inbound, outbound=outbound):
                source = REGISTRY[outbound].parse_model_list(FIXTURES[outbound]['model_list'])
                wire = REGISTRY[inbound].serialize_model_list(source)
                target = REGISTRY[inbound].parse_model_list(wire)
                self.assertEqual([m.id for m in source.models],
                                 [m.id for m in target.models])

    def test_stream_translation_preserves_events(self):
        for inbound, outbound in self._pairs():
            with self.subTest(inbound=inbound, outbound=outbound):
                # Source events come from the upstream protocol.
                source = list(REGISTRY[outbound].iter_parse_stream(
                    iter(FIXTURES[outbound]['stream'].splitlines())))
                payload = b''.join(
                    REGISTRY[inbound].iter_serialize_stream(iter(source)))
                target = list(REGISTRY[inbound].iter_parse_stream(
                    iter(payload.decode().splitlines())))

                self.assertEqual(
                    normalize_events(source, include_usage=False),
                    normalize_events(target, include_usage=False),
                )
