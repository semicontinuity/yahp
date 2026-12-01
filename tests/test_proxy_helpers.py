"""Unit tests for the proxy's header/path translation helpers.

These helpers carry the wire-level plumbing that sits around the protocol
strategies: auth normalization and endpoint-path mapping.  They are pure
functions, so they can be tested without starting an HTTP server.
"""

import unittest

from proxy import (
    HOP_BY_HOP,
    build_translated_headers,
    build_upstream_path,
    extract_credential,
    strip_pseudo_and_hop,
)
from strategies import REGISTRY
from strategies.base import OP_MESSAGES, OP_MODELS, OP_OTHER


class StripPseudoAndHopTests(unittest.TestCase):
    def test_drops_pseudo_headers(self):
        headers = {':path': '/v1/messages', ':method': 'POST', 'x-real': 'yes'}
        self.assertEqual(strip_pseudo_and_hop(headers), {'x-real': 'yes'})

    def test_drops_hop_by_hop_headers_case_insensitively(self):
        headers = {name.upper(): 'x' for name in HOP_BY_HOP}
        headers.update({'Content-Type': 'application/json', 'X-Keep': '1'})
        self.assertEqual(
            strip_pseudo_and_hop(headers),
            {'Content-Type': 'application/json', 'X-Keep': '1'},
        )

    def test_is_case_preserving(self):
        headers = {'Anthropic-Version': '2023-06-01'}
        self.assertEqual(strip_pseudo_and_hop(headers), headers)


class ExtractCredentialTests(unittest.TestCase):
    def test_x_api_key(self):
        self.assertEqual(extract_credential({'x-api-key': 'sk-ant'}), 'sk-ant')

    def test_authorization_bearer(self):
        self.assertEqual(
            extract_credential({'Authorization': 'Bearer sk-oai'}), 'sk-oai')

    def test_bearer_prefix_is_case_insensitive(self):
        self.assertEqual(
            extract_credential({'authorization': 'bearer sk-oai'}), 'sk-oai')

    def test_x_api_key_wins_over_authorization(self):
        self.assertEqual(
            extract_credential({'x-api-key': 'a', 'Authorization': 'Bearer b'}), 'a')

    def test_missing_or_non_bearer_returns_none(self):
        self.assertIsNone(extract_credential({}))
        self.assertIsNone(extract_credential({'Authorization': 'Basic abc'}))


class BuildTranslatedHeadersTests(unittest.TestCase):
    def test_explicit_x_api_key_is_preserved(self):
        # Auth headers present on the forwarded request are treated as
        # rule-provided and are restored after stripping.
        headers = build_translated_headers(
            {'x-api-key': 'sk-ant', 'anthropic-version': '2023-06-01'},
            outbound_name='openai', target_host='api.openai.com', body_len=10,
        )
        self.assertEqual(headers['x-api-key'], 'sk-ant')
        self.assertEqual(headers['anthropic-version'], '2023-06-01')
        self.assertEqual(headers['Host'], 'api.openai.com')
        self.assertEqual(headers['Content-Type'], 'application/json')
        self.assertEqual(headers['Content-Length'], '10')

    def test_explicit_authorization_is_preserved(self):
        headers = build_translated_headers(
            {'Authorization': 'Bearer sk-oai'},
            outbound_name='anthropic', target_host='api.anthropic.com', body_len=5,
        )
        self.assertEqual(headers['Authorization'], 'Bearer sk-oai')
        self.assertEqual(headers['Content-Length'], '5')

    def test_multiple_explicit_auth_headers_are_preserved(self):
        headers = build_translated_headers(
            {'x-api-key': 'explicit', 'Authorization': 'Bearer also-explicit'},
            outbound_name='openai', target_host='example.com', body_len=0,
        )
        self.assertEqual(headers['x-api-key'], 'explicit')
        self.assertEqual(headers['Authorization'], 'Bearer also-explicit')

    def test_credential_is_restyled_when_case_does_not_match_explicit_lookup(self):
        # The "explicit header" check is case-sensitive.  A differently-cased
        # x-api-key therefore falls through to credential derivation, which
        # restyles it for the outbound protocol.
        headers = build_translated_headers(
            {'X-Api-Key': 'sk-ant'},
            outbound_name='openai', target_host='api.openai.com', body_len=0,
        )
        self.assertEqual(headers['Authorization'], 'Bearer sk-ant')
        self.assertNotIn('X-Api-Key', headers)

    def test_hop_and_protocol_specific_headers_are_dropped(self):
        headers = build_translated_headers(
            {':path': '/v1/messages', 'Connection': 'keep-alive',
             'anthropic-beta': 'tools-2024', 'Content-Type': 'text/plain',
             'X-Custom': 'kept'},
            outbound_name='openai', target_host='example.com', body_len=2,
        )
        self.assertNotIn(':path', headers)
        self.assertNotIn('Connection', headers)
        self.assertNotIn('anthropic-beta', headers)
        self.assertEqual(headers['Content-Type'], 'application/json')
        self.assertEqual(headers['X-Custom'], 'kept')


class BuildUpstreamPathTests(unittest.TestCase):
    def setUp(self):
        self.anthropic = REGISTRY['anthropic']
        self.openai = REGISTRY['openai']

    def test_same_protocol_path_is_unchanged(self):
        self.assertEqual(
            build_upstream_path('/proxy/v1/messages', self.anthropic,
                                self.anthropic, OP_MESSAGES),
            '/proxy/v1/messages',
        )

    def test_unknown_operation_path_is_unchanged(self):
        self.assertEqual(
            build_upstream_path('/proxy/v1/embeddings', self.anthropic,
                                self.openai, OP_OTHER),
            '/proxy/v1/embeddings',
        )

    def test_messages_suffix_is_translated_and_prefix_preserved(self):
        self.assertEqual(
            build_upstream_path('/proxy/anthropic/v1/messages', self.anthropic,
                                self.openai, OP_MESSAGES),
            '/proxy/anthropic/v1/chat/completions',
        )

    def test_query_string_is_preserved(self):
        self.assertEqual(
            build_upstream_path('/v1/messages?beta=true', self.anthropic,
                                self.openai, OP_MESSAGES),
            '/v1/chat/completions?beta=true',
        )

    def test_models_suffix_is_translated(self):
        self.assertEqual(
            build_upstream_path('/v1/models', self.openai,
                                self.anthropic, OP_MODELS),
            '/v1/models',
        )

    def test_path_without_known_suffix_is_left_alone(self):
        self.assertEqual(
            build_upstream_path('/totally/custom', self.anthropic,
                                self.openai, OP_MESSAGES),
            '/totally/custom',
        )


if __name__ == '__main__':
    unittest.main()
