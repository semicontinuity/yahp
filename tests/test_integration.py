"""End-to-end tests: real proxy HTTP server in front of a fake upstream.

These exercise the full request lifecycle (routing, header forwarding,
translation, streaming, error handling) rather than calling strategies in
isolation.  A fake upstream records exactly what the proxy sent it.
"""

import contextlib
import io
import json
import logging
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
import yaml

from conversation_logger import ConversationLogger
from proxy import create_request_handler
from tests.fixtures import (
    ANTHROPIC_REQUEST, ANTHROPIC_RESPONSE, ANTHROPIC_STREAM,
    OPENAI_MODEL_LIST, OPENAI_REQUEST, OPENAI_RESPONSE, OPENAI_STREAM,
)
from yahp_common import Config


class _FakeUpstreamHandler(BaseHTTPRequestHandler):
    """Canned upstream API.  Records each request on ``server.requests``."""

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, data: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.requests.append({
            'method': 'GET', 'path': self.path,
            'headers': dict(self.headers), 'body': b'',
        })
        self._send(200, json.dumps(self.server.model_list_body).encode(),
                   'application/json')

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        raw = self.rfile.read(length) if length else b''
        self.server.requests.append({
            'method': 'POST', 'path': self.path,
            'headers': dict(self.headers), 'body': raw,
        })
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {}

        if payload.get('stream'):
            stream = ANTHROPIC_STREAM if self.path.endswith('/v1/messages') else OPENAI_STREAM
            self._send(200, stream.encode(), 'text/event-stream')
        elif self.path.endswith('/v1/messages'):
            self._send(200, json.dumps(ANTHROPIC_RESPONSE).encode(), 'application/json')
        elif self.path.endswith('/v1/chat/completions'):
            self._send(200, json.dumps(OPENAI_RESPONSE).encode(), 'application/json')
        else:
            self._send(200, json.dumps({
                'path': self.path, 'body': raw.decode(),
            }).encode(), 'application/json')


def _serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


class ProxyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

        # Upstream API.
        self.upstream = ThreadingHTTPServer(('127.0.0.1', 0), _FakeUpstreamHandler)
        self.upstream.requests = []
        self.upstream.model_list_body = OPENAI_MODEL_LIST
        self._upstream_thread = _serve(self.upstream)
        self.addCleanup(self._stop, self.upstream)

        host = f'127.0.0.1:{self.upstream.server_address[1]}'
        rules = [
            {
                'name': 'anthropic-to-openai',
                'when': {'path_prefix': '/proxy/', 'protocol': 'anthropic'},
                'then': {'host': host, 'path_prefix': '/', 'protocol': 'openai'},
            },
            {
                'name': 'openai-direct',
                'when': {'path_prefix': '/direct/', 'protocol': 'openai'},
                'then': {'host': host, 'path_prefix': '/'},
            },
        ]
        config_path = os.path.join(self._tmp.name, 'config.yaml')
        with open(config_path, 'w') as f:
            yaml.safe_dump({
                'rules': rules,
                'logs-path': os.path.join(self._tmp.name, 'logs'),
            }, f)
        config = Config(config_path)
        conv_logger = ConversationLogger(config.logs_path)

        # Proxy.
        self.proxy = ThreadingHTTPServer(
            ('127.0.0.1', 0), create_request_handler(config, conv_logger))
        self._proxy_thread = _serve(self.proxy)
        self.addCleanup(self._stop, self.proxy)
        self.base_url = f'http://127.0.0.1:{self.proxy.server_address[1]}'

    @staticmethod
    def _stop(server):
        server.shutdown()
        server.server_close()

    def _post(self, path, body, **headers):
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        return requests.post(
            self.base_url + path, data=payload, timeout=10,
            headers={'Content-Type': 'application/json', **headers},
        )

    def _last_upstream(self):
        return self.upstream.requests[-1]

    # --- non-streaming ---------------------------------------------------

    def test_unary_translation_request_and_response(self):
        response = self._post('/proxy/v1/messages', ANTHROPIC_REQUEST,
                              **{'x-api-key': 'sk-ant'})
        self.assertEqual(response.status_code, 200)
        body = response.json()

        self.assertEqual(body['type'], 'message')
        self.assertEqual(body['content'][0], {'type': 'text', 'text': 'It is sunny.'})
        self.assertEqual(body['content'][1]['type'], 'tool_use')
        self.assertEqual(body['content'][1]['input'], {'city': 'Paris'})
        self.assertEqual(body['stop_reason'], 'tool_use')
        self.assertEqual(body['usage'], {'input_tokens': 37, 'output_tokens': 12})

        sent = self._last_upstream()
        self.assertEqual(sent['method'], 'POST')
        self.assertEqual(sent['path'], '/v1/chat/completions')
        translated = json.loads(sent['body'])
        self.assertEqual(translated['model'], ANTHROPIC_REQUEST['model'])
        self.assertFalse(translated['stream'])
        self.assertEqual(translated['messages'][0]['role'], 'system')
        self.assertEqual(translated['tools'][0]['type'], 'function')
        self.assertEqual(sent['headers']['Content-Type'], 'application/json')

    def test_same_protocol_unary_is_verbatim(self):
        raw = json.dumps(OPENAI_REQUEST).encode()
        response = self._post('/direct/v1/chat/completions', raw,
                              Authorization='Bearer sk-oai')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), OPENAI_RESPONSE)

        sent = self._last_upstream()
        self.assertEqual(sent['path'], '/v1/chat/completions')
        self.assertEqual(sent['body'], raw)

    # --- streaming -------------------------------------------------------

    def test_streaming_translation(self):
        request = dict(ANTHROPIC_REQUEST, stream=True)
        response = self._post('/proxy/v1/messages', request,
                              **{'x-api-key': 'sk-ant'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('text/event-stream', response.headers['Content-Type'])

        names = [line[7:] for line in response.text.splitlines()
                 if line.startswith('event: ')]
        self.assertEqual(names[0], 'message_start')
        self.assertIn('message_stop', names)

        sent = self._last_upstream()
        self.assertEqual(sent['path'], '/v1/chat/completions')
        self.assertTrue(json.loads(sent['body'])['stream'])

    def test_same_protocol_streaming_is_verbatim(self):
        request = dict(OPENAI_REQUEST, stream=True)
        response = self._post('/direct/v1/chat/completions', request,
                              Authorization='Bearer sk-oai')
        self.assertEqual(response.status_code, 200)
        self.assertIn('text/event-stream', response.headers['Content-Type'])
        self.assertIn('data: [DONE]', response.text)
        self.assertIn('chat.completion.chunk', response.text)

    # --- model listing ---------------------------------------------------

    def test_model_list_translation(self):
        response = requests.get(self.base_url + '/proxy/v1/models', timeout=10,
                                headers={'x-api-key': 'sk-ant'})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual([m['id'] for m in body['data']],
                         [m['id'] for m in OPENAI_MODEL_LIST['data']])
        self.assertEqual(body['data'][0]['type'], 'model')
        self.assertIs(body['has_more'], False)

        sent = self._last_upstream()
        self.assertEqual(sent['method'], 'GET')
        self.assertEqual(sent['path'], '/v1/models')

    # --- passthrough and errors -----------------------------------------

    def test_unknown_endpoint_passes_through_verbatim(self):
        raw = b'{"input": "hello"}'
        response = self._post('/proxy/v1/embeddings', raw,
                              **{'x-api-key': 'sk-ant'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            'path': '/v1/embeddings', 'body': raw.decode(),
        })
        self.assertEqual(self._last_upstream()['path'], '/v1/embeddings')

    def test_invalid_json_is_rejected_before_forwarding(self):
        response = self._post('/proxy/v1/messages', b'{not json',
                              **{'x-api-key': 'sk-ant'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Invalid JSON request body', response.text)
        self.assertEqual(self.upstream.requests, [])

    def test_structurally_malformed_request_is_rejected(self):
        response = self._post('/proxy/v1/messages',
                              {'model': 'x', 'messages': 'nope'},
                              **{'x-api-key': 'sk-ant'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Malformed request', response.text)
        self.assertEqual(self.upstream.requests, [])

    def test_no_matching_rule_returns_404(self):
        response = self._post('/nowhere/v1/messages', {'model': 'x', 'messages': []})
        self.assertEqual(response.status_code, 404)
        self.assertIn('No matching rule', response.text)
        self.assertEqual(self.upstream.requests, [])


if __name__ == '__main__':
    unittest.main()
