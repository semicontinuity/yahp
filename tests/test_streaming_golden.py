"""Golden tests for protocol-specific streaming (SSE) output.

The matrix tests assert that translation preserves canonical semantics.  These
tests additionally pin down the wire shapes each protocol must emit, which the
semantic comparisons deliberately ignore (event names, chunk objects, usage
framing, ``[DONE]`` sentinels).
"""

import json
import unittest

from canonical import (
    CanonicalUsage,
    StreamDone,
    StreamStart,
    TextDelta,
    ToolCallDelta,
    ToolCallStart,
    UsageDelta,
)
from strategies import REGISTRY
from strategies.openai import _usage_from_openai
from tests.fixtures import ANTHROPIC_STREAM, OPENAI_STREAM
from tests.helpers import sse_data_lines, sse_json_chunks


def _anthropic_events():
    return list(REGISTRY['anthropic'].iter_parse_stream(iter(ANTHROPIC_STREAM.splitlines())))


def _openai_events():
    return list(REGISTRY['openai'].iter_parse_stream(iter(OPENAI_STREAM.splitlines())))


def _sse_names(payload: bytes) -> list[str]:
    return [line[7:] for line in payload.decode().splitlines()
            if line.startswith('event: ')]


class AnthropicStreamParsingTests(unittest.TestCase):
    def test_documented_event_flow_becomes_canonical_events(self):
        events = _anthropic_events()
        self.assertIsInstance(events[0], StreamStart)
        self.assertEqual(events[0].id, 'msg_01STREAM')
        self.assertEqual(events[0].usage.input_tokens, 25)
        self.assertEqual([e.text for e in events if isinstance(e, TextDelta)],
                         ['Let me ', 'check.'])
        starts = [e for e in events if isinstance(e, ToolCallStart)]
        self.assertEqual([(e.index, e.id, e.name) for e in starts],
                         [(1, 'toolu_02', 'get_weather')])
        deltas = [e for e in events if isinstance(e, ToolCallDelta)]
        self.assertEqual(''.join(e.partial_json for e in deltas),
                         '{"city": "Paris"}')
        self.assertIsInstance(events[-1], StreamDone)
        self.assertEqual(events[-1].stop_reason, 'tool_use')

    def test_message_delta_usage_is_reported(self):
        usage = [e for e in _anthropic_events() if isinstance(e, UsageDelta)]
        self.assertEqual(len(usage), 1)
        self.assertEqual(usage[0].usage.output_tokens, 19)

    def test_ping_events_do_not_produce_canonical_events(self):
        lines = ['event: ping', 'data: {"type": "ping"}', '']
        self.assertEqual(list(REGISTRY['anthropic'].iter_parse_stream(iter(lines))), [])


class OpenAIStreamParsingTests(unittest.TestCase):
    def test_documented_chunk_flow_becomes_canonical_events(self):
        events = _openai_events()
        self.assertIsInstance(events[0], StreamStart)
        self.assertEqual(events[0].id, 'chatcmpl-01STREAM')
        self.assertEqual([e.text for e in events if isinstance(e, TextDelta)],
                         ['Let me ', 'check.'])
        starts = [e for e in events if isinstance(e, ToolCallStart)]
        self.assertEqual([(e.index, e.id, e.name) for e in starts],
                         [(0, 'call_02', 'get_weather')])
        done = [e for e in events if isinstance(e, StreamDone)]
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0].stop_reason, 'tool_use')

    def test_usage_arrives_after_finish_reason(self):
        events = _openai_events()
        done_index = next(i for i, e in enumerate(events) if isinstance(e, StreamDone))
        usage_index = next(i for i, e in enumerate(events) if isinstance(e, UsageDelta))
        self.assertGreater(usage_index, done_index)
        self.assertEqual(events[usage_index].usage.input_tokens, 25)
        self.assertEqual(events[usage_index].usage.output_tokens, 19)

    def test_cached_prompt_tokens_are_split_out_of_input(self):
        usage = _usage_from_openai({
            'prompt_tokens': 100,
            'completion_tokens': 5,
            'prompt_tokens_details': {'cached_tokens': 40},
        })
        self.assertEqual(usage.input_tokens, 60)
        self.assertEqual(usage.cache_read_input_tokens, 40)
        self.assertEqual(usage.cache_creation_input_tokens, 0)
        self.assertEqual(usage.output_tokens, 5)


class AnthropicStreamSerializationTests(unittest.TestCase):
    def _serialize(self, events):
        return b''.join(REGISTRY['anthropic'].iter_serialize_stream(iter(events)))

    def test_emits_documented_event_sequence(self):
        payload = self._serialize(_anthropic_events())
        self.assertEqual(_sse_names(payload), [
            'message_start',
            'ping',
            'content_block_start',
            'content_block_delta',
            'content_block_delta',
            'content_block_stop',
            'content_block_start',
            'content_block_delta',
            'content_block_delta',
            'content_block_stop',
            'message_delta',
            'message_stop',
        ])

    def test_final_message_delta_carries_stop_reason_and_usage(self):
        chunks = sse_json_chunks(self._serialize(_anthropic_events()))
        final = next(c for c in chunks if c['type'] == 'message_delta')
        self.assertEqual(final['delta']['stop_reason'], 'tool_use')
        self.assertIsNone(final['delta']['stop_sequence'])
        self.assertEqual(final['usage']['output_tokens'], 19)

    def test_cache_usage_is_emitted_on_message_delta(self):
        usage = CanonicalUsage(
            input_tokens=10, output_tokens=3,
            cache_read_input_tokens=7, cache_creation_input_tokens=2,
        )
        payload = self._serialize([
            StreamStart(id='msg_x', model='claude', usage=CanonicalUsage(input_tokens=10)),
            UsageDelta(usage),
            StreamDone(stop_reason='end_turn'),
        ])
        final = next(c for c in sse_json_chunks(payload) if c['type'] == 'message_delta')
        self.assertEqual(final['usage'], {
            'input_tokens': 10,
            'cache_creation_input_tokens': 2,
            'cache_read_input_tokens': 7,
            'output_tokens': 3,
        })

    def test_only_done_triggers_message_stop(self):
        payload = self._serialize([
            StreamStart(id='msg_x', model='claude'),
            TextDelta('hi'),
        ])
        self.assertNotIn('message_stop', _sse_names(payload))


class OpenAIStreamSerializationTests(unittest.TestCase):
    def _serialize(self, events):
        return b''.join(REGISTRY['openai'].iter_serialize_stream(iter(events)))

    def test_emits_chunks_finish_reason_and_done_sentinel(self):
        payload = self._serialize(_anthropic_events())
        self.assertEqual(sse_data_lines(payload)[-1], '[DONE]')
        chunks = sse_json_chunks(payload)
        self.assertTrue(chunks)
        for chunk in chunks:
            self.assertEqual(chunk['object'], 'chat.completion.chunk')
            self.assertEqual(chunk['id'], 'msg_01STREAM')
            self.assertEqual(chunk['model'], 'claude-sonnet-4-20250514')

        finish = chunks[-1]
        self.assertEqual(finish['choices'][0]['finish_reason'], 'tool_calls')
        tool_starts = [
            c for c in chunks
            if c['choices'][0]['delta'].get('tool_calls', [{}])[0].get('function', {}).get('name')
        ]
        self.assertEqual(tool_starts[0]['choices'][0]['delta']['tool_calls'][0]['function']['name'],
                         'get_weather')

    def test_usage_delta_does_not_produce_a_usage_chunk(self):
        # Known limitation: the OpenAI serializer has no way to emit a trailing
        # usage chunk, so UsageDelta is currently dropped.
        payload = self._serialize(_anthropic_events())
        chunks = sse_json_chunks(payload)
        self.assertFalse(any('usage' in chunk for chunk in chunks))


class CrossProtocolStreamGoldenTests(unittest.TestCase):
    def test_anthropic_events_serialized_for_openai(self):
        payload = b''.join(REGISTRY['openai'].iter_serialize_stream(
            iter(_anthropic_events())))
        text = ''.join(
            c['choices'][0]['delta'].get('content') or ''
            for c in sse_json_chunks(payload)
        )
        self.assertEqual(text, 'Let me check.')
        self.assertEqual(sse_data_lines(payload)[-1], '[DONE]')

    def test_openai_events_serialized_for_anthropic(self):
        payload = b''.join(REGISTRY['anthropic'].iter_serialize_stream(
            iter(_openai_events())))
        names = _sse_names(payload)
        self.assertEqual(names[0], 'message_start')
        self.assertEqual(names[-1], 'message_stop')
        final = next(c for c in sse_json_chunks(payload) if c['type'] == 'message_delta')
        self.assertEqual(final['delta']['stop_reason'], 'tool_use')
        # Usage arrives *after* OpenAI's finish_reason chunk; the serializer
        # must still fold it into the final Anthropic message_delta.
        self.assertEqual(final['usage']['input_tokens'], 25)
        self.assertEqual(final['usage']['output_tokens'], 19)


if __name__ == '__main__':
    unittest.main()
