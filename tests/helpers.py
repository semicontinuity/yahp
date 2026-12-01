"""Comparison helpers that focus on protocol-agnostic semantics.

Wire formats differ in ways that do not change meaning (message ordering inside
a content list, OpenAI's string ``stop`` vs Anthropic's list, etc.).  The
helpers below normalise canonical objects so cross-protocol translation can be
asserted without encoding those incidental differences.
"""

import json

from canonical import (
    CanonicalRequest, CanonicalResponse, TextBlock, ToolUseBlock, ToolResultBlock,
    StreamStart, TextDelta, ToolCallStart, ToolCallDelta, UsageDelta, StreamDone,
)


def text_of(content) -> str:
    return ''.join(b.text for b in content if isinstance(b, TextBlock))


def tool_uses(content):
    return sorted(
        (b.id, b.name, json.dumps(b.input, sort_keys=True))
        for b in content if isinstance(b, ToolUseBlock)
    )


def tool_results(content):
    return sorted(
        (b.tool_use_id, b.content)
        for b in content if isinstance(b, ToolResultBlock)
    )


def normalize_usage(usage) -> dict:
    """Total prompt tokens make usage comparable across cache conventions."""
    return {
        'input_total': (usage.input_tokens + usage.cache_read_input_tokens
                        + usage.cache_creation_input_tokens),
        'output_tokens': usage.output_tokens,
    }


def normalize_request(req: CanonicalRequest) -> dict:
    messages = []
    for msg in req.messages:
        messages.append({
            'role': msg.role,
            'text': text_of(msg.content),
            'tool_uses': tool_uses(msg.content),
            'tool_results': tool_results(msg.content),
        })
    return {
        'model': req.model,
        'system': req.system,
        'tools': sorted(
            (t.name, t.description, json.dumps(t.input_schema, sort_keys=True))
            for t in req.tools
        ),
        'tool_choice': req.tool_choice,
        'stop_sequences': req.stop_sequences,
        'max_tokens': req.max_tokens,
        'temperature': req.temperature,
        'stream': req.stream,
        'extra': req.extra,
        'messages': messages,
    }


def normalize_response(resp: CanonicalResponse) -> dict:
    return {
        'id': resp.id,
        'model': resp.model,
        'text': text_of(resp.content),
        'tool_uses': tool_uses(resp.content),
        'stop_reason': resp.stop_reason,
        'stop_sequence': resp.stop_sequence,
        'usage': normalize_usage(resp.usage),
    }


def normalize_events(events, *, include_usage=True) -> list:
    """Turn canonical stream events into comparable tuples.

    ``ToolCallStart``/``ToolCallDelta`` share an index per protocol; remap them
    to the order in which tool calls first appeared so OpenAI's zero-based
    indices and Anthropic's block indices compare equal.
    """
    out = []
    tool_order: dict[int, int] = {}
    for event in events:
        if isinstance(event, StreamStart):
            entry = ('start', event.id, event.model)
            if include_usage:
                entry += (normalize_usage(event.usage),)
        elif isinstance(event, TextDelta):
            entry = ('text', event.text)
        elif isinstance(event, ToolCallStart):
            canonical_index = tool_order.setdefault(event.index, len(tool_order))
            entry = ('tool_start', canonical_index, event.id, event.name)
        elif isinstance(event, ToolCallDelta):
            canonical_index = tool_order.setdefault(event.index, len(tool_order))
            entry = ('tool_delta', canonical_index, event.partial_json)
        elif isinstance(event, UsageDelta):
            if not include_usage:
                continue
            entry = ('usage', normalize_usage(event.usage))
        elif isinstance(event, StreamDone):
            entry = ('done', event.stop_reason, event.stop_sequence)
            if include_usage:
                entry += (normalize_usage(event.usage),)
        else:  # pragma: no cover - guards against unhandled union members
            raise AssertionError(f'Unexpected stream event: {event!r}')
        out.append(entry)
    return out


def sse_data_lines(payload: bytes | str) -> list:
    """Return the ``data:`` payloads of an SSE byte/str stream."""
    if isinstance(payload, bytes):
        payload = payload.decode()
    return [line[6:] for line in payload.splitlines() if line.startswith('data: ')]


def sse_json_chunks(payload: bytes | str) -> list:
    return [json.loads(data) for data in sse_data_lines(payload) if data != '[DONE]']
