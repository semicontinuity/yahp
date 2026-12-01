"""Wire-format fixtures for every registered protocol.

Adding support for a new protocol is a two-step process:

1. Implement the strategy and register it in ``strategies/__init__.py``.
2. Add an entry here using documented, real-world-shaped payloads.

``tests/test_strategy_conformance.py`` asserts that every registered protocol
has a fixture (and that every fixture belongs to a registered protocol), so a
new protocol cannot be added without wire samples that exercise the whole
``Strategy`` contract.  See ``tests/README.md`` for details.
"""

# --- Anthropic Messages API -------------------------------------------------

ANTHROPIC_REQUEST = {
    'model': 'claude-sonnet-4-20250514',
    'max_tokens': 1024,
    'system': 'You are a concise weather assistant.',
    'temperature': 0.2,
    'stop_sequences': ['END'],
    'tool_choice': {'type': 'auto'},
    'tools': [
        {
            'name': 'get_weather',
            'description': 'Get the current weather for a city.',
            'input_schema': {
                'type': 'object',
                'properties': {'city': {'type': 'string'}},
                'required': ['city'],
            },
        }
    ],
    'messages': [
        {'role': 'user', 'content': 'What is the weather in Paris?'},
        {
            'role': 'assistant',
            'content': [
                {'type': 'text', 'text': 'Let me check.'},
                {
                    'type': 'tool_use',
                    'id': 'toolu_01',
                    'name': 'get_weather',
                    'input': {'city': 'Paris'},
                },
            ],
        },
        {
            'role': 'user',
            'content': [
                {
                    'type': 'tool_result',
                    'tool_use_id': 'toolu_01',
                    'content': [{'type': 'text', 'text': 'Sunny, 21C'}],
                }
            ],
        },
    ],
    'stream': False,
    # Unknown to the canonical hub, must be forwarded as-is.
    'metadata': {'user_id': 'user_123'},
}

ANTHROPIC_RESPONSE = {
    'id': 'msg_01ABC',
    'type': 'message',
    'role': 'assistant',
    'model': 'claude-sonnet-4-20250514',
    'content': [
        {'type': 'text', 'text': 'It is sunny.'},
        {
            'type': 'tool_use',
            'id': 'toolu_01',
            'name': 'get_weather',
            'input': {'city': 'Paris'},
        },
    ],
    'stop_reason': 'tool_use',
    'stop_sequence': None,
    'usage': {'input_tokens': 37, 'output_tokens': 12},
}

ANTHROPIC_MODEL_LIST = {
    'data': [
        {
            'type': 'model',
            'id': 'claude-sonnet-4-20250514',
            'display_name': 'Claude Sonnet 4',
            'created_at': '2025-05-14T00:00:00Z',
        },
        {
            'type': 'model',
            'id': 'claude-haiku-4-5-20251001',
            'display_name': 'Claude Haiku 4.5',
            'created_at': '2025-10-01T00:00:00Z',
        },
    ],
    'has_more': False,
    'first_id': 'claude-sonnet-4-20250514',
    'last_id': 'claude-haiku-4-5-20251001',
}

# Shaped after the documented event flow: message_start, content blocks
# (start/delta/stop), message_delta, message_stop, with ping events interleaved.
ANTHROPIC_STREAM = """\
event: message_start
data: {"type": "message_start", "message": {"id": "msg_01STREAM", "type": "message", "role": "assistant", "content": [], "model": "claude-sonnet-4-20250514", "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 25, "output_tokens": 1}}}

event: content_block_start
data: {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}

event: ping
data: {"type": "ping"}

event: content_block_delta
data: {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Let me "}}

event: content_block_delta
data: {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "check."}}

event: content_block_stop
data: {"type": "content_block_stop", "index": 0}

event: content_block_start
data: {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_02", "name": "get_weather", "input": {}}}

event: content_block_delta
data: {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\\"city\\":"}}

event: content_block_delta
data: {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": " \\"Paris\\"}"}}

event: content_block_stop
data: {"type": "content_block_stop", "index": 1}

event: message_delta
data: {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": null}, "usage": {"output_tokens": 19}}

event: message_stop
data: {"type": "message_stop"}
"""

# --- OpenAI Chat Completions API --------------------------------------------

OPENAI_REQUEST = {
    'model': 'gpt-4o',
    'max_tokens': 512,
    'temperature': 0.5,
    'stop': ['END'],
    'tool_choice': 'required',
    'tools': [
        {
            'type': 'function',
            'function': {
                'name': 'get_weather',
                'description': 'Get the current weather for a city.',
                'parameters': {
                    'type': 'object',
                    'properties': {'city': {'type': 'string'}},
                    'required': ['city'],
                },
            },
        }
    ],
    'messages': [
        {'role': 'system', 'content': 'You are a concise weather assistant.'},
        {'role': 'user', 'content': 'What is the weather in Paris?'},
        {
            'role': 'assistant',
            'content': 'Let me check.',
            'tool_calls': [
                {
                    'id': 'call_01',
                    'type': 'function',
                    'function': {
                        'name': 'get_weather',
                        'arguments': '{"city": "Paris"}',
                    },
                }
            ],
        },
        {'role': 'tool', 'tool_call_id': 'call_01', 'content': 'Sunny, 21C'},
    ],
    'stream': False,
    # Unknown to the canonical hub, must be forwarded as-is.
    'parallel_tool_calls': True,
}

OPENAI_RESPONSE = {
    'id': 'chatcmpl-01ABC',
    'object': 'chat.completion',
    'created': 1748000000,
    'model': 'gpt-4o',
    'choices': [
        {
            'index': 0,
            'message': {
                'role': 'assistant',
                'content': 'It is sunny.',
                'tool_calls': [
                    {
                        'id': 'call_01',
                        'type': 'function',
                        'function': {
                            'name': 'get_weather',
                            'arguments': '{"city": "Paris"}',
                        },
                    }
                ],
            },
            'finish_reason': 'tool_calls',
        }
    ],
    'usage': {'prompt_tokens': 37, 'completion_tokens': 12, 'total_tokens': 49},
}

OPENAI_MODEL_LIST = {
    'object': 'list',
    'data': [
        {'id': 'gpt-4o', 'object': 'model', 'created': 1715367049, 'owned_by': 'openai'},
        {'id': 'gpt-4o-mini', 'object': 'model', 'created': 1721172741, 'owned_by': 'openai'},
    ],
}

# Shaped after Chat Completions streaming chunks, including the final usage
# chunk sent when ``stream_options.include_usage`` is enabled and ``[DONE]``.
OPENAI_STREAM = """\
data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": null}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"content": "Let me "}, "finish_reason": null}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"content": "check."}, "finish_reason": null}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_02", "type": "function", "function": {"name": "get_weather", "arguments": ""}}]}, "finish_reason": null}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "{\\"city\\":"}}]}, "finish_reason": null}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": " \\"Paris\\"}"}}]}, "finish_reason": null}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}

data: {"id": "chatcmpl-01STREAM", "object": "chat.completion.chunk", "created": 1748000000, "model": "gpt-4o", "choices": [], "usage": {"prompt_tokens": 25, "completion_tokens": 19, "total_tokens": 44}}

data: [DONE]
"""

# --- Registry ---------------------------------------------------------------

FIXTURES = {
    'anthropic': {
        'request': ANTHROPIC_REQUEST,
        'response': ANTHROPIC_RESPONSE,
        'model_list': ANTHROPIC_MODEL_LIST,
        'stream': ANTHROPIC_STREAM,
        'extra_field': 'metadata',
    },
    'openai': {
        'request': OPENAI_REQUEST,
        'response': OPENAI_RESPONSE,
        'model_list': OPENAI_MODEL_LIST,
        'stream': OPENAI_STREAM,
        'extra_field': 'parallel_tool_calls',
    },
}
