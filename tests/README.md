# Tests

The suite uses only the standard library's `unittest` (no pytest required) and
runs entirely offline against local fixtures and in-process HTTP servers.

From the repository root:

```bash
python3 -m unittest discover -s tests -v
```

It can also be run with pytest if available:

```bash
pytest tests
```

## Layout

| File | Purpose |
| --- | --- |
| `fixtures.py` | Real-world-shaped wire payloads and SSE streams, keyed by protocol. |
| `helpers.py` | Semantic normalisation (content-block ordering, usage cache conventions, tool-call indices) plus SSE helpers. |
| `test_strategy_conformance.py` | Ensures every registered protocol has fixtures and satisfies the full `Strategy` contract, including round trips and malformed input. |
| `test_translation_matrix.py` | Translates every registered inbound/outbound protocol pair and asserts canonical semantics are preserved. |
| `test_streaming_golden.py` | Pins protocol-specific SSE shapes: event names, chunk objects, usage framing, `[DONE]`, and cache-token handling. |
| `test_registry.py` | Registry lookups, protocol resolution, and rule validation. |
| `test_routing.py` | YAML config loading, `match_rule` (paths, models, scheme, header edits), and rule IDs. |
| `test_proxy_helpers.py` | Header stripping/auth handling and inbound→outbound path mapping. |
| `test_integration.py` | End-to-end proxy server tests against a fake upstream: passthrough, translation, streaming, model lists, and error paths. |

## Adding a protocol

The suite is designed so that adding a protocol does not require copying
generic tests:

1. Implement the strategy in `strategies/<name>.py` by subclassing
   `strategies.base.Strategy`.
2. Register it in `strategies/__init__.py`:

   ```python
   REGISTRY = {
       'anthropic': AnthropicStrategy(),
       'openai': OpenAIStrategy(),
       '<name>': NameStrategy(),
   }
   ```

3. Add documented, real-world-shaped fixtures to `tests/fixtures.py`:

   ```python
   FIXTURES['<name>'] = {
       'request': ...,       # non-streaming request body
       'response': ...,      # non-streaming response body
       'model_list': ...,    # /v1/models response
       'stream': ...,        # SSE text
       'extra_field': ...,   # a field the canonical hub does not model
   }
   ```

4. Run the suite. The conformance and translation-matrix tests automatically
   include the new protocol; a missing fixture fails the run with a clear
   message.

Add protocol-specific assertions only when the wire shape matters and the
semantic helpers intentionally abstract it away (for example, new event names
or usage framing). Put those in `test_streaming_golden.py`.

## Notes

Fixtures intentionally capture quirks of the real APIs transcribed from their
documentation:

- OpenAI emits a trailing usage-only chunk after `finish_reason` and may split
  cached prompt tokens out of `prompt_tokens`.
- Anthropic interleaves `ping` events and reports usage both at
  `message_start` and `message_delta`.
- Unknown request fields are carried through translation and surfaced as
  `CanonicalRequest.extra`.
