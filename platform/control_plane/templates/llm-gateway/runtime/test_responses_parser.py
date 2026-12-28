import json
from copy import deepcopy
from pathlib import Path

import pytest

from ck_responses_parser import (
    MAX_BYTES,
    MAX_TOOL_BYTES,
    ResponsesShapeError,
    extract_output,
    extract_request,
)

CAPTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "codex_responses_0_180_0.json").read_text(encoding="utf-8")
)


@pytest.fixture
def explicit_request():
    request = deepcopy(CAPTURE["initial_request"])
    # Hypothetical protected profile. The shipped profile sends this include.
    del request["include"]
    return request


def test_extract_explicit_tool_round_trip(explicit_request):
    initial = extract_request(explicit_request)
    assert "Synthetic coding instructions." in initial
    assert "Call the pilot_echo MCP tool once, then say hello." in initial
    assert "mcp__ck_gateway" in initial
    assert "pilot_echo" in initial
    assert "Tools in the mcp__ck_gateway namespace." in initial
    assert "request_kind" in initial
    assert "turn" in initial

    explicit_request["input"] += deepcopy(CAPTURE["continuation_items"])
    before = deepcopy(explicit_request)
    assert any("synthetic tool result" in text for text in extract_request(explicit_request))
    assert explicit_request == before


def test_extract_completed_output_from_both_synthetic_sse_turns():
    for frames, expected in zip(CAPTURE["sse"], ("pilot_echo", "synthetic reply"), strict=True):
        events = [json.loads(frame.splitlines()[1].removeprefix("data: ")) for frame in frames]
        items = events[-1]["response"]["output"]
        assert items == [event["item"] for event in events if event["type"] == "response.output_item.done"]
        assert expected in extract_output(items)


def test_installed_profile_requests_encrypted_reasoning_even_with_store_false():
    request = deepcopy(CAPTURE["initial_request"])
    assert request["store"] is False
    for extra_items in ([], CAPTURE["continuation_items"]):
        request["input"] += extra_items
        assert not {"previous_response_id", "conversation"} & request.keys()
        with pytest.raises(ResponsesShapeError) as caught:
            extract_request(request)
        assert caught.value.code == "ck_guardrail_responses_encrypted_reasoning"
        assert caught.value.path == "include"


def test_replayed_reasoning_is_refused_in_both_directions(explicit_request):
    reasoning = deepcopy(CAPTURE["replayed_reasoning_item"])
    explicit_request["input"] += [reasoning, *CAPTURE["continuation_items"]]
    for parse, data in ((extract_request, explicit_request), (extract_output, [reasoning])):
        with pytest.raises(ResponsesShapeError) as caught:
            parse(data)
        assert caught.value.code == "ck_guardrail_responses_encrypted_reasoning"
        assert reasoning["encrypted_content"] not in str(caught.value)


def test_plain_text_request_and_assistant_history():
    request = {"model": "pilot-model", "input": "Synthetic prompt", "store": False, "include": []}
    assert "Synthetic prompt" in extract_request(request)
    request["instructions"] = "Synthetic instructions"
    request["input"] = [
        {"role": "assistant", "content": [{"type": "output_text", "text": "Synthetic prior reply"}]},
        {"role": "user", "content": "Synthetic follow-up"},
    ]
    assert {"Synthetic instructions", "Synthetic prior reply", "Synthetic follow-up"} <= set(extract_request(request))


def test_extract_decoded_schema_arguments_and_text_result(explicit_request):
    function = explicit_request["tools"][0]["tools"][0]
    function["parameters"] = {
        "type": "object",
        "properties": {
            "notes": {"type": "array", "items": {"type": "string", "description": "nested description"}},
            "mode": {"type": "string", "enum": ["synthetic enum"]},
        },
        "required": ["notes"],
        "additionalProperties": False,
    }
    call, result = deepcopy(CAPTURE["continuation_items"])
    call["arguments"] = r'{"notes":[{"key":"synthetic\targument"}]}'
    result["output"] = "synthetic string output"
    explicit_request["input"] += [call, result]
    text = extract_request(explicit_request)
    assert {
        "notes", "nested description", "synthetic enum", "key", "synthetic\targument", result["output"]
    } <= set(text)
    assert "synthetic\targument" in extract_output([call])


@pytest.mark.parametrize("state_key", ["previous_response_id", "conversation", "prompt", "context_management"])
def test_no_implicit_state_fields_even_when_null(explicit_request, state_key):
    explicit_request[state_key] = None
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_implicit_state") as caught:
        extract_request(explicit_request)
    assert caught.value.path == state_key


@pytest.mark.parametrize("store_value", [None, 0, True, "false"])
def test_store_must_be_explicitly_false(explicit_request, store_value):
    explicit_request["store"] = store_value
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_implicit_state"):
        extract_request(explicit_request)
    del explicit_request["store"]
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_implicit_state"):
        extract_request(explicit_request)


@pytest.mark.parametrize("kind", ["item_reference", "compaction", "compaction_summary"])
def test_no_implicit_items(explicit_request, kind):
    explicit_request["input"].append({"type": kind, "id": "synthetic"})
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_implicit_state"):
        extract_request(explicit_request)


@pytest.mark.parametrize(
    "changes",
    [
        {"input": []},
        {"input": [{"role": "user", "content": [{"type": "input_image", "image_url": "synthetic"}]}]},
        {"input": [{"role": "user", "content": [{"type": "input_text", "text": True}]}]},
        {"input": [{"role": "user", "content": [{"type": "input_text", "text": "visible", "hidden": "synthetic"}]}]},
        {"input": [{"type": "message", "role": "tool", "content": "synthetic"}]},
        {"input": [{"type": "reasoning", "summary": [], "content": None}]},
        {"input": [{"type": "function_call_output", "call_id": "orphan", "output": "synthetic"}]},
        {"tools": [{"type": "file_search", "vector_store_ids": ["synthetic"]}]},
        {"tools": [{"type": "namespace", "name": "n", "description": "synthetic", "tools": []}]},
        {"tools": [{"type": "function", "name": "f", "parameters": {"type": "object", "$ref": "synthetic"}}]},
        {"tool_choice": {"type": "file_search"}},
        {"tool_choice": {}},
        {"reasoning": {"summary": "auto", "extra": "synthetic"}},
        {"client_metadata": {"x-codex-turn-metadata": "{\"repeated\":0,\"repeated\":1}"}},
        {"include": "reasoning.encrypted_content"},
        {"include": ["file_search_call.results"]},
        {"background": False},
        {"stream": 1},
        {"input": "\ud800"},
    ],
)
def test_refuses_unapproved_shapes(explicit_request, changes):
    explicit_request.update(changes)
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_unsupported_shape"):
        extract_request(explicit_request)


@pytest.mark.parametrize("arguments", ["[]", "{", '{"key":1,"key":2}', '{"key":NaN}', '{"key":1e9999}', {}])
def test_tool_arguments_must_be_strict_json_objects(explicit_request, arguments):
    call, result = deepcopy(CAPTURE["continuation_items"])
    call["arguments"] = arguments
    explicit_request["input"] += [call, result]
    for parse, data in ((extract_request, explicit_request), (extract_output, [call])):
        with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_unsupported_shape"):
            parse(data)


@pytest.mark.parametrize("order", [(1, 0), (0,), (0, 0, 1), (0, 1, 1)])
def test_require_a_unique_explicit_call_before_each_result(explicit_request, order):
    items = CAPTURE["continuation_items"]
    explicit_request["input"] += [deepcopy(items[index]) for index in order]
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_unsupported_shape"):
        extract_request(explicit_request)


@pytest.mark.parametrize(
    "items",
    [
        [],
        [{"type": "message", "status": "in_progress", "role": "assistant", "content": "partial"}],
        [{"type": "message", "status": "completed", "role": "user", "content": "synthetic"}],
        [{"type": "message", "status": "completed", "role": "assistant", "content": [
            {"type": "output_text", "text": "synthetic", "annotations": [{"type": "file_citation"}]}
        ]}],
        [CAPTURE["continuation_items"][1]],
        [CAPTURE["continuation_items"][0], CAPTURE["continuation_items"][0]],
    ],
)
def test_refuses_partial_or_unsupported_output(items):
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_unsupported_shape"):
        extract_output(items)


def test_aggregate_payload_limit_counts_utf8_and_all_items(explicit_request):
    explicit_request["input"] = [
        {"role": "user", "content": "é" * (MAX_BYTES // 6)} for _ in range(4)
    ]
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_size_limit"):
        extract_request(explicit_request)

    items = [
        {"type": "message", "status": "completed", "role": "assistant",
         "content": [{"type": "output_text", "text": "é" * (MAX_BYTES // 6)}]}
        for _ in range(4)
    ]
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_size_limit"):
        extract_output(items)


def test_per_tool_and_depth_limits(explicit_request):
    call, result = deepcopy(CAPTURE["continuation_items"])
    call["arguments"] = json.dumps({"notes": "x" * MAX_TOOL_BYTES})
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_size_limit"):
        extract_output([call])

    call["arguments"] = '{"nested":' + "[" * 30 + "0" + "]" * 30 + "}"
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_size_limit"):
        extract_output([call])

    call["arguments"] = "{}"
    result["output"] = "x" * MAX_TOOL_BYTES
    explicit_request["input"] += [call, result]
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_size_limit"):
        extract_request(explicit_request)


def test_adjacent_text_fragments_are_scanned_together(explicit_request):
    explicit_request["input"][-1]["content"] = [
        {"type": "input_text", "text": "synthetic "},
        {"type": "input_text", "text": "joined"},
    ]
    assert {"synthetic ", "joined", "synthetic joined"} <= set(extract_request(explicit_request))


def test_aggregate_scanner_limit_includes_rejoined_text(explicit_request):
    explicit_request["input"][-1]["content"] = [
        {"type": "input_text", "text": "a" * (MAX_BYTES // 3)},
        {"type": "input_text", "text": "b" * (MAX_BYTES // 3)},
    ]
    with pytest.raises(ResponsesShapeError, match="ck_guardrail_responses_size_limit"):
        extract_request(explicit_request)
