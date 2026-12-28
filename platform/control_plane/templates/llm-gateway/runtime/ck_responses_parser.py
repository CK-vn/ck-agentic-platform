"""Extract scanner text for the protected, explicit-input Responses subset.

Pass the original JSON request as a decoded object to `extract_request`, before
any model/provider transformation. Pass a complete, reconciled output item list
to `extract_output`. Both return immutable text segments in traversal order or
raise `ResponsesShapeError` with a payload-free code and field path. Scan every
segment before allowing the request or releasing any output. This parser never
rewrites payload fields. Refuse when a masking verdict cannot be applied safely.

The caller owns raw body limits, strict wire JSON/SSE decoding, and proving the
exact upstream uses only explicit context, including any state-bearing headers.
For SSE, bound the full stream and
validate the envelope, all events and deltas against the completed output before
passing items here. Scanning only response.completed would leave earlier frames
unchecked. Only release the stream after the complete output receives a verdict.
"""

from __future__ import annotations

import json
import re
from typing import Any, NoReturn

MAX_BYTES = 128 * 1024
MAX_TOOL_BYTES = 32 * 1024
MAX_DEPTH = 24

_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_STATE_FIELDS = ("previous_response_id", "conversation", "prompt", "context_management")
_REQUEST_FIELDS = {
    "model", "instructions", "input", "stream", "store", "tools", "tool_choice",
    "parallel_tool_calls", "include", "reasoning", "prompt_cache_key", "client_metadata",
}
_CODEX_METADATA = {
    "originator", "root_turn_id", "session_id", "thread_id", "turn_id",
    "x-codex-installation-id", "x-codex-turn-metadata", "x-codex-window-id",
}


class ResponsesShapeError(ValueError):
    def __init__(self, reason: str, path: str):
        self.code = f"ck_guardrail_responses_{reason}"
        self.path = path
        super().__init__(f"{self.code} at {path}")


def _require(condition: object, path: str) -> None:
    if not condition:
        raise ResponsesShapeError("unsupported_shape", path)


def _bounded_json(value: object, path: str, limit: int = MAX_BYTES) -> None:
    """Bound compact UTF-8 JSON, including structural and non-scanner fields."""
    remaining = limit

    def charge(size: int) -> None:
        nonlocal remaining
        remaining -= size
        if remaining < 0:
            raise ResponsesShapeError("size_limit", path)

    def visit(node: object, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise ResponsesShapeError("size_limit", path)
        if isinstance(node, dict):
            charge(2 + len(node) + max(0, len(node) - 1))
            for key, child in node.items():
                _require(isinstance(key, str), path)
                visit(key, depth + 1)
                visit(child, depth + 1)
        elif isinstance(node, list):
            charge(2 + max(0, len(node) - 1))
            for child in node:
                visit(child, depth + 1)
        else:
            _require(node is None or isinstance(node, (str, bool, int, float)), path)
            if isinstance(node, str) and len(node) > remaining:
                raise ResponsesShapeError("size_limit", path)
            try:
                encoded = json.dumps(node, ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError):
                raise ResponsesShapeError("unsupported_shape", path) from None
            charge(len(encoded))

    visit(value, 0)


def _object(value: object, path: str, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or not value.keys() <= fields:
        raise ResponsesShapeError("unsupported_shape", path)
    return value


def _text(value: object, path: str) -> str:
    if not isinstance(value, str):
        raise ResponsesShapeError("unsupported_shape", path)
    return value


def _token(value: object, path: str, pattern: re.Pattern[str] = _ID) -> str:
    text = _text(value, path)
    _require(pattern.fullmatch(text), path)
    return text


def _json_object(value: object, path: str) -> dict[str, Any]:
    _bounded_json(value, path, MAX_TOOL_BYTES)
    wire = _text(value, path)

    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(values)
        _require(len(result) == len(values), path)
        return result

    def reject_constant(_: str) -> NoReturn:
        raise ResponsesShapeError("unsupported_shape", path)

    try:
        parsed: object = json.loads(wire, object_pairs_hook=pairs, parse_constant=reject_constant)
    except RecursionError:
        raise ResponsesShapeError("size_limit", path) from None
    except ValueError:
        raise ResponsesShapeError("unsupported_shape", path) from None
    if not isinstance(parsed, dict):
        raise ResponsesShapeError("unsupported_shape", path)
    _bounded_json(parsed, path, MAX_TOOL_BYTES)
    return parsed


def _json_text(value: Any, texts: list[str]) -> None:
    """Keep decoded keys and values visible even when JSON escaped on the wire."""
    if isinstance(value, dict):
        for key, child in value.items():
            texts.append(key)
            _json_text(child, texts)
    elif isinstance(value, list):
        for child in value:
            _json_text(child, texts)
    else:
        texts.append(value if isinstance(value, str) else json.dumps(value))


def _schema(value: Any, *, root: bool = False) -> None:
    path = "tools.parameters"
    common = {"type", "description"}
    _require(isinstance(value, dict), path)
    kind = value.get("type")
    if root:
        _require(kind == "object", path)
    if "description" in value:
        _text(value["description"], path)

    if kind == "object":
        schema = _object(value, path, common | {"properties", "required", "additionalProperties"})
        properties = schema.get("properties", {})
        _require(isinstance(properties, dict), path)
        if "required" in schema:
            required = schema["required"]
            _require(isinstance(required, list) and all(
                isinstance(name, str) and name in properties for name in required
            ), path)
            _require(len(set(required)) == len(required), path)
        if "additionalProperties" in schema:
            _require(isinstance(schema["additionalProperties"], bool), path)
        for name, child in properties.items():
            _require(name, path)
            _schema(child)
    elif kind == "array":
        schema = _object(value, path, common | {"items"})
        _schema(schema.get("items"))
    else:
        scalar_types = {"string": (str,), "boolean": (bool,), "integer": (int,), "number": (int, float)}
        _require(isinstance(kind, str) and kind in scalar_types, path)
        schema = _object(value, path, common | {"enum"})
        if "enum" in schema:
            values = schema["enum"]
            _require(isinstance(values, list) and values and
                     all(type(option) in scalar_types[kind] for option in values), path)


def _tools(value: Any, texts: list[str], *, namespaced: bool = False) -> None:
    path = "tools"
    _require(isinstance(value, list) and (value or not namespaced), path)
    names: set[str] = set()
    for raw in value:
        _require(isinstance(raw, dict), path)
        name = _token(raw.get("name"), path, _NAME)
        _require(name not in names, path)
        names.add(name)
        texts.append(name)
        if "description" in raw:
            texts.append(_text(raw["description"], path))
        if raw.get("type") == "namespace" and not namespaced:
            tool = _object(raw, path, {"type", "name", "description", "tools"})
            _tools(tool.get("tools"), texts, namespaced=True)
        else:
            tool = _object(raw, path, {"type", "name", "description", "parameters", "strict"})
            _require(tool.get("type") == "function", path)
            if "strict" in tool:
                _require(isinstance(tool["strict"], bool), path)
            _schema(tool.get("parameters"), root=True)
            _json_text(tool["parameters"], texts)


def _content(value: Any, kind: str, path: str, *, allow_string: bool) -> list[str]:
    if allow_string and isinstance(value, str):
        return [value]
    _require(isinstance(value, list) and value, path)
    pieces = []
    for part in value:
        fields = {"type", "text", "annotations"} if kind == "output_text" else {"type", "text"}
        block = _object(part, path, fields)
        _require(block.get("type") == kind and block.get("annotations", []) == [], path)
        pieces.append(_text(block.get("text"), path))
    if len(pieces) > 1:
        pieces.append("".join(pieces))
    return pieces


def _items(value: Any, texts: list[str], *, output: bool) -> None:
    path = "output" if output else "input"
    _require(isinstance(value, list) and value, path)
    calls: set[str] = set()
    pending: set[str] = set()
    for raw in value:
        _require(isinstance(raw, dict), path)
        kind = raw.get("type", "message")
        if kind in ("item_reference", "compaction", "compaction_summary"):
            raise ResponsesShapeError("implicit_state", path)
        if kind == "reasoning" and "encrypted_content" in raw:
            raise ResponsesShapeError("encrypted_reasoning", path)
        if "id" in raw:
            _token(raw["id"], path)
        if output or "status" in raw:
            _require(raw.get("status") == "completed", path)

        if kind == "message":
            item = _object(raw, path, {"type", "id", "status", "role", "content"})
            role = item.get("role")
            if output:
                _require(raw.get("type") == "message" and role == "assistant", path)
            else:
                _require(role in ("system", "developer", "user", "assistant"), path)
            block_kind = "output_text" if role == "assistant" else "input_text"
            texts.extend(_content(item.get("content"), block_kind, path, allow_string=not output))
        elif kind == "function_call":
            item = _object(raw, path, {"type", "id", "status", "call_id", "name", "namespace", "arguments"})
            call_id = _token(item.get("call_id"), path)
            _require(call_id not in calls, path)
            calls.add(call_id)
            pending.add(call_id)
            if "namespace" in item:
                texts.append(_token(item["namespace"], path, _NAME))
            texts.append(_token(item.get("name"), path, _NAME))
            _json_text(_json_object(item.get("arguments"), f"{path}.arguments"), texts)
        elif kind == "function_call_output" and not output:
            item = _object(raw, path, {"type", "id", "status", "call_id", "output"})
            call_id = _token(item.get("call_id"), path)
            _require(call_id in pending, path)
            pending.remove(call_id)
            result = item.get("output")
            _bounded_json(result, "input.tool_output", MAX_TOOL_BYTES)
            texts.extend(_content(result, "input_text", "input.tool_output", allow_string=True))
        else:
            raise ResponsesShapeError("unsupported_shape", path)
    if not output:
        _require(not pending, path)


def _scan_segments(texts: list[str], path: str) -> tuple[str, ...]:
    if sum(len(text.encode("utf-8")) for text in texts) > MAX_BYTES:
        raise ResponsesShapeError("size_limit", path)
    return tuple(texts)


def extract_request(body: object) -> tuple[str, ...]:
    """Validate and extract all scanner segments for one explicit request."""
    _bounded_json(body, "request")
    if not isinstance(body, dict):
        raise ResponsesShapeError("unsupported_shape", "request")
    for key in _STATE_FIELDS:
        if key in body:
            raise ResponsesShapeError("implicit_state", key)
    if body.get("store") is not False:
        raise ResponsesShapeError("implicit_state", "store")
    request = _object(body, "request", _REQUEST_FIELDS)
    includes = request.get("include", [])
    _require(isinstance(includes, list), "include")
    if "reasoning.encrypted_content" in includes:
        raise ResponsesShapeError("encrypted_reasoning", "include")
    _require(not includes, "include")

    model = _text(request.get("model"), "model")
    _require(model.strip(), "model")
    for key in ("stream", "parallel_tool_calls"):
        if key in request:
            _require(isinstance(request[key], bool), key)
    _require(request.get("tool_choice", "auto") in ("auto", "none"), "tool_choice")
    if "reasoning" in request:
        reasoning = _object(request["reasoning"], "reasoning", {"summary"})
        _require(reasoning.get("summary") in ("auto", "none"), "reasoning")

    texts: list[str] = []
    if "instructions" in request:
        texts.append(_text(request["instructions"], "instructions"))
    user_input = request.get("input")
    if isinstance(user_input, str):
        texts.append(user_input)
    else:
        _items(user_input, texts, output=False)
    _require(any(text.strip() for text in texts), "input")
    texts.append(model)
    if "tools" in request:
        _tools(request["tools"], texts)
    if "prompt_cache_key" in request:
        texts.append(_token(request["prompt_cache_key"], "prompt_cache_key"))
    if "client_metadata" in request:
        metadata = _object(request["client_metadata"], "client_metadata", _CODEX_METADATA)
        for key, value in metadata.items():
            if key == "x-codex-turn-metadata":
                _json_text(_json_object(value, "client_metadata.x-codex-turn-metadata"), texts)
            else:
                texts.append(_token(value, "client_metadata"))
    return _scan_segments(texts, "request")


def extract_output(items: object) -> tuple[str, ...]:
    """Validate and extract scanner segments from finalized response items."""
    _bounded_json(items, "output")
    texts: list[str] = []
    _items(items, texts, output=True)
    _require(any(text.strip() for text in texts), "output")
    return _scan_segments(texts, "output")
