"""CK Secure mandatory guardrail for the pinned LiteLLM v1.106.6 proxy (Secure T07).

Loaded by LiteLLM's own guardrail registry from the rendered config:

    guardrails:
      - guardrail_name: ck-mandatory
        litellm_params:
          guardrail: ck_secure_guardrails.CKSecureBedrockGuardrail   # file next to config.yaml
          mode: [pre_call, post_call]
          default_on: true
          guardrailIdentifier: <id>
          guardrailVersion: "<numeric>"
          ck_binding_revision: <int>
          ck_mode: enforce | observe

WHY A SUBCLASS AND NOT THE NATIVE `guardrail: bedrock`. Read against the v1.106.6 source:

* `init_guardrails_v2` logs and SKIPS a guardrail whose params are invalid; the proxy then
  starts without it. `validate_config` + `startup_check` below run before the proxy and exit
  non-zero instead, and the container health check requires the marker this class writes
  when the proxy really instantiated it.
* An ApplyGuardrail 200 whose body carries `Output.__type: ...Exception` does not raise in the
  native hook: the request proceeds unscanned. Here it is a 503 (fail closed).
* A default-on guardrail can be switched off per key/team by `disable_global_guardrails` or
  `opted_out_global_guardrails` metadata. A mandatory control ignores both.
* A request's `guardrails: [{name: {extra_body: ...}}]` merges into the ApplyGuardrail body,
  and a request `api_key` is used as a Bedrock bearer token. Both are ignored: the guardrail
  call always uses the task role and the configured id/version.
* Without `streaming_buffer_until_moderated`, native streaming scans incrementally and
  releases text before a verdict. Here the stream is always buffered to the end and scanned
  before the first chunk is released.
* Routes the native hook cannot scan (responses, embeddings, text completion, MCP, images,
  audio, batches...) and messages with non-text parts pass through it unscanned. Here they are
  refused, so only `acompletion`/`completion` (/chat/completions) and `anthropic_messages`
  (/v1/messages) are served on a protected gateway.
* The response-cache key is partitioned by guardrail id, version and binding revision; a
  client-supplied cache namespace is dropped.

Outcomes (`metadata.ck_guardrail`): allowed | blocked | anonymized | would_block (observe) | error.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import sys
from typing import Any, AsyncGenerator, Dict, List, Optional

from fastapi import HTTPException

from litellm.exceptions import ModifyResponseException
from litellm.proxy.guardrails.guardrail_hooks.bedrock_guardrails import BedrockGuardrail

PINNED_LITELLM = "1.106.6"
GUARDRAIL_CLASS = "ck_secure_guardrails.CKSecureBedrockGuardrail"
SUPPORTED_CALL_TYPES = frozenset({"acompletion", "completion", "anthropic_messages"})
MARKER = os.environ.get("CK_GUARDRAIL_MARKER", "/tmp/ck_guardrail_ready")
_NUMERIC = re.compile(r"^[1-9][0-9]{0,7}$")
_ID = re.compile(r"^[a-z0-9]{1,64}$")


def cache_namespace(guardrail_id: str, version: str, revision: int) -> str:
    return f"ck-gr:{guardrail_id}:v{version}:r{revision}"


def _refuse(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": message, "code": code})


def _is_block(exc: BaseException) -> bool:
    """A policy verdict, not a service failure: the native hook raises 400 with this detail."""
    if isinstance(exc, ModifyResponseException):
        return True
    detail = getattr(exc, "detail", None)
    return getattr(exc, "status_code", None) == 400 and isinstance(detail, dict) and detail.get("error") == "Violated guardrail policy"


def _text_parts_only(messages: Any) -> bool:
    """True when every message carries text only and at least one has text to scan."""
    if not isinstance(messages, list) or not messages:
        return False
    found = False
    for m in messages:
        if not isinstance(m, dict):
            return False
        content = m.get("content")
        if content is None:
            if m.get("tool_calls") or m.get("function_call"):
                return False  # tool-call arguments are not scanned by ApplyGuardrail here
            continue
        if isinstance(content, str):
            found = found or bool(content.strip())
            continue
        if not isinstance(content, list):
            return False
        for part in content:
            if not (isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str)):
                return False
            found = found or bool(part["text"].strip())
    return found


def _system_text_ok(data: Dict[str, Any]) -> bool:
    """/v1/messages carries `system` outside `messages`; it must be text so it is scanned."""
    system = data.get("system")
    if system is None or isinstance(system, str):
        return True
    return isinstance(system, list) and all(isinstance(p, dict) and p.get("type") == "text" for p in system)


class CKSecureBedrockGuardrail(BedrockGuardrail):
    def __init__(self, ck_binding_revision: Any = None, ck_mode: str = "enforce", **kwargs: Any) -> None:
        gid, version = kwargs.get("guardrailIdentifier"), kwargs.get("guardrailVersion")
        if not isinstance(gid, str) or not _ID.match(gid):
            raise ValueError("ck mandatory guardrail: guardrailIdentifier must be a Bedrock guardrail id")
        if not isinstance(version, str) or not _NUMERIC.match(version):
            raise ValueError("ck mandatory guardrail: guardrailVersion must be a published numeric version, not DRAFT")
        if not isinstance(ck_binding_revision, int) or isinstance(ck_binding_revision, bool) or ck_binding_revision < 1:
            raise ValueError("ck mandatory guardrail: ck_binding_revision must be a positive integer")
        if ck_mode not in ("enforce", "observe"):
            raise ValueError("ck mandatory guardrail: ck_mode must be enforce or observe")
        if kwargs.get("default_on") is not True:
            raise ValueError("ck mandatory guardrail: default_on must be true")
        hooks = kwargs.get("event_hook")
        hooks = [hooks] if isinstance(hooks, str) else list(hooks or [])
        if sorted(str(getattr(h, "value", h)) for h in hooks) != ["post_call", "pre_call"]:
            raise ValueError("ck mandatory guardrail: mode must be exactly [pre_call, post_call]")
        if kwargs.get("checks") or kwargs.get("disable_exception_on_block") or kwargs.get("experimental_use_latest_role_message_only"):
            raise ValueError("ck mandatory guardrail: checks / disable_exception_on_block / latest-message-only are not allowed")
        kwargs.update(mask_request_content=True, mask_response_content=True, streaming_buffer_until_moderated=True,
                      streaming_buffer_release_on_scan=False, streaming_end_of_stream_only=True)
        super().__init__(**kwargs)
        self.ck_binding_revision = ck_binding_revision
        self.ck_mode = ck_mode
        self.ck_namespace = cache_namespace(gid, version, ck_binding_revision)
        with open(MARKER, "w") as fh:  # read by the container health check
            json.dump({"guardrail_id": gid, "version": version, "revision": ck_binding_revision, "mode": ck_mode}, fh)

    # ---------------------------------------------------------------- nothing a caller can switch off

    def get_disable_global_guardrail(self, data: dict) -> bool:
        return False

    def get_opted_out_global_guardrails_from_metadata(self, data: dict) -> list:
        return []

    def _suppressed_by_auto_router_compression(self) -> bool:
        return False

    def get_guardrail_dynamic_request_body_params(self, request_data: dict) -> dict:
        return {}

    def _streams_incrementally(self) -> bool:
        return False

    def _load_credentials(self, bearer_token: Optional[str] = None):
        return super()._load_credentials(bearer_token=None)

    def _prepare_request(self, credentials, data, optional_params, aws_region_name, api_key=None, extra_headers=None,
                         request_path=None):
        return super()._prepare_request(credentials, data, optional_params, aws_region_name, api_key=None,
                                        extra_headers=extra_headers, request_path=request_path)

    async def make_bedrock_api_request(self, source, messages=None, response=None, request_data=None,
                                       logging_event_type=None):
        result = await super().make_bedrock_api_request(source=source, messages=messages, response=response,
                                                        request_data=request_data, logging_event_type=logging_event_type)
        marker = (result or {}).get("Output") if isinstance(result, dict) else None
        if isinstance(marker, dict) and "Exception" in str(marker.get("__type", "")):
            raise _refuse(503, "ck_guardrail_unavailable", "The mandatory guardrail did not return a verdict")
        if request_data is not None:
            _outcome(request_data, source, "anonymized" if _masked(result) else "allowed")
        return result

    # ---------------------------------------------------------------- hooks

    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        if str(call_type) not in SUPPORTED_CALL_TYPES:
            raise _refuse(400, "ck_guardrail_unsupported_route",
                          f"This gateway enforces a mandatory guardrail; {call_type} requests cannot be scanned and are refused")
        if not _text_parts_only(data.get("messages")) or not _system_text_ok(data):
            raise _refuse(400, "ck_guardrail_unscannable_content",
                          "Only text messages can be scanned by the mandatory guardrail; this request was refused")
        _pin_cache_namespace(data, self.ck_namespace)
        _stamp(data, self)
        if self.ck_mode == "observe":
            probe = copy.deepcopy({k: data[k] for k in ("messages", "system") if k in data})
            probe["metadata"] = data.setdefault("metadata", {})
            await self._observe(lambda: super(CKSecureBedrockGuardrail, self).async_pre_call_hook(
                user_api_key_dict, cache, probe, call_type), data, "INPUT")
            return data
        try:
            return await super().async_pre_call_hook(user_api_key_dict, cache, data, call_type)
        except HTTPException as exc:
            if _is_block(exc):
                _outcome(data, "INPUT", "blocked")
                raise
            _outcome(data, "INPUT", "error")
            raise _refuse(503, "ck_guardrail_unavailable", "The mandatory guardrail could not evaluate the request") from None
        except Exception:
            _outcome(data, "INPUT", "error")
            raise _refuse(503, "ck_guardrail_unavailable", "The mandatory guardrail could not evaluate the request") from None

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict, response):
        if self.ck_mode == "observe":
            await self._observe(lambda: super(CKSecureBedrockGuardrail, self).async_post_call_success_hook(
                data, user_api_key_dict, copy.deepcopy(response)), data, "OUTPUT")
            return response
        try:
            return await super().async_post_call_success_hook(data, user_api_key_dict, response)
        except (HTTPException, ModifyResponseException) as exc:
            if _is_block(exc):
                _outcome(data, "OUTPUT", "blocked")
                raise
            _outcome(data, "OUTPUT", "error")
            raise _refuse(503, "ck_guardrail_unavailable", "The mandatory guardrail could not evaluate the response") from None
        except Exception:
            _outcome(data, "OUTPUT", "error")
            raise _refuse(503, "ck_guardrail_unavailable", "The mandatory guardrail could not evaluate the response") from None

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data: dict
                                                      ) -> AsyncGenerator[Any, None]:
        if self.ck_mode == "observe":
            chunks = [c async for c in response]
            await self._observe(lambda: _drain(super(CKSecureBedrockGuardrail, self).async_post_call_streaming_iterator_hook(
                user_api_key_dict, _replay(copy.deepcopy(chunks)), request_data)), request_data, "OUTPUT")
            for c in chunks:
                yield c
            return
        # enforce: the parent buffers the whole stream (streams_incrementally is False), scans,
        # then yields. A failure before the first yield reaches the client as an error.
        async with contextlib.aclosing(super().async_post_call_streaming_iterator_hook(
                user_api_key_dict, response, request_data)) as guarded:
            async for chunk in guarded:
                yield chunk

    async def _observe(self, run, data: dict, source: str) -> None:
        try:
            await run()
        except (HTTPException, ModifyResponseException) as exc:
            _outcome(data, source, "would_block" if _is_block(exc) else "error")
        except Exception:  # noqa: BLE001 - observe mode records and never blocks
            _outcome(data, source, "error")


async def _replay(chunks: List[Any]):
    for c in chunks:
        yield c


async def _drain(gen) -> None:
    async with contextlib.aclosing(gen) as g:
        async for _ in g:
            pass


def _masked(result: Any) -> bool:
    if not isinstance(result, dict) or result.get("action") != "GUARDRAIL_INTERVENED":
        return False
    return any(isinstance(o, dict) and o.get("text") for o in (result.get("outputs") or []))


def _meta(data: dict) -> dict:
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        meta = data["metadata"] = {}
    return meta


def _stamp(data: dict, g: CKSecureBedrockGuardrail) -> None:
    _meta(data)["ck_guardrail"] = {"guardrail_id": g.guardrailIdentifier, "version": g.guardrailVersion,
                                   "revision": g.ck_binding_revision, "mode": g.ck_mode}


def _outcome(data: dict, source: str, outcome: str) -> None:
    info = _meta(data).setdefault("ck_guardrail", {})
    key = "input" if source == "INPUT" else "output"
    if info.get(key) not in ("blocked", "would_block", "error"):  # the worst verdict wins
        info[key] = outcome


def _pin_cache_namespace(data: dict, namespace: str) -> None:
    cache = data.get("cache")
    if isinstance(cache, dict):
        cache.pop("namespace", None)
    _meta(data)["redis_namespace"] = namespace
    lm = data.get("litellm_metadata")
    if isinstance(lm, dict):
        lm.pop("redis_namespace", None)


# ------------------------------------------------------------------ config validation / startup


def validate_config(config: Any) -> List[str]:
    """Problems that must stop the gateway from starting. Empty list means the mandatory
    guardrail is present and well-formed (it does not prove the Bedrock version exists;
    `startup_check` does that)."""
    if not isinstance(config, dict):
        return ["config_unparseable"]
    issues: List[str] = []
    ls = config.get("litellm_settings") or {}
    if isinstance(ls, dict) and "guardrails" in ls:
        issues.append("legacy_litellm_settings_guardrails")  # v1 shape; the proxy misreads it
    if not isinstance(ls, dict) or ls.get("allow_dynamic_callback_disabling") is not False:
        issues.append("dynamic_callback_disabling_allowed")
    entries = [g for g in (config.get("guardrails") or []) if isinstance(g, dict)]
    mandatory = [g for g in entries if (g.get("litellm_params") or {}).get("guardrail") == GUARDRAIL_CLASS]
    if len(mandatory) != 1:
        return issues + ["mandatory_guardrail_missing" if not mandatory else "mandatory_guardrail_ambiguous"]
    if len(entries) != 1:
        issues.append("unexpected_extra_guardrails")
    # Policy-engine pipelines can take over a guardrail by name and MCP calls use their own
    # event types the mandatory guardrail does not run on: neither is allowed on a protected gateway.
    for key in ("policies", "policy_attachments", "guardrail_pipelines", "mcp_servers"):
        if config.get(key):
            issues.append(f"{key}_not_supported_with_mandatory_guardrail")
    p = mandatory[0].get("litellm_params") or {}
    if p.get("default_on") is not True:
        issues.append("mandatory_guardrail_not_default_on")
    if sorted(p.get("mode") or []) != ["post_call", "pre_call"]:
        issues.append("mandatory_guardrail_mode_invalid")
    if not _ID.match(str(p.get("guardrailIdentifier") or "")):
        issues.append("mandatory_guardrail_id_invalid")
    if not _NUMERIC.match(str(p.get("guardrailVersion") or "")) or not isinstance(p.get("guardrailVersion"), str):
        issues.append("mandatory_guardrail_version_not_numeric")
    rev = p.get("ck_binding_revision")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
        issues.append("mandatory_guardrail_revision_invalid")
    if p.get("ck_mode") not in ("enforce", "observe"):
        issues.append("mandatory_guardrail_mode_unknown")
    for forbidden in ("stream_scope", "checks", "disable_exception_on_block", "experimental_use_latest_role_message_only",
                      "skip_system_message_in_guardrail", "skip_tool_message_in_guardrail", "logging_only"):
        if p.get(forbidden):
            issues.append(f"mandatory_guardrail_{forbidden}_set")
    if isinstance(ls, dict) and ls.get("cache"):
        ns = (ls.get("cache_params") or {}).get("namespace")
        if isinstance(rev, int) and ns != cache_namespace(str(p.get("guardrailIdentifier")), str(p.get("guardrailVersion")), rev):
            issues.append("cache_not_partitioned_by_binding")
    return issues


#: The reviewed upstream pin, shipped next to this module (Dockerfile COPY).
PIN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "litellm-upstream.json")


def sdk_identity_issues(pin_path: str = PIN_FILE) -> List[str]:
    """The installed LiteLLM must be the reviewed bytes, not only report the version.

    A reported `1.106.6` proves nothing about content; this hashes the SDK files this module
    subclasses and depends on against `sdk_files_sha256` in the pin."""
    import hashlib
    import importlib.metadata as md

    import litellm

    try:
        with open(pin_path) as fh:
            pin = json.load(fh)
        files = pin["sdk_files_sha256"]
        if not isinstance(files, dict) or not files or pin.get("sdk_version") != PINNED_LITELLM:
            return ["pin_invalid"]
    except (OSError, ValueError, KeyError, TypeError):
        return ["pin_missing"]
    issues = []
    if md.version("litellm") != pin["sdk_version"]:
        issues.append("sdk_version_mismatch")
    root = os.path.dirname(litellm.__file__)
    for rel, want in sorted(files.items()):
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                got = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            got = None
        if got != want:
            issues.append(f"sdk_file_mismatch:{rel}")
    return issues


def startup_check(config_path: str, apply_probe=None, pin_path: str = PIN_FILE) -> int:
    """Run before `litellm` starts. Non-zero exit keeps the container from serving."""
    import yaml

    with contextlib.suppress(FileNotFoundError):
        os.remove(MARKER)
    sdk = sdk_identity_issues(pin_path)
    if sdk:
        print(f"ck-secure: refusing to start, LiteLLM is not the reviewed build: {','.join(sdk)}", file=sys.stderr)
        return 4
    with open(config_path) as fh:
        config = yaml.safe_load(fh)
    issues = validate_config(config)
    if issues:
        print(f"ck-secure: refusing to start, mandatory guardrail invalid: {','.join(issues)}", file=sys.stderr)
        return 2
    p = next(g for g in config["guardrails"] if g["litellm_params"]["guardrail"] == GUARDRAIL_CLASS)["litellm_params"]
    probe = apply_probe or _apply_probe
    try:
        probe(p["guardrailIdentifier"], p["guardrailVersion"], os.environ.get("AWS_REGION_NAME") or os.environ.get("AWS_REGION"))
    except Exception as exc:  # noqa: BLE001
        print(f"ck-secure: refusing to start, guardrail {p['guardrailIdentifier']} v{p['guardrailVersion']} "
              f"cannot be applied: {type(exc).__name__}", file=sys.stderr)
        return 3
    return 0


def _apply_probe(guardrail_id: str, version: str, region: Optional[str]) -> None:
    import boto3

    resp = boto3.client("bedrock-runtime", region_name=region).apply_guardrail(
        guardrailIdentifier=guardrail_id, guardrailVersion=version, source="INPUT",
        content=[{"text": {"text": "ck-secure startup probe"}}])
    if resp.get("action") not in ("NONE", "GUARDRAIL_INTERVENED"):
        raise RuntimeError("unexpected ApplyGuardrail action")


def ready(config_path: str, pin_path: str = PIN_FILE) -> int:
    """Container health: the reviewed SDK bytes, and a proxy that instantiated exactly the configured binding."""
    import yaml

    if sdk_identity_issues(pin_path):
        return 1
    try:
        with open(MARKER) as fh:
            loaded = json.load(fh)
        with open(config_path) as fh:
            config = yaml.safe_load(fh)
        p = next(g for g in config["guardrails"] if g["litellm_params"]["guardrail"] == GUARDRAIL_CLASS)["litellm_params"]
    except Exception:  # noqa: BLE001
        return 1
    want = {"guardrail_id": p["guardrailIdentifier"], "version": p["guardrailVersion"],
            "revision": p["ck_binding_revision"], "mode": p["ck_mode"]}
    return 0 if loaded == want else 1


if __name__ == "__main__":  # python3 ck_secure_guardrails.py --startup|--ready /etc/litellm/config.yaml
    flag, path = sys.argv[1], sys.argv[2]
    sys.exit(startup_check(path) if flag == "--startup" else ready(path))
