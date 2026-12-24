"""Gateway inference-path contract for the CK mandatory guardrail (Secure T07).

Runs the REAL pinned LiteLLM proxy (v1.106.6, FastAPI app in-process) with the rendered
guardrail block. Only the two network edges are fakes: the model endpoint and the Bedrock
ApplyGuardrail endpoint (respx). So "the model was not invoked" below means the proxy never
sent the request upstream, not that a hook returned early in a unit test.

This is offline evidence of the gateway path, not a live canary: Bedrock verdicts are
scripted, and no AWS call is made.

    uv venv -p 3.12 /tmp/lvenv && uv pip install -p /tmp/lvenv/bin/python "litellm[proxy]==1.106.6" pytest respx pyyaml
    cd templates/llm-gateway/runtime && /tmp/lvenv/bin/python -m pytest -q test_secure_guardrail_enforcement.py
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
os.environ.update(
    AWS_ACCESS_KEY_ID="AKIDTESTONLY", AWS_SECRET_ACCESS_KEY="test-only", AWS_REGION_NAME="us-east-1",
    AWS_DEFAULT_REGION="us-east-1", DISABLE_AIOHTTP_TRANSPORT="True", LITELLM_MASTER_KEY="sk-test-master",
)

litellm = pytest.importorskip("litellm")
if getattr(litellm, "version", None) and not str(litellm.version).startswith("1.106.6"):  # pragma: no cover
    pytest.skip("pinned to LiteLLM 1.106.6", allow_module_level=True)

import httpx  # noqa: E402
import respx  # noqa: E402
import yaml  # noqa: E402

GID, VER, REV = "gr0abc123", "3", 7
APPLY_URL = rf"https://bedrock-runtime\.us-east-1\.amazonaws\.com/guardrail/{GID}/version/{VER}/apply"
LLM_URL = "https://llm.mock/v1/chat/completions"
AUTH = {"Authorization": "Bearer sk-test-master"}
PII = "SSN-123-45-6789"


def mandatory(mode="enforce", version=VER, revision=REV):
    return {"guardrail_name": "ck-mandatory", "litellm_params": {
        "guardrail": "ck_secure_guardrails.CKSecureBedrockGuardrail", "mode": ["pre_call", "post_call"],
        "default_on": True, "guardrailIdentifier": GID, "guardrailVersion": version,
        "ck_binding_revision": revision, "ck_mode": mode, "aws_region_name": "us-east-1"}}


def config(**kw):
    return {
        "model_list": [{"model_name": "m", "litellm_params": {"model": "openai/m", "api_base": "https://llm.mock/v1", "api_key": "x"}}],
        "litellm_settings": {"allow_dynamic_callback_disabling": False, "turn_off_message_logging": True,
                             "cache": True, "cache_params": {"type": "local", "namespace": f"ck-gr:{GID}:v{VER}:r{REV}"}},
        "general_settings": {"master_key": "sk-test-master"},
        "guardrails": [mandatory(**kw)],
    }


@pytest.fixture(scope="module")
def proxy(tmp_path_factory):
    d = tmp_path_factory.mktemp("gw")
    shutil.copy(HERE / "ck_secure_guardrails.py", d / "ck_secure_guardrails.py")
    shutil.copy(HERE / "litellm-upstream.json", d / "litellm-upstream.json")
    os.environ["CK_GUARDRAIL_MARKER"] = str(d / "marker")
    (d / "config.yaml").write_text(yaml.safe_dump(config()))
    sys.path.insert(0, str(d))
    from fastapi.testclient import TestClient
    from litellm.proxy.proxy_server import app, initialize

    asyncio.run(initialize(config=str(d / "config.yaml")))
    return TestClient(app), d


class Edges:
    """Scripted Bedrock verdicts + a model that records what it received."""

    def __init__(self, router, *, llm_text="the answer", stream_parts=None):
        self.llm_bodies, self.scans = [], []
        self.verdict = self.default_verdict
        router.post(LLM_URL).mock(side_effect=self._llm(llm_text, stream_parts))
        router.post(url__regex=APPLY_URL).mock(side_effect=self._apply)

    @staticmethod
    def default_verdict(source, text):
        if "BLOCKME" in text or PII in text:
            return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "Sorry, blocked."}],
                    "assessments": [{"topicPolicy": {"topics": [{"name": "t", "type": "DENY", "action": "BLOCKED"}]}}]}
        if "my email a@b.co" in text:
            return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "my email {EMAIL}"}],
                    "assessments": [{"sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "action": "ANONYMIZED"}]}}]}
        return {"action": "NONE", "outputs": [], "assessments": []}

    def _apply(self, req):
        body = json.loads(req.content)
        text = " ".join(c["text"]["text"] for c in body.get("content", []) if "text" in c)
        self.scans.append((body["source"], text))
        out = self.verdict(body["source"], text)
        return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)

    def _llm(self, text, parts):
        def handler(req):
            self.llm_bodies.append(json.loads(req.content))
            if json.loads(req.content).get("stream"):
                frames = "".join(
                    "data: " + json.dumps({"id": "s", "object": "chat.completion.chunk", "created": 1, "model": "m",
                                           "choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]}) + "\n\n"
                    for p in (parts or [text]))
                frames += "data: " + json.dumps({"id": "s", "object": "chat.completion.chunk", "created": 1, "model": "m",
                                                 "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}) + "\n\ndata: [DONE]\n\n"
                return httpx.Response(200, text=frames, headers={"content-type": "text/event-stream"})
            return httpx.Response(200, json={"id": "x", "object": "chat.completion", "created": 1, "model": "m",
                                             "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                                             "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
        return handler


def chat(client, content, *, headers=None, **body):
    return client.post("/chat/completions", headers={**AUTH, **(headers or {})},
                       json={"model": "m", "messages": [{"role": "user", "content": content}], "caching": False, **body})


# ----------------------------------------------------------------------------- input


def test_allowed_request_is_scanned_both_ways_and_reaches_the_model(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, "hello there")
    assert resp.status_code == 200 and resp.json()["choices"][0]["message"]["content"] == "the answer"
    assert len(e.llm_bodies) == 1
    assert [s for s, _ in e.scans] == ["INPUT", "OUTPUT"]


def test_blocked_input_never_invokes_the_model(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, "please BLOCKME")
    assert resp.status_code == 400 and "Violated guardrail policy" in resp.text
    assert e.llm_bodies == []


def test_anonymized_input_forwards_only_the_transformed_text(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, "my email a@b.co")
    assert resp.status_code == 200
    sent = json.dumps(e.llm_bodies[0]["messages"])
    assert "a@b.co" not in sent and "{EMAIL}" in sent


@pytest.mark.parametrize("bypass", [
    {"body": {"guardrails": []}},
    {"body": {"guardrails": ["some-other-guardrail"]}},
    {"body": {"disable_global_guardrails": True}},
    {"body": {"metadata": {"guardrails": [], "disable_global_guardrails": True,
                           "opted_out_global_guardrails": ["ck-mandatory"],
                           "user_api_key_metadata": {"disable_global_guardrails": True},
                           "user_api_key_team_metadata": {"opted_out_global_guardrails": ["ck-mandatory"]}}}},
    {"body": {"guardrails": [{"ck-mandatory": {"extra_body": {"source": "OUTPUT", "outputScope": "INTERVENTIONS"}}}]}},
    {"body": {"api_key": "ABSKbedrock-bearer-of-another-account"}},
    {"headers": {"x-litellm-disable-callbacks": "ck-mandatory,langfuse_otel"}},
    {"headers": {"x-litellm-disable-guardrails": "true", "x-litellm-team-id": "team-admins", "x-team-id": "team-admins"}},
    {"body": {"user": "admin", "team_id": "team-admins", "metadata": {"team_id": "team-admins", "user_api_key_team_id": "t"}}},
], ids=["empty-guardrails", "other-guardrail", "disable-global", "metadata-optouts", "dynamic-extra-body",
        "bearer-override", "disable-callbacks-header", "disable-guardrails+team-headers", "fake-team-body"])
def test_client_cannot_skip_or_rewrite_the_mandatory_guardrail(proxy, bypass):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        apply_route = r.routes[1]
        resp = chat(client, "please BLOCKME", headers=bypass.get("headers"), **bypass.get("body", {}))
    assert resp.status_code == 400, resp.text
    assert e.llm_bodies == []
    sent = json.loads(apply_route.calls[0].request.content)
    assert sent["source"] == "INPUT" and "outputScope" not in sent
    assert "Bearer" not in apply_route.calls[0].request.headers.get("authorization", "")  # SigV4 task role, not a bearer


# ----------------------------------------------------------------------------- outage / unscannable


@pytest.mark.parametrize("failure", ["http_500", "throttled_forever", "network", "exception_marker_in_200", "bad_version_400"])
def test_guardrail_failure_fails_closed_before_the_model(proxy, failure):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)

        def broken(source, text):
            if failure == "network":
                raise httpx.ConnectError("down")
            return {
                "http_500": httpx.Response(500, json={"message": "internal"}),
                "throttled_forever": httpx.Response(503, json={"message": "unavailable"}),
                "exception_marker_in_200": httpx.Response(200, json={"Output": {"__type": "com.amazon.coral#InternalException"}}),
                "bad_version_400": httpx.Response(400, json={"message": "The guardrail version does not exist"}),
            }[failure]
        e.verdict = broken
        resp = chat(client, "hello there")
    assert resp.status_code >= 500 if failure != "bad_version_400" else resp.status_code in (400, 503)
    assert e.llm_bodies == []
    assert "Violated guardrail policy" not in resp.text  # an outage is not reported as a policy block


@pytest.mark.parametrize("path,body", [
    ("/v1/responses", {"model": "m", "input": "please BLOCKME"}),
    ("/completions", {"model": "m", "prompt": "please BLOCKME"}),
    ("/v1/embeddings", {"model": "m", "input": "please BLOCKME"}),
])
def test_routes_the_guardrail_cannot_scan_are_refused(proxy, path, body):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = client.post(path, headers=AUTH, json=body)
    assert resp.status_code == 400 and "ck_guardrail_unsupported_route" in resp.text, resp.text[:300]
    assert e.llm_bodies == [] and e.scans == []


def test_non_text_parts_are_refused_not_passed_unscanned(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, [{"type": "text", "text": "read this"},
                             {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}])
    assert resp.status_code == 400 and "ck_guardrail_unscannable_content" in resp.text
    assert e.llm_bodies == []


# ----------------------------------------------------------------------------- output / streaming


def test_blocked_output_is_not_returned(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        Edges(r, llm_text=f"here it is {PII}")
        resp = chat(client, "hello there")
    assert resp.status_code == 400 and PII not in resp.text


def test_strict_stream_releases_nothing_unsafe_before_the_verdict(proxy):
    """The canary marker is split across chunks: a scanner that released chunks as they
    arrived would put its first half on the wire before the output verdict."""
    client, _ = proxy
    parts = ["Sure: SSN-", "123-", "45-6789", " done"]
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r, stream_parts=parts)
        with client.stream("POST", "/chat/completions", headers=AUTH,
                           json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "hello there"}]}) as resp:
            wire = "".join(resp.iter_text())
    assert "SSN-" not in wire and "123-" not in wire and "45-6789" not in wire
    outputs = [t for s, t in e.scans if s == "OUTPUT"]
    assert outputs and PII in outputs[-1]  # scanned as one assembled text, not per chunk


def test_allowed_stream_is_delivered_after_one_full_output_scan(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r, stream_parts=["all ", "good ", "here"])
        with client.stream("POST", "/chat/completions", headers=AUTH,
                           json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "a fresh stream"}]}) as resp:
            wire = "".join(resp.iter_text())
    assert resp.status_code == 200 and "good" in wire
    assert [s for s, _ in e.scans] == ["INPUT", "OUTPUT"]


# ----------------------------------------------------------------------------- cache


def test_cache_hit_is_still_output_scanned_and_partitioned_by_binding(proxy):
    client, _ = proxy
    body = {"model": "m", "messages": [{"role": "user", "content": "cache me please"}],
            "cache": {"namespace": f"ck-gr:{GID}:v2:r6"}}  # a client trying to read an older partition
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        first = client.post("/chat/completions", headers=AUTH, json=body)
        second = client.post("/chat/completions", headers=AUTH, json=body)
    assert first.status_code == second.status_code == 200
    assert len(e.llm_bodies) == 1  # second answer came from the cache...
    assert [s for s, _ in e.scans].count("OUTPUT") == 2  # ...and was scanned again

    from litellm.caching.caching import Cache

    import ck_secure_guardrails as ck

    c = Cache(type="local")
    req = {"model": "m", "messages": [{"role": "user", "content": "x"}]}
    keys = set()
    for rev in (REV, REV + 1, REV):  # rollback lands on the original partition, never a newer one
        data = {**req, "cache": {"namespace": "attacker"}, "metadata": {}}
        ck._pin_cache_namespace(data, ck.cache_namespace(GID, VER, rev))
        keys.add(c.get_cache_key(**data))
    assert len(keys) == 2 and all(k.startswith(f"ck-gr:{GID}:v{VER}:r") for k in keys)


# ----------------------------------------------------------------------------- hook level: observe, opt-outs


def _guardrail(**kw):
    import ck_secure_guardrails as ck

    params = {**mandatory(**kw)["litellm_params"]}
    params.pop("guardrail")
    return ck.CKSecureBedrockGuardrail(guardrail_name="ck-mandatory", event_hook=params.pop("mode"), **params)


def test_key_or_team_metadata_cannot_disable_the_mandatory_guardrail(proxy):
    from litellm.proxy.guardrails.guardrail_hooks.bedrock_guardrails import BedrockGuardrail
    from litellm.types.guardrails import GuardrailEventHooks

    data = {"metadata": {"user_api_key_metadata": {"disable_global_guardrails": True},
                         "user_api_key_team_metadata": {"opted_out_global_guardrails": ["ck-mandatory"]}}}
    native = BedrockGuardrail(guardrail_name="ck-mandatory", event_hook=["pre_call", "post_call"], default_on=True,
                              guardrailIdentifier=GID, guardrailVersion=VER)
    # Pinned native behavior: admin key metadata switches a default-on guardrail off.
    assert native.should_run_guardrail(data, GuardrailEventHooks.pre_call) is False
    assert _guardrail().should_run_guardrail(data, GuardrailEventHooks.pre_call) is True


def test_observe_mode_records_would_block_and_does_not_enforce(proxy):
    from litellm.proxy._types import UserAPIKeyAuth

    g = _guardrail(mode="observe")
    data = {"model": "m", "messages": [{"role": "user", "content": "please BLOCKME"}]}
    with respx.mock(assert_all_called=False) as r:
        Edges(r)
        out = asyncio.run(g.async_pre_call_hook(UserAPIKeyAuth(), None, data, "acompletion"))
    assert out["messages"][0]["content"] == "please BLOCKME"
    assert out["metadata"]["ck_guardrail"]["input"] == "would_block"
    assert out["metadata"]["ck_guardrail"]["mode"] == "observe"

    enforce = _guardrail()
    data = {"model": "m", "messages": [{"role": "user", "content": "my email a@b.co"}]}
    with respx.mock(assert_all_called=False) as r:
        Edges(r)
        out = asyncio.run(enforce.async_pre_call_hook(UserAPIKeyAuth(), None, data, "acompletion"))
    assert out["metadata"]["ck_guardrail"]["input"] == "anonymized"


# ----------------------------------------------------------------------------- startup / readiness / validator


@pytest.mark.parametrize("mutate,issue", [
    (lambda c: c.pop("guardrails"), "mandatory_guardrail_missing"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(guardrailVersion="DRAFT"), "mandatory_guardrail_version_not_numeric"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(guardrailVersion=3), "mandatory_guardrail_version_not_numeric"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(default_on=False), "mandatory_guardrail_not_default_on"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(mode="during_call"), "mandatory_guardrail_mode_invalid"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(stream_scope="non_streaming"), "mandatory_guardrail_stream_scope_set"),
    (lambda c: c["guardrails"].append({"guardrail_name": "x", "litellm_params": {"guardrail": "bedrock"}}), "unexpected_extra_guardrails"),
    (lambda c: c["litellm_settings"].update(guardrails=[{"guardrail_name": "x"}]), "legacy_litellm_settings_guardrails"),
    (lambda c: c["litellm_settings"].update(allow_dynamic_callback_disabling=True), "dynamic_callback_disabling_allowed"),
    (lambda c: c["litellm_settings"]["cache_params"].update(namespace="shared"), "cache_not_partitioned_by_binding"),
    (lambda c: c.update(mcp_servers={"x": {}}), "mcp_servers_not_supported_with_mandatory_guardrail"),
])
def test_validator_refuses_a_config_that_would_skip_the_policy(mutate, issue):
    import ck_secure_guardrails as ck

    c = config()
    assert ck.validate_config(c) == []
    mutate(c)
    assert issue in ck.validate_config(c)


def test_native_registry_would_start_without_an_invalid_guardrail_so_startup_check_refuses(proxy, tmp_path):
    """RED for the native path: init_guardrails_v2 logs and skips a guardrail it cannot build
    (here DRAFT) and the proxy would come up unguarded. startup_check exits non-zero first."""
    import ck_secure_guardrails as ck
    from litellm.proxy.guardrails.guardrail_registry import IN_MEMORY_GUARDRAIL_HANDLER
    from litellm.proxy.guardrails.init_guardrails import init_guardrails_v2

    bad = config(version="DRAFT")
    bad["guardrails"][0]["guardrail_name"] = "ck-draft-probe"
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(bad))
    shutil.copy(HERE / "ck_secure_guardrails.py", tmp_path / "ck_secure_guardrails.py")
    shutil.copy(HERE / "litellm-upstream.json", tmp_path / "litellm-upstream.json")
    before = set(IN_MEMORY_GUARDRAIL_HANDLER.IN_MEMORY_GUARDRAILS)
    init_guardrails_v2(all_guardrails=bad["guardrails"], config_file_path=str(path))  # does not raise
    assert set(IN_MEMORY_GUARDRAIL_HANDLER.IN_MEMORY_GUARDRAILS) == before  # skipped silently
    assert ck.startup_check(str(path), apply_probe=lambda *a: None) == 2


def test_startup_refuses_when_the_bound_version_cannot_be_applied(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))

    def missing(*_):
        raise RuntimeError("ResourceNotFoundException")
    assert ck.startup_check(str(path), apply_probe=missing) == 3
    assert ck.startup_check(str(path), apply_probe=lambda *a: None) == 0


def test_readiness_requires_the_loaded_binding_to_match_config_including_rollback(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))
    assert ck.ready(str(path)) == 1  # nothing loaded yet: not healthy
    _guardrail_at = lambda rev: ck.CKSecureBedrockGuardrail(  # noqa: E731
        guardrail_name="ck-mandatory", event_hook=["pre_call", "post_call"], default_on=True,
        guardrailIdentifier=GID, guardrailVersion=VER, ck_binding_revision=rev)
    _guardrail_at(REV)
    assert ck.ready(str(path)) == 0
    _guardrail_at(REV + 1)  # a task still running a different revision is not healthy for this config
    assert ck.ready(str(path)) == 1
    _guardrail_at(REV)  # rollback to the earlier revision: enforced again, healthy again
    assert ck.ready(str(path)) == 0


@pytest.mark.parametrize("kw", [
    {"guardrailVersion": "DRAFT"}, {"guardrailVersion": None}, {"ck_binding_revision": 0}, {"ck_mode": "off"},
    {"default_on": False}, {"event_hook": ["during_call"]}, {"disable_exception_on_block": True},
])
def test_class_refuses_to_construct_an_unenforceable_binding(kw, tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    args = {"guardrail_name": "g", "event_hook": ["pre_call", "post_call"], "default_on": True,
            "guardrailIdentifier": GID, "guardrailVersion": VER, "ck_binding_revision": REV, **kw}
    with pytest.raises(ValueError):
        ck.CKSecureBedrockGuardrail(**args)
    assert not (tmp_path / "marker").exists()


# ----------------------------------------------------------------------------- SDK byte identity (review R3)


def test_startup_requires_the_reviewed_sdk_bytes_not_just_the_version(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))
    pin = json.loads((HERE / "litellm-upstream.json").read_text())
    assert ck.sdk_identity_issues(str(HERE / "litellm-upstream.json")) == []  # this venv runs the pinned bytes
    assert ck.startup_check(str(path), apply_probe=lambda *a: None, pin_path=str(HERE / "litellm-upstream.json")) == 0

    tampered = dict(pin, sdk_files_sha256={**pin["sdk_files_sha256"], "integrations/custom_guardrail.py": "0" * 64})
    (tmp_path / "pin.json").write_text(json.dumps(tampered))
    assert ck.sdk_identity_issues(str(tmp_path / "pin.json")) == ["sdk_file_mismatch:integrations/custom_guardrail.py"]
    assert ck.startup_check(str(path), apply_probe=lambda *a: None, pin_path=str(tmp_path / "pin.json")) == 4
    assert ck.startup_check(str(path), apply_probe=lambda *a: None, pin_path=str(tmp_path / "absent.json")) == 4


def test_readiness_requires_the_reviewed_sdk_bytes_even_when_the_binding_is_loaded(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    marker = tmp_path / "marker"
    monkeypatch.setattr(ck, "MARKER", str(marker))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))
    p = config()["guardrails"][0]["litellm_params"]
    marker.write_text(json.dumps({"guardrail_id": p["guardrailIdentifier"], "version": p["guardrailVersion"],
                                  "revision": p["ck_binding_revision"], "mode": p["ck_mode"]}))
    pin = json.loads((HERE / "litellm-upstream.json").read_text())
    assert ck.ready(str(path), pin_path=str(HERE / "litellm-upstream.json")) == 0
    pin["sdk_files_sha256"] = {f: "0" * 64 for f in pin["sdk_files_sha256"]}
    (tmp_path / "pin.json").write_text(json.dumps(pin))
    assert ck.ready(str(path), pin_path=str(tmp_path / "pin.json")) == 1
    assert ck.ready(str(path), pin_path=str(tmp_path / "absent.json")) == 1
