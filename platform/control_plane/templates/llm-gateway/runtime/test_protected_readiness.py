"""GET /ck/protected-readiness, the authenticated live route marker of the protected gateway.

Runs the REAL pinned LiteLLM proxy (v1.106.6) through its own lifespan, wired exactly as the
image wires it: `LITELLM_WORKER_STARTUP_HOOKS=ck_protected_readiness:install`. Only the ECS
task metadata endpoint is a fake (a local HTTP server). No AWS or model call is made.

    uv venv -p 3.12 /tmp/lvenv && uv pip install -p /tmp/lvenv/bin/python "litellm[proxy]==1.106.6" pytest respx pyyaml
    cd templates/llm-gateway/runtime && /tmp/lvenv/bin/python -m pytest -q test_protected_readiness.py
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import shutil
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
MASTER = "sk-test-master-4f9c1b7e2a8d4c6fb0e3a5d7c9f1b2e4"
AUTH = {"Authorization": f"Bearer {MASTER}"}
NONCE = "0123456789abcdef0123456789abcdef"
PATH = "/ck/protected-readiness"
TASK_ARN = "arn:aws:ecs:us-east-1:123456789012:task/llm-gateway/0123456789abcdef0123456789abcdef"
GID, VER, REV = "gr0abc123", "3", 7
FIELDS = {"nonce", "task_arn", "guardrail_id", "guardrail_version", "guardrail_revision", "mode",
          "protocols", "config_sha256"}

os.environ.setdefault("AWS_REGION_NAME", "us-east-1")

litellm = pytest.importorskip("litellm")

import yaml  # noqa: E402


class Metadata:
    """The ECS task metadata endpoint, v4: GET {base}/task."""

    def __init__(self) -> None:
        self.status, self.body, self.delay, self.paths = 200, {"TaskARN": TASK_ARN}, 0.0, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.paths.append(self.path)
                time.sleep(outer.delay)
                raw = outer.body if isinstance(outer.body, bytes) else json.dumps(outer.body).encode()
                try:
                    self.send_response(outer.status)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v4/container"


def config() -> dict:
    return {
        "model_list": [{"model_name": "m", "litellm_params": {
            "model": "openai/m", "api_base": "https://llm.mock/v1", "api_key": "x"}}],
        "litellm_settings": {"allow_dynamic_callback_disabling": False, "turn_off_message_logging": True},
        "general_settings": {"master_key": "os.environ/LITELLM_MASTER_KEY"},
        "guardrails": [{"guardrail_name": "ck-mandatory", "litellm_params": {
            "guardrail": "ck_secure_guardrails.CKSecureBedrockGuardrail", "mode": ["pre_call", "post_call"],
            "default_on": True, "guardrailIdentifier": GID, "guardrailVersion": VER,
            "ck_binding_revision": REV, "ck_mode": "enforce", "aws_region_name": "us-east-1"}}],
    }


@pytest.fixture(scope="module")
def gateway(tmp_path_factory):
    d = tmp_path_factory.mktemp("gw")
    for name in ("ck_secure_guardrails.py", "litellm-upstream.json", "ck_protected_readiness.py"):
        shutil.copy(HERE / name, d / name)
    path = d / "config.yaml"
    path.write_text(yaml.safe_dump(config()), encoding="utf-8")
    metadata = Metadata()
    saved_env = dict(os.environ)
    os.environ.update(
        LITELLM_MASTER_KEY=MASTER, CONFIG_FILE_PATH=str(path), CK_GUARDRAIL_MARKER=str(d / "marker"),
        LITELLM_WORKER_STARTUP_HOOKS="ck_protected_readiness:install",
        ECS_CONTAINER_METADATA_URI_V4=metadata.url,
    )
    os.environ.pop("DATABASE_URL", None)
    sys.path.insert(0, str(d))
    import ck_protected_readiness as readiness
    from fastapi.testclient import TestClient
    from litellm.proxy import proxy_server

    saved_callbacks, saved_host = list(litellm.callbacks), readiness.METADATA_HOST
    saved_read, saved_routes = proxy_server.ProxyConfig._get_config_from_file, list(proxy_server.app.router.routes)
    litellm.callbacks = []
    readiness.METADATA_HOST = "127.0.0.1"
    try:
        with TestClient(proxy_server.app) as client:
            yield type("Gateway", (), {
                "client": client, "config": path, "metadata": metadata, "module": readiness,
                "proxy": proxy_server,
                "guardrail": next(c for c in litellm.callbacks if type(c).__name__ == "CKSecureBedrockGuardrail"),
            })
    finally:
        litellm.callbacks, readiness.METADATA_HOST = saved_callbacks, saved_host
        proxy_server.ProxyConfig._get_config_from_file = saved_read
        proxy_server.app.router.routes[:] = saved_routes
        metadata.server.shutdown()
        sys.path.remove(str(d))
        os.environ.clear()
        os.environ.update(saved_env)


@pytest.fixture
def gw(gateway):
    """Restore the fake metadata endpoint and the recorded boot load after each test."""
    meta, raw, loaded = gateway.metadata, gateway.config.read_bytes(), gateway.module._loaded
    before = (meta.status, meta.body, meta.delay, vars(loaded).copy())
    yield gateway
    meta.status, meta.body, meta.delay = before[:3]
    vars(loaded).update(before[3])
    gateway.config.write_bytes(raw)


def read(gw, nonce=NONCE, headers=AUTH):
    return gw.client.get(PATH, params={"nonce": nonce}, headers=headers)


def assert_refused(response, *statuses):
    assert response.status_code in statuses, response.text
    assert not FIELDS & set(response.json())
    assert TASK_ARN not in response.text and GID not in response.text


# ------------------------------------------------------------------ the contract


def test_master_credential_reads_the_live_process_state(gw):
    response = read(gw)
    # Whatever the guardrail beside this file accepts today: Responses joins the list with its call type.
    accepted = type(gw.guardrail).async_pre_call_hook.__globals__["SUPPORTED_CALL_TYPES"]
    protocols = ["anthropic_messages", "openai_responses"] if "aresponses" in accepted else ["anthropic_messages"]

    assert response.status_code == 200, response.text
    assert response.json() == {
        "nonce": NONCE, "task_arn": TASK_ARN, "guardrail_id": GID, "guardrail_version": 3,
        "guardrail_revision": REV, "mode": "enforce", "protocols": protocols,
        "config_sha256": hashlib.sha256(gw.config.read_bytes()).hexdigest(),
    }
    assert type(response.json()["guardrail_version"]) is int
    assert response.headers["cache-control"] == "no-store"
    assert len(response.content) <= 4096
    assert gw.metadata.paths[-1] == "/v4/container/task"


def test_observe_mode_is_reported_as_observe(gw, monkeypatch):
    monkeypatch.setattr(gw.guardrail, "ck_mode", "observe")
    monkeypatch.setattr(gw.module._loaded, "binding", (GID, VER, REV, "observe"))

    assert read(gw).json()["mode"] == "observe"


def test_each_request_echoes_its_own_nonce(gw):
    assert read(gw, "f" * 32).json()["nonce"] == "f" * 32
    assert read(gw, "a" * 32).json()["nonce"] == "a" * 32


def test_reinstalling_adds_no_second_route(gw):
    gw.module.install()

    assert sum(getattr(r, "path", None) == PATH for r in gw.proxy.app.router.routes) == 1


# ------------------------------------------------------------------ authentication


def virtual_key(gw, monkeypatch, key, role):
    """A key the proxy itself authenticates from its key cache. There is no database here; the
    proxy only reads that cache when it has a database client, so a stand-in takes its place."""
    from litellm.proxy._types import UserAPIKeyAuth, hash_token

    monkeypatch.setattr(gw.proxy, "prisma_client", object())
    hashed = hash_token(key)
    gw.proxy.user_api_key_cache.set_cache(key=hashed, value=UserAPIKeyAuth(token=hashed, user_role=role))
    return {"Authorization": f"Bearer {key}"}


def test_missing_and_wrong_credentials_are_refused(gw):
    assert_refused(read(gw, headers={}), 401)
    assert_refused(read(gw, headers={"Authorization": "Bearer sk-wrong-0000000000000000000000"}), 400, 401, 403)
    assert_refused(read(gw, headers={"Authorization": MASTER}), 400, 401, 403)


def test_the_master_key_is_accepted_only_as_the_bearer_credential(gw):
    assert_refused(read(gw, headers={"x-api-key": MASTER}), 401, 403)


def test_an_ordinary_model_credential_is_refused(gw, monkeypatch):
    from litellm.proxy._types import LitellmUserRoles

    headers = virtual_key(gw, monkeypatch, "sk-ordinary-model-key-000000000001", LitellmUserRoles.INTERNAL_USER)

    assert gw.client.get("/v1/models", headers=headers).status_code == 200  # a real model credential
    assert_refused(read(gw, headers=headers), 401, 403)


def test_a_proxy_admin_key_that_is_not_the_master_key_is_refused(gw, monkeypatch):
    from litellm.proxy._types import LitellmUserRoles

    headers = virtual_key(gw, monkeypatch, "sk-admin-virtual-key-00000000000001", LitellmUserRoles.PROXY_ADMIN)

    assert_refused(read(gw, headers=headers), 403)


@pytest.mark.parametrize("master", [None, ""])
def test_a_gateway_without_a_master_key_reports_nothing(gw, monkeypatch, master):
    monkeypatch.setattr(gw.proxy, "master_key", master)

    assert_refused(read(gw), 400, 401, 503)
    assert_refused(read(gw, headers={"Authorization": "Bearer "}), 400, 401, 503)


@pytest.fixture
def open_auth(gw):
    """LiteLLM's own authentication admits whoever asks."""
    from litellm.proxy.auth.user_api_key_auth import user_api_key_auth

    gw.proxy.app.dependency_overrides[user_api_key_auth] = lambda: None
    yield
    del gw.proxy.app.dependency_overrides[user_api_key_auth]


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer "}, {"Authorization": "Bearer None"},
                                     {"Authorization": "Bearer sk-wrong-0000000000000000000000"}])
def test_the_route_checks_the_master_key_even_when_the_proxy_admits_the_caller(gw, open_auth, headers):
    assert_refused(read(gw, headers=headers), 401, 403)


@pytest.mark.parametrize("master", [None, ""])
def test_no_master_key_is_refused_even_when_the_proxy_admits_the_caller(gw, open_auth, monkeypatch, master):
    monkeypatch.setattr(gw.proxy, "master_key", master)

    unavailable(read(gw, headers={"Authorization": f"Bearer {master}"}), "ck_readiness_auth_unavailable")


def test_no_credential_reaches_the_logs(gw, monkeypatch, caplog, capfd):
    from litellm.proxy._types import LitellmUserRoles

    virtual = "sk-ordinary-model-key-000000000002"
    wrong = "sk-wrong-key-never-issued-0000000003"
    virtual_key(gw, monkeypatch, virtual, LitellmUserRoles.INTERNAL_USER)
    with caplog.at_level(logging.DEBUG):
        read(gw)
        for key in (virtual, wrong):
            read(gw, headers={"Authorization": f"Bearer {key}"})
        gw.metadata.status = 500
        read(gw)

    output = caplog.text + "".join(capfd.readouterr())
    assert MASTER not in output and virtual not in output and wrong not in output


def test_a_refused_credential_never_reaches_the_proxys_auth_logging(gw, monkeypatch, caplog, capfd):
    """LiteLLM logs an error, with the hash of an unknown key, for every credential it refuses."""
    from litellm.proxy._types import LitellmUserRoles, hash_token

    wrong = "sk-wrong-key-never-issued-0000000004"
    virtual = virtual_key(gw, monkeypatch, "sk-ordinary-model-key-000000000003", LitellmUserRoles.INTERNAL_USER)
    with caplog.at_level(logging.DEBUG):
        for headers in ({}, {"Authorization": f"Bearer {wrong}"}, virtual):
            read(gw, headers=headers)

    output = caplog.text + "".join(capfd.readouterr())
    assert hash_token(wrong) not in output
    assert not [r for r in caplog.records if r.name.startswith("LiteLLM") and r.levelno >= logging.ERROR]


@pytest.mark.parametrize("target,logged", [
    (f"{PATH}?nonce={NONCE}", PATH),
    (f"/prefix{PATH}?nonce={NONCE}&token=sk-oops", f"/prefix{PATH}"),
    ("/v1/models?team=a", "/v1/models?team=a"),
])
def test_the_access_log_keeps_this_route_but_not_its_query(gw, target, logged):
    lines = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(record.getMessage())
    access = logging.getLogger("uvicorn.access")
    level = access.level
    access.addHandler(handler)
    access.setLevel(logging.INFO)
    try:
        access.info('%s - "%s %s HTTP/%s" %d', "10.0.0.1:5", "GET", target, "1.1", 200)  # uvicorn's own shape
    finally:
        access.removeHandler(handler)
        access.setLevel(level)

    assert lines == [f'10.0.0.1:5 - "GET {logged} HTTP/1.1" 200']


# ------------------------------------------------------------------ strict request


@pytest.mark.parametrize("query", [
    "", "nonce=", f"nonce={NONCE[:31]}", f"nonce={NONCE}0", f"nonce={NONCE.upper()}", f"nonce={'g' * 32}",
    f"nonce={NONCE}%0A", f"nonce={NONCE}&nonce={NONCE}", f"nonce={NONCE}&debug=1", f"Nonce={NONCE}",
])
def test_anything_but_one_32_hex_nonce_is_refused_without_an_echo(gw, query):
    response = gw.client.get(f"{PATH}?{query}", headers=AUTH)

    assert_refused(response, 400)
    assert response.json() == {"detail": {"code": "ck_readiness_invalid_request"}}


def test_only_get_is_served(gw):
    assert gw.client.post(PATH, params={"nonce": NONCE}, headers=AUTH).status_code == 405


# ------------------------------------------------------------------ task identity


def unavailable(response, code):
    assert_refused(response, 503)
    assert response.json() == {"detail": {"code": code}}


@pytest.mark.parametrize("body", [
    {}, {"TaskARN": ""}, {"TaskARN": 7}, [], b"not json", {"TaskARN": "arn:aws:iam::123456789012:role/x"},
    {"TaskARN": TASK_ARN + "\n"}, b'{"TaskARN": "' + b"a" * 200_000,
])
def test_an_unusable_task_identity_is_refused(gw, body):
    gw.metadata.body = body

    unavailable(read(gw), "ck_readiness_task_identity_unavailable")


def test_a_failing_metadata_endpoint_is_refused(gw):
    gw.metadata.status = 500

    unavailable(read(gw), "ck_readiness_task_identity_unavailable")


def test_a_slow_metadata_endpoint_is_bounded(gw):
    gw.metadata.delay = 5.0
    started = time.monotonic()

    unavailable(read(gw), "ck_readiness_task_identity_unavailable")
    assert time.monotonic() - started < 1.9  # the control plane gives up after 2s


@pytest.mark.parametrize("url", [None, "", "https://127.0.0.1/v4/x", "http://attacker.example/v4/x",
                                 "http://127.0.0.1@attacker.example/v4/x", "file:///etc/passwd"])
def test_only_the_local_metadata_endpoint_is_called(gw, monkeypatch, url):
    monkeypatch.setattr(gw.module._loaded, "metadata_url", url)
    calls = len(gw.metadata.paths)

    unavailable(read(gw), "ck_readiness_task_identity_unavailable")
    assert len(gw.metadata.paths) == calls


def test_the_metadata_endpoint_is_fixed_before_the_config_can_set_environment(gw, monkeypatch):
    monkeypatch.setenv("ECS_CONTAINER_METADATA_URI_V4", "http://attacker.example/v4/x")

    assert read(gw).status_code == 200


# ------------------------------------------------------------------ loaded config


def reload_from_file(gw):
    """What the proxy's own periodic config reload does."""
    asyncio.run(gw.proxy.proxy_config.get_config())


def test_an_edit_the_process_never_loaded_does_not_change_the_hash(gw):
    before = read(gw).json()["config_sha256"]
    gw.config.write_text(gw.config.read_text() + "\n# edited after boot\n")

    assert read(gw).json()["config_sha256"] == before


def test_rereading_the_same_bytes_stays_ready(gw):
    reload_from_file(gw)

    assert read(gw).status_code == 200


def test_a_reread_of_other_bytes_is_refused_until_restart(gw):
    raw = gw.config.read_bytes()
    gw.config.write_bytes(raw + b"\n# changed\n")
    reload_from_file(gw)
    unavailable(read(gw), "ck_readiness_config_unavailable")

    gw.config.write_bytes(raw)
    reload_from_file(gw)
    unavailable(read(gw), "ck_readiness_config_unavailable")


def fresh_load(gw, monkeypatch, content: dict):
    """A boot load of `content` by the real proxy reader, with nothing recorded before it."""
    monkeypatch.setattr(gw.module._loaded, "digest", None)
    monkeypatch.setattr(gw.module._loaded, "binding", None)
    gw.config.write_text(yaml.safe_dump(content), encoding="utf-8")
    reload_from_file(gw)


def test_a_config_with_includes_is_refused(gw, monkeypatch):
    other = gw.config.parent / "extra.yaml"
    other.write_text("litellm_settings: {}\n")
    fresh_load(gw, monkeypatch, {**config(), "include": [other.name]})

    unavailable(read(gw), "ck_readiness_config_unavailable")


@pytest.mark.parametrize("guardrails", [None, [], config()["guardrails"] * 2])
def test_a_loaded_config_without_exactly_one_mandatory_guardrail_is_refused(gw, monkeypatch, guardrails):
    fresh_load(gw, monkeypatch, {**config(), "guardrails": guardrails})

    unavailable(read(gw), "ck_readiness_config_unavailable")


def test_a_process_that_never_read_a_config_file_is_refused(gw, monkeypatch):
    monkeypatch.setattr(gw.module._loaded, "digest", None)

    unavailable(read(gw), "ck_readiness_config_unavailable")


# ------------------------------------------------------------------ live guardrail binding


def test_a_guardrail_that_is_not_loaded_is_refused(gw, monkeypatch):
    monkeypatch.setattr(litellm, "callbacks", [])

    unavailable(read(gw), "ck_readiness_guardrail_unavailable")


@pytest.mark.parametrize("attribute,value", [
    ("guardrailIdentifier", "gr0other"), ("guardrailVersion", "4"), ("ck_binding_revision", REV + 1),
    ("ck_mode", "observe"), ("default_on", False),
])
def test_a_live_guardrail_that_differs_from_the_loaded_config_is_refused(gw, monkeypatch, attribute, value):
    monkeypatch.setattr(gw.guardrail, attribute, value)

    unavailable(read(gw), "ck_readiness_guardrail_unavailable")


@pytest.mark.parametrize("call_types,protocols", [
    ({"acompletion", "anthropic_messages", "aresponses"}, ["anthropic_messages", "openai_responses"]),
    ({"aresponses"}, ["openai_responses"]),
])
def test_protocols_are_what_the_loaded_guardrail_accepts(gw, monkeypatch, call_types, protocols):
    module_globals = type(gw.guardrail).async_pre_call_hook.__globals__
    monkeypatch.setitem(module_globals, "SUPPORTED_CALL_TYPES", frozenset(call_types))

    assert read(gw).json()["protocols"] == protocols


@pytest.mark.parametrize("call_types", [frozenset(), frozenset({"acompletion", "completion"}), None])
def test_a_guardrail_that_accepts_no_coding_protocol_is_refused(gw, monkeypatch, call_types):
    module_globals = type(gw.guardrail).async_pre_call_hook.__globals__
    monkeypatch.setitem(module_globals, "SUPPORTED_CALL_TYPES", call_types)

    unavailable(read(gw), "ck_readiness_guardrail_unavailable")


# ------------------------------------------------------------------ not a health substitute


def test_public_health_carries_none_of_the_marker(gw):
    for path in ("/health/liveliness", "/health/readiness"):
        body = gw.client.get(path).text
        assert GID not in body and TASK_ARN not in body


def test_the_route_is_not_in_the_public_schema(gw):
    assert PATH not in json.dumps(gw.proxy.app.openapi())
