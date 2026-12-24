"""B3: a build writes `outputs`, so every link in it is untrusted input.

The console opens these values with `window.open` / `location.href`. A `javascript:` value
runs in the console's own origin. Real routes against moto: stored record in, response out.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from moto import mock_aws

from secure_alt_deploy_world import REGION, World
from test_secure_destroy_teardown import seed_record

LINK_KEYS = ("ui_url", "app_url", "AmplifyUrl", "dashboard_url", "cloudfront_url", "frontend_url", "FrontendUrl",
             "operator_app_url", "operatorappurl", "OperatorAppUrl", "langfuse_host", "gateway_endpoint",
             "admin_ui_url", "gateway_url", "fleet_dashboard_url", "agentcore_observability_console_url")

HOSTILE = (
    "javascript:alert(document.cookie)",
    "JaVaScRiPt:alert(1)",
    "  javascript:alert(1)",
    "java\tscript:alert(1)",
    "\x01javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "blob:https://console.example/0",
    "http://app.example/",
    "//app.example/",
    "/relative/path",
    "app.example",
    "https:app.example",
    "https://",
    "https://user:secret@app.example/",
    "https://app.example@evil.example/",
    "https://app.exa mple/",
    "https://app.example\\@evil.example/",
    "https://app.example/\r\nSet-Cookie:x",
    "https://app.example/\u202egnp.exe",
    "https://app.example:99999/",
)

VALID = (
    "https://d111111abcdef8.cloudfront.net",
    "https://main.d2abc.amplifyapp.com/claims?tab=1#top",
    "HTTPS://App.Example:8443/x%20y",
)


@pytest.fixture
def world(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform()
        yield w


def every_exit(world, deployment_id):
    """Each VIEWER route that returns this record's outputs."""
    one = world.http.get(f"/deployments/{deployment_id}")
    status = world.http.get(f"/deployments/{deployment_id}/status")
    listing = world.http.get("/deployments")
    assert one.status_code == status.status_code == listing.status_code == 200, (one.text, status.text, listing.text)
    rows = listing.json()
    rows = rows["deployments"] if isinstance(rows, dict) else rows
    return {"get": one.json()["outputs"], "status": status.json()["outputs"],
            "list": next(r for r in rows if r["deployment_id"] == deployment_id)["outputs"]}


@pytest.mark.parametrize("hostile", HOSTILE)
def test_an_unsafe_link_never_leaves_the_server(world, hostile):
    seed_record(world, "evil-1", "foundry-x", outputs={k: hostile for k in LINK_KEYS})

    for name, outputs in every_exit(world, "evil-1").items():
        assert outputs == {k: "" for k in LINK_KEYS}, name


@pytest.mark.parametrize("valid", VALID)
def test_an_https_link_is_returned_byte_for_byte(world, valid):
    keys = ("ui_url", "app_url", "AmplifyUrl", "operator_app_url", "langfuse_host")
    seed_record(world, "ok-1", "foundry-x", outputs={k: valid for k in keys})

    for name, outputs in every_exit(world, "ok-1").items():
        assert outputs == {k: valid for k in keys}, name


def test_non_link_outputs_are_left_alone(world):
    outputs = {"ecr_repository_url": "registry.example/app", "websocket_url": "wss://w.example/s",
               "source_zip_key": "deployments/ok-2/generated-source.zip", "vpc_id": "vpc-1"}
    seed_record(world, "ok-2", "foundry-x", outputs=outputs)

    assert every_exit(world, "ok-2")["get"] == outputs


def test_reading_a_record_does_not_rewrite_it(world):
    seed_record(world, "evil-2", "foundry-x", outputs={"ui_url": "javascript:alert(1)"})

    every_exit(world, "evil-2")

    item = world.deployments.get_item(Key={"pk": "DEPLOY#evil-2", "sk": "META"})["Item"]
    assert item["outputs"]["ui_url"] == "javascript:alert(1)"


def test_the_gateway_list_returns_no_unsafe_link(world):
    seed_record(world, "gw-evil", "llm-gateway", outputs={"gateway_endpoint": "javascript:alert(1)",
                                                          "admin_ui_url": "data:text/html,x"})

    r = world.http.get("/llm-gateway/instances")

    assert r.status_code == 200, r.text
    row = next(i for i in r.json() if i["id"] == "gw-evil")
    assert (row["endpoint"], row["admin_ui_url"]) == ("", "")


@pytest.mark.parametrize("hostile", ["javascript:alert(1)", "http://operator.example/x", "data:text/html,aaaaaaaaaa"])
def test_federation_refuses_an_operator_url_it_must_not_open(world, hostile):
    r = world.http.post("/frontier-agents/federate", json={"agent_id": "aws-devops", "operator_app_url": hostile})

    assert r.status_code == 400, r.text
    assert hostile not in r.text


@pytest.mark.parametrize("url, expected", [("javascript:alert(1)", None), ("https://app.example/", "https://app.example/")])
def test_the_registry_record_only_points_at_an_https_app(world, monkeypatch, url, expected):
    from services import agent_registry_client
    from services.deployment_service import DeploymentService

    published = []
    monkeypatch.setattr(agent_registry_client, "publish_deployed_app_as_agent", lambda **kw: published.append(kw))
    seed_record(world, "pub-1", "foundry-x", outputs={"ui_url": url})
    svc = DeploymentService("deployments", REGION)

    svc._auto_publish_as_agent(svc.get_deployment("pub-1"))

    ref = published[0]["runtime_ref"]
    assert ref == (expected or "pub-1")


HOOK = Path(__file__).resolve().parents[2] / "infrastructure/modules/deployment_success_hook/lambda_src/index.py"


@pytest.mark.parametrize("url, expected", [("javascript:alert(1)", "dep-9"), ("https://u:p@app.example/", "dep-9"),
                                           ("https://app.example/", "https://app.example/")])
def test_the_success_hook_only_publishes_an_https_app(world, monkeypatch, url, expected):
    """The lambda is the publisher that runs in a deployed platform; it cannot import the backend."""
    monkeypatch.setenv("AGENT_REGISTRY_ID", "r-1")
    monkeypatch.setenv("DEPLOYMENTS_TABLE_NAME", "deployments")
    spec = importlib.util.spec_from_file_location("success_hook_under_test", HOOK)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    published = []
    monkeypatch.setattr(hook, "_reg", SimpleNamespace(
        create_registry_record=lambda **kw: published.append(kw) or {}))

    hook._publish({"deployment_id": "dep-9", "template_id": "foundry-x", "outputs": {"ui_url": url}})

    assert json.loads(published[0]["descriptors"]["custom"]["data"])["runtime_ref"] == expected


def test_the_success_hook_applies_the_backend_rule(world, monkeypatch):
    from core.safe_url import safe_https_url

    monkeypatch.setenv("AGENT_REGISTRY_ID", "r-1")
    monkeypatch.setenv("DEPLOYMENTS_TABLE_NAME", "deployments")
    spec = importlib.util.spec_from_file_location("success_hook_rule_under_test", HOOK)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)

    for value in (*HOSTILE, *VALID, "", None):
        assert hook._safe_https_url(value) == safe_https_url(value), value


def test_runtime_logs_return_no_unsafe_console_link(world, monkeypatch):
    from api.routes import deployments

    monkeypatch.setattr(deployments, "get_pipeline_svc", lambda: SimpleNamespace(get_runtime_logs=lambda group: []))
    seed_record(world, "log-1", "foundry-x", outputs={
        "agentcore_runtime_id": "x", "agentcore_log_group_name": "/aws/vendedlogs/bedrock-agentcore/runtimes/x",
        "fleet_dashboard_url": "javascript:alert(1)", "agentcore_observability_console_url": "data:text/html,x"})

    r = world.http.get("/deployments/log-1/runtime-logs")

    assert r.status_code == 200, r.text
    assert (r.json()["fleet_dashboard_url"], r.json()["observability_console_url"]) == ("", "")
