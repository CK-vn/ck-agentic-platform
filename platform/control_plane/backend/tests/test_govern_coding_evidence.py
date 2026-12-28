"""Exercise the enrolled-device and MCP session boundaries together."""

import json
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import boto3
import pytest
from botocore.exceptions import ClientError
from fastapi import FastAPI
from fastapi.testclient import TestClient
from moto import mock_aws
from test_govern_coding import BASE, enroll, env, gw, open_session, publish, who  # noqa: F401 - shared fixtures

from api.routes import govern_coding, govern_coding_evidence
from secure.contracts import IntegrationBinding
from secure.telemetry import UsageRecord
from services import govern_coding_gateway as cg
from services import govern_coding_service as coding


def _open_for_export():
    app = FastAPI()
    app.include_router(govern_coding.router)
    app.include_router(govern_coding_evidence.router)
    client = TestClient(app)
    assert publish(client).status_code == 200
    opened = open_session(client, enroll(client))
    assert opened.status_code == 200
    session = opened.json()
    return client, session, f"{BASE}/sessions/{session['session_id']}/evidence"


def test_export_continues_each_source_and_deduplicates_usage(env, gw):
    client, session, url = _open_for_export()
    env.setattr(govern_coding_evidence, "_EXPORT_EVENT_PAGES", 1)
    env.setattr(govern_coding_evidence, "_EXPORT_EVENT_LIMIT", 1)
    service = coding.CodingService.from_env()
    service.record_event(
        session["session_id"], event_id="fixture-decision", type="mcp_tool_decision",
        source="mcp_gateway", observed_at="2090-01-01T00:00:00+00:00",
        data={"decision": "denied", "reason": "tool_not_allowed", "prompt": "private-canary"},
    )
    usage_seen = []

    def usage(row, cursor=None):
        assert row["session_id"] == session["session_id"]
        usage_seen.append(cursor)
        log = UsageRecord(
            source="litellm", attempt_id="request-one" if cursor is None else "request-two",
            model="model-1", input_tokens=4, output_tokens=6, total_tokens=10, cost_usd=0.001,
        )
        return {
            "state": "partial" if cursor is None else "live",
            "reason": "page_limit" if cursor is None else None,
            "items": [log, log],
            "next_cursor": "2" if cursor is None else None,
        }

    env.setattr(govern_coding_evidence, "_gateway_usage", usage)
    response = client.get(url, headers=who("dev-a"))
    assert response.status_code == 200
    first = response.json()
    assert first["complete"] is False
    assert first["coverage"]["events"]["reason"] == "page_limit"
    assert first["coverage"]["gateway_usage"]["reason"] == "page_limit"
    assert first["coverage"]["gateway_decisions"]["state"] == "not_configured"
    assert len(first["gateway_usage"]["items"]) == 1
    model_event, = [item for item in first["events"] if item["source"] == "litellm"]
    assert model_event["request_id"] == "request-one"
    assert model_event["session_id"] == session["session_id"]
    assert model_event["model_alias"] == "model-1"
    assert first["gateway_usage"]["items"][0]["total_tokens"] == 10

    resume = {"event_cursor": first["next_cursor"], "usage_cursor": first["gateway_usage"]["next_cursor"]}
    response = client.get(url, headers=who("op"), params=resume)
    assert response.status_code == 200
    next_page = response.json()
    assert usage_seen == [None, "2"]
    decision, = [item for item in next_page["events"] if item["source"] == "mcp_gateway"]
    assert (decision["decision"], decision["reason_code"]) == ("denied", "tool_not_allowed")
    assert "private-canary" not in response.text
    assert session["model_gateway"]["api_key"] not in response.text

    assert client.get(url, headers=who("dev-b"), params=resume).status_code == 404
    env.setenv("CODING_PILOT_TENANT", "other")
    assert client.get(url, headers=who("op"), params=resume).status_code == 404
    assert usage_seen == [None, "2"]


def test_export_keeps_revocation_evidence_when_usage_is_unavailable(env, gw):
    client, session, url = _open_for_export()
    env.setattr(govern_coding_evidence, "_gateway_usage", lambda row, cursor=None: {
        "state": "unavailable", "reason": "gateway_unavailable", "items": [],
    })
    session_url = url.rsplit("/", 1)[0]
    assert client.post(f"{session_url}/revoke", headers=who("op")).json() == {"state": "revoked"}
    response = client.get(url, headers=who("op"))
    assert response.status_code == 200
    report = response.json()
    assert report["complete"] is False
    assert report["coverage"]["gateway_usage"] == {"state": "unavailable", "reason": "gateway_unavailable"}
    revoke, = [event for event in report["events"] if event["type"] == "revoke_result"]
    assert revoke["data"] == {"state": "revoked", "actor": "sub-op"}
    assert session["model_gateway"]["api_key"] not in response.text


@pytest.fixture
def decision_source(env, gw):  # noqa: F811 - imported pytest fixtures
    client, session, url = _open_for_export()
    session_id = session["session_id"]
    service = coding.CodingService.from_env()
    created = datetime.fromisoformat(service.session(session_id)["created_at"])
    binding = IntegrationBinding.create(
        gateway_id="bank-test", gateway_endpoint="https://gateway.bank.example", region="us-east-1",
        cluster_arn="arn:aws:ecs:us-east-1:000000000000:cluster/bank",
        service_arn="arn:aws:ecs:us-east-1:000000000000:service/bank/litellm",
        config_parameter_arn="arn:aws:ssm:us-east-1:000000000000:parameter/bank/litellm",
        master_secret_arn="arn:aws:secretsmanager:us-east-1:000000000000:secret:bank/litellm",
        verified_at=created,
    )
    log_group = "arn:aws:logs:us-east-1:000000000000:log-group:/aws/ecs/bank/litellm"
    env.setenv("CK_CODING_DECISION_LOG_GROUPS", json.dumps({binding.id: log_group}))
    env.setenv("CK_CODING_DECISION_CURSOR_SECRET", "synthetic-cursor-secret-for-tests-only")
    registry = Mock()
    registry.get_binding.return_value = binding
    env.setattr(cg.routes, "_registry", lambda: registry)
    env.setattr(govern_coding_evidence, "_gateway_usage", lambda row, cursor: {
        "state": "empty", "reason": None, "items": [], "next_cursor": None,
    })
    logs = Mock()
    logs_client = Mock(return_value=logs)
    env.setattr(govern_coding_evidence.aws_clients, "client", logs_client)
    session_binding = cg.CodingBinding(
        session_id=session_id, developer="sub-a", harness="claude-code",
        integration_id=binding.id, gateway_id=binding.gateway_id, gateway_endpoint=binding.gateway_endpoint,
        key_alias="ck-coding-synthetic", model="model-1", reserved_at=created.isoformat(),
        key_id="1" * 64, guardrail_revision=7,
    )
    service._update_session(session_id, {"binding": session_binding.to_dict()})
    return SimpleNamespace(
        client=client, url=url, service=service, session=session, binding=session_binding, log_group=log_group,
        created=created, logs=logs, logs_client=logs_client, registry=registry,
    )


def _decision_event(source, decision="deny", **overrides):
    return {
        "logStreamName": "litellm/litellm/" + "a" * 32,
        "message": json.dumps({
            "event": "ck.coding.model_decision", "event_id": uuid4().hex, "request_id": uuid4().hex,
            "integration_id": source.binding.integration_id, "session_id": source.binding.session_id,
            "observed_at": source.created.isoformat(), "guardrail_revision": 7, "model_alias": "model-1",
            "decision": decision, "reason_code": "ck_guardrail_blocked" if decision == "deny" else "ck_guardrail_allowed",
            "prompt": "decision-payload-canary", **overrides,
        }),
    }


def test_export_resumes_a_fixed_decision_window_and_rejects_cross_session_cursors(decision_source):
    source = decision_source
    deny = _decision_event(source)
    allow = _decision_event(source, "allow")
    source.logs.filter_log_events.side_effect = [
        *[{"events": [deny, deny], "nextToken": f"page-{i}"} for i in range(1, 6)],
        {"events": [allow, _decision_event(source, session_id=uuid4().hex)]},
    ]
    first = source.client.get(source.url, headers=who("dev-a"))
    assert first.status_code == 200
    report = first.json()
    page = report["coverage"]["gateway_decisions"]
    assert page["state"] == "partial" and page["reason"] == "decision_page_limit_reached"
    assert page["source_readable"] and not page["scan_exhausted"] and not report["complete"]
    decision, = [item for item in report["events"] if item["source"] == "gateway_decision"]
    assert decision["decision"] == "deny" and decision["guardrail_revision"] == 7 and decision["policy_version"] == 1
    assert {"source", "event_id", "request_id", "integration_id", "session_id", "observed_at", "type",
            "guardrail_revision", "model_alias", "decision", "reason_code", "policy_version"} == decision.keys()
    for value in ("decision-payload-canary", source.session["model_gateway"]["api_key"], source.binding.key_id,
                  source.log_group):
        assert value not in first.text
    params = {"decision_cursor": page["next_cursor"]}
    assert source.client.get(source.url, headers=who("dev-b"), params=params).status_code == 404
    new = open_session(source.client, enroll(source.client, "dev-b")).json()
    another_id = new["session_id"]
    source.service._update_session(another_id, {"binding": {**source.binding.to_dict(), "session_id": another_id}})
    wrong_session = source.client.get(f"{BASE}/sessions/{another_id}/evidence", headers=who("op"), params=params)
    assert wrong_session.status_code == 400 and wrong_session.json()["detail"]["code"] == "decision_cursor_invalid"
    tampered = {"decision_cursor": "x" + page["next_cursor"]}
    assert source.client.get(source.url, headers=who("op"), params=tampered).status_code == 400
    assert source.logs.filter_log_events.call_count == 5

    second = source.client.get(source.url, headers=who("op"), params=params)

    assert second.status_code == 200
    report = second.json()
    page = report["coverage"]["gateway_decisions"]
    assert page["state"] == "complete" and page["scan_exhausted"] and page["next_cursor"] is None
    assert not report["complete"]
    decision, = [item for item in report["events"] if item["source"] == "gateway_decision"]
    assert decision["decision"] == "allow"
    calls = source.logs.filter_log_events.call_args_list
    assert calls[-1].kwargs == {**calls[0].kwargs, "nextToken": "page-5"}
    assert calls[0].kwargs["logGroupIdentifier"] == source.log_group
    assert source.logs_client.call_args.args == ("logs", "us-east-1")


def test_export_reports_readable_empty_and_unavailable_decision_sources(decision_source):
    source = decision_source
    source.logs.filter_log_events.side_effect = [
        {"events": []},
        ClientError({"Error": {"Code": "AccessDeniedException", "Message": "private-backend-text"}}, "FilterLogEvents"),
        {"events": [_decision_event(source, "allow")]},
    ]
    first = source.client.get(source.url, headers=who("dev-a")).json()
    unknown = first["coverage"]["gateway_decisions"]
    assert unknown["state"] == "unknown" and unknown["reason"] == "decisions_not_observed"
    assert unknown["source_readable"] and unknown["scan_exhausted"] and not first["complete"]
    second = source.client.get(source.url, headers=who("dev-a"))
    unavailable = second.json()["coverage"]["gateway_decisions"]
    assert unavailable["state"] == "unavailable" and not unavailable["source_readable"]
    assert not second.json()["complete"] and "private-backend-text" not in second.text
    assert source.client.get(source.url, headers=who("dev-a")).json()["complete"] is True


def test_export_checks_log_authorization_and_pinned_revision_before_access(decision_source, env):  # noqa: F811
    source = decision_source
    group_env = "CK_CODING_DECISION_LOG_GROUPS"
    env.setenv(group_env, json.dumps({"sec-1111111111111111": source.log_group}))
    config = source.client.get(source.url, headers=who("op")).json()["coverage"]["gateway_decisions"]
    assert config["state"] == "not_configured"
    env.setenv(group_env, json.dumps({source.binding.integration_id: source.log_group}))
    source.service._update_session(source.binding.session_id, {"binding": {**source.binding.to_dict(), "guardrail_revision": None}})
    missing = source.client.get(source.url, headers=who("op")).json()["coverage"]["gateway_decisions"]
    assert missing["state"] == "unknown" and missing["reason"] == "decision_guardrail_revision_unknown"
    source.logs_client.assert_not_called()
    source.registry.get_binding.assert_not_called()


@mock_aws
def test_native_session_mcp_approval_and_revocation(monkeypatch):
    table = boto3.resource("dynamodb", region_name="us-east-1").create_table(
        TableName="coding-test",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in ("pk", "sk")],
        BillingMode="PAY_PER_REQUEST",
    )
    service = coding.CodingService(table, "pilot")
    monkeypatch.setenv("CK_CODING_MCP_API_BASE_URL", "https://api.example.test/api/v1")
    monkeypatch.setenv("CODING_PILOT_SUBJECTS", "developer,operator")
    monkeypatch.setattr(govern_coding, "_decode_jwt", {
        "developer": {"sub": "developer", "cognito:groups": ["viewer"]},
        "operator": {"sub": "operator", "cognito:groups": ["operator"]},
    }.__getitem__)
    monkeypatch.setattr(coding, "gateway_provider", lambda: SimpleNamespace(
        readiness=lambda harness, version: SimpleNamespace(ready=True, model_route="native"),
    ))

    app = FastAPI()
    app.include_router(govern_coding.router)
    app.include_router(govern_coding_evidence.router)
    app.dependency_overrides[govern_coding.get_service] = lambda: service
    client = TestClient(app)
    base = "/govern/coding"
    developer = {"Authorization": "Bearer developer"}
    operator = {"Authorization": "Bearer operator"}
    published = client.post(f"{base}/policies/pilot/publish", headers=operator, json={
        "expected_version": 0, "display_name": "Pilot", "harnesses": ["kiro-cli"],
        "mcp_enabled": True, "allowed_tools": ["onboarding_standard", "draft_pr_preview"],
    })
    assert published.status_code == 200, published.text
    enrollment = client.post(f"{base}/enrollments", headers=developer, json={"device_name": "Demo"})
    assert enrollment.status_code == 200, enrollment.text
    device = client.post(f"{base}/enrollments/exchange", json={"code": enrollment.json()["code"]})
    assert device.status_code == 200, device.text
    device_auth = {"Authorization": f"Bearer {device.json()['device_token']}"}
    opened = client.post(f"{base}/sessions", headers=device_auth, json={
        "device_id": device.json()["device_id"], "harness": "kiro-cli", "version": "3.14.0",
    })
    assert opened.status_code == 200, opened.text
    session = opened.json()
    assert session["model_route"] == "native"
    mcp = {"Authorization": f"Bearer {session['mcp_gateway']['token']}"}
    endpoint = f"{base}/sessions/{session['session_id']}"
    args = {"title": "Validate email", "summary": "Synthetic preview"}
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "draft_pr_preview", "arguments": args}}

    assert client.post(f"{endpoint}/mcp", headers=device_auth, json=call).status_code == 401
    assert client.get(f"{endpoint}/mcp").status_code == 405
    assert client.delete(f"{endpoint}/mcp").status_code == 405
    pending = client.post(f"{endpoint}/mcp", headers=mcp, json=call)
    assert pending.json()["result"]["isError"] is True
    approvals = client.get(f"{endpoint}/approvals", headers=operator).json()["items"]
    assert len(approvals) == 1 and approvals[0]["state"] == "pending"
    assert approvals[0]["review"] == args
    decision = client.post(f"{endpoint}/approvals/{approvals[0]['id']}",
                           headers=operator, json={"decision": "approve"})
    assert decision.status_code == 200, decision.text
    assert client.post(f"{endpoint}/mcp", headers=mcp, json=call).json()["result"]["isError"] is False
    assert client.post(f"{endpoint}/mcp", headers=mcp, json=call).json()["result"]["isError"] is True

    assert client.post(f"{endpoint}/close", headers=operator).status_code == 401
    revoked = client.post(f"{endpoint}/close", headers=device_auth)
    assert revoked.status_code == 200 and revoked.json()["state"] == "revoked"
    assert client.post(f"{endpoint}/mcp", headers=mcp, json=call).status_code == 403
    timeline = client.get(f"{endpoint}/events", headers=operator)
    assert timeline.status_code == 200, timeline.text
    assert timeline.json()["items"][0]["type"] == "device_enrolled"
    assert "mcp_tool_decision" in timeline.text
    assert session["mcp_gateway"]["token"] not in timeline.text
    export = client.get(f"{endpoint}/evidence", headers=developer)
    assert export.status_code == 200 and export.json()["complete"] is True
    assert export.json()["session"]["state"] == "revoked"
    assert session["mcp_gateway"]["token"] not in export.text

    device_path = f"{base}/devices/{device.json()['device_id']}"
    assert client.post(f"{device_path}/revoke", headers=developer).status_code == 403
    assert client.post(f"{device_path}/revoke", headers=operator).json()["state"] == "revoked"
    assert client.post(f"{device_path}/heartbeat", headers=device_auth, json={"harnesses": []}).status_code == 401
