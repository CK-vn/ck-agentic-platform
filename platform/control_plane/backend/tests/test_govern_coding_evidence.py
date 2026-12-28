"""Exercise the enrolled-device and MCP session boundaries together."""

from types import SimpleNamespace

import boto3
from fastapi import FastAPI
from fastapi.testclient import TestClient
from moto import mock_aws

from api.routes import govern_coding, govern_coding_evidence
from secure.telemetry import UsageRecord
from services import govern_coding_service as coding
from test_govern_coding import BASE, enroll, open_session, publish, who
from test_govern_coding import env, gw  # noqa: F401 - shared fixtures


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
