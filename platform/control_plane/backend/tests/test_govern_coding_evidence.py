"""Exercise the enrolled-device and MCP session boundaries together."""

from types import SimpleNamespace

import boto3
from fastapi import FastAPI
from fastapi.testclient import TestClient
from moto import mock_aws

from api.routes import govern_coding, govern_coding_evidence
from services import govern_coding_service as coding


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
        readiness=lambda harness: SimpleNamespace(ready=True, model_route="native"),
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
