"""Kiro pilot evidence: the vendor's profile readback, and the CK MCP grant of a Kiro session.

All identifiers, tokens and tool arguments are synthetic. Nothing here starts Kiro or calls AWS.
"""

from hashlib import sha256
import json
from types import SimpleNamespace

import boto3
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from moto import mock_aws

from api.routes import govern_coding, govern_coding_evidence
from secure.clients import HttpResponse, TransportError
from services import govern_coding_kiro as kiro
from services import govern_coding_service as coding

PROFILE = "example-profile"


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("CK_CODING_KIRO_REGION", "eu-central-1")
    monkeypatch.setenv("CK_CODING_KIRO_PROFILE_ID", PROFILE)
    return monkeypatch


def _resource(profile=PROFILE, **revisions):
    return {"associatedScopes": [{"scopeType": "PROFILE", "scopeId": profile}], **revisions}


def test_readback_matches_the_configured_profile_even_after_an_empty_page(configured):
    pages = {
        None: {"resources": [], "nextToken": "next"},
        "next": {"resources": [
            _resource("other", enforcingRevision=13),
            _resource(latestRevision=7, enforcingRevision=6),
        ]},
    }
    calls = []

    def page(region, cursor):
        calls.append((region, cursor))
        return pages[cursor]

    configured.setattr(kiro, "_page", page)
    evidence = kiro.read_kiro_enterprise_policy()
    assert calls == [("eu-central-1", None), ("eu-central-1", "next")]
    assert evidence["state"] == "observed"
    assert evidence["enforcing_revision"] == 6
    # A newer publish that is not yet served everywhere stays visible.
    assert evidence["latest_revision"] == 7
    assert evidence["device_applied"] == "unverified"


@pytest.mark.parametrize("latest", [None, True, "7", 0, 5])
def test_readback_drops_a_latest_revision_it_cannot_stand_behind(configured, latest):
    configured.setattr(kiro, "_page", lambda *_: {
        "resources": [_resource(latestRevision=latest, enforcingRevision=6)],
    })
    evidence = kiro.read_kiro_enterprise_policy()
    assert evidence["state"] == "observed"
    assert "latest_revision" not in evidence


@pytest.mark.parametrize("page, state, reason", [
    ({"resources": [_resource("other", enforcingRevision=3)]}, "unverified", "profile_policy_not_observed"),
    ({"resources": [_resource(latestRevision=3)]}, "unverified", "enforcing_revision_missing"),
    ({"resources": [_resource(enforcingRevision=True)]}, "unverified", "enforcing_revision_missing"),
    ({"resources": [], "nextToken": "again"}, "partial", "page_limit"),
    ({"resources": [], "nextToken": 7}, "unavailable", "bad_response"),
])
def test_readback_does_not_report_observed_without_this_profiles_revision(configured, page, state, reason):
    configured.setattr(kiro, "_page", lambda *_: page)
    evidence = kiro.read_kiro_enterprise_policy()
    assert (evidence["state"], evidence["reason"]) == (state, reason)
    assert evidence["device_applied"] == "unverified"
    assert "enforcing_revision" not in evidence


@pytest.mark.parametrize("answer, reason", [
    (TransportError("timeout"), "timeout"),
    (HttpResponse(status=403, body=b'{"message": "synthetic-vendor-detail"}'), "http_403"),
    (HttpResponse(status=200, body=b"not json"), "bad_response"),
    (HttpResponse(status=200, body=b'{"resources": []}', truncated=True), "response_too_large"),
])
def test_refused_or_failed_vendor_read_is_unavailable_and_keeps_no_vendor_text(configured, answer, reason):
    configured.setenv("AWS_ACCESS_KEY_ID", "synthetic")
    configured.setenv("AWS_SECRET_ACCESS_KEY", "synthetic")

    def transport(method, url, **_):
        assert (method, url) == ("POST", "https://management.eu-central-1.kiro.dev/")
        if isinstance(answer, Exception):
            raise answer
        return answer

    configured.setattr(kiro, "default_transport", transport)
    evidence = kiro.read_kiro_enterprise_policy()
    assert (evidence["state"], evidence["reason"]) == ("unavailable", reason)
    assert "synthetic-vendor-detail" not in str(evidence)


@pytest.fixture
def pilot(monkeypatch):
    """One Kiro session on a native route whose policy allows one MCP tool and blocks another."""
    with mock_aws():
        table = boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="coding-test",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in ("pk", "sk")],
            BillingMode="PAY_PER_REQUEST",
        )
        service = coding.CodingService(table, "pilot")
        monkeypatch.setenv("CK_CODING_MCP_API_BASE_URL", "https://api.example.test/api/v1")
        monkeypatch.setenv("CODING_PILOT_SUBJECTS", "developer,colleague,operator")
        monkeypatch.setattr(govern_coding, "_decode_jwt", {
            "developer": {"sub": "developer", "cognito:groups": ["viewer"]},
            "colleague": {"sub": "colleague", "cognito:groups": ["viewer"]},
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
        people = {name: {"Authorization": f"Bearer {name}"} for name in ("developer", "colleague", "operator")}

        def ok(response):
            assert response.status_code == 200, response.text
            return response.json()

        ok(client.post("/govern/coding/policies/pilot/publish", headers=people["operator"], json={
            "expected_version": 0, "display_name": "Pilot", "harnesses": ["kiro-cli"], "mcp_enabled": True,
            "allowed_tools": ["onboarding_standard", "draft_pr_preview"], "blocked_tools": ["draft_pr_preview"],
        }))
        enrollment = ok(client.post("/govern/coding/enrollments", headers=people["developer"],
                                    json={"device_name": "Demo"}))
        device = ok(client.post("/govern/coding/enrollments/exchange", json={"code": enrollment["code"]}))
        session = ok(client.post("/govern/coding/sessions",
                                 headers={"Authorization": f"Bearer {device['device_token']}"}, json={
                                     "device_id": device["device_id"], "harness": "kiro-cli", "version": "3.14.0",
                                 }))
        endpoint = f"/govern/coding/sessions/{session['session_id']}"
        grant = session["mcp_gateway"]["token"]

        def mcp(method, params=None, token=grant):
            return client.post(f"{endpoint}/mcp", headers={"Authorization": f"Bearer {token}"},
                               json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})

        def decision(name, arguments=None):
            reply = ok(mcp("tools/call", {"name": name, "arguments": arguments or {}}))["result"]
            output = json.loads(reply["content"][0]["text"])
            return output["state"], output["reason"], reply["isError"]

        yield SimpleNamespace(
            client=client, ok=ok, people=people, endpoint=endpoint, mcp=mcp, decision=decision,
            secrets=[grant, device["device_token"], enrollment["code"]],
        )


def test_kiro_grant_allows_denies_and_stops_at_operator_revoke(pilot):
    listed = pilot.ok(pilot.mcp("tools/list"))["result"]["tools"]
    assert [tool["name"] for tool in listed] == ["onboarding_standard"]
    assert pilot.decision("onboarding_standard") == ("allowed", "tool_executed", False)
    assert pilot.decision("draft_pr_preview") == ("denied", "tool_not_allowed", True)
    assert pilot.mcp("tools/list", token="x" * 43).status_code == 401

    pilot.ok(pilot.client.post(f"{pilot.endpoint}/revoke", headers=pilot.people["operator"]))
    before = pilot.ok(pilot.client.get(f"{pilot.endpoint}/evidence", headers=pilot.people["operator"]))
    for method, params in (("tools/list", None), ("tools/call", {"name": "onboarding_standard"})):
        refused = pilot.mcp(method, params)
        assert (refused.status_code, refused.json()["detail"]["code"]) == (403, "coding_session_inactive")
    after = pilot.ok(pilot.client.get(f"{pilot.endpoint}/evidence", headers=pilot.people["operator"]))
    assert after["events"] == before["events"]


def test_kiro_evidence_export_carries_decisions_and_no_credential_or_argument(pilot):
    canary = "synthetic-canary-7f3a"
    pilot.decision("onboarding_standard")
    pilot.decision("onboarding_standard", {"note": canary})
    pilot.decision(canary, {"note": canary})

    exported = pilot.client.get(f"{pilot.endpoint}/evidence", headers=pilot.people["developer"])
    body = pilot.ok(exported)
    decisions = [event["data"] for event in body["events"] if event["type"] == "mcp_tool_decision"]
    assert sorted((entry["tool"], entry["decision"], entry["reason"]) for entry in decisions) == [
        ("onboarding_standard", "allowed", "tool_executed"),
        ("onboarding_standard", "denied", "invalid_arguments"),
        ("unregistered_tool", "denied", "tool_not_allowed"),
    ]
    # Inference is Kiro's own, so the export says it has no model usage for this session.
    assert body["session"]["model_route"] == "native"
    assert (body["gateway_usage"]["state"], body["gateway_usage"]["reason"]) == (
        "not_configured", "native_model_route",
    )
    digests = [sha256(secret.encode()).hexdigest() for secret in pilot.secrets]
    for forbidden in [canary, *pilot.secrets, *digests]:
        assert forbidden not in exported.text

    for path in ("evidence", "kiro-policy"):
        refused = pilot.client.get(f"{pilot.endpoint}/{path}", headers=pilot.people["colleague"])
        assert refused.status_code == 404


def test_kiro_policy_route_reports_profile_configuration_not_device_use(pilot, configured):
    configured.setattr(kiro, "_page", lambda *_: {"resources": [_resource(enforcingRevision=6)]})
    read = pilot.ok(pilot.client.get(f"{pilot.endpoint}/kiro-policy", headers=pilot.people["developer"]))
    assert (read["state"], read["enforcing_revision"], read["device_applied"]) == ("observed", 6, "unverified")
