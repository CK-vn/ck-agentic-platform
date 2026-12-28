"""The API edge forwards only coding routes that use backend-issued credentials."""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2] / "infrastructure" / "aws-backend"
pytestmark = pytest.mark.skipif(not ROOT.is_dir(), reason="infrastructure directory is not mounted")


def test_coding_device_routes_are_narrow_and_require_opt_in():
    service = json.loads((ROOT / "service.json").read_text())
    resources = service["Resources"]
    routes = [
        route for route in resources.values()
        if route["Type"] == "AWS::ApiGatewayV2::Route"
        and route["Properties"]["AuthorizationType"] == "NONE"
        and "/govern/coding" in route["Properties"]["RouteKey"]
    ]
    assert {route["Properties"]["RouteKey"]: route["Condition"] for route in routes} == {
        "POST /api/v1/govern/coding/enrollments/exchange": "HasCodingPilot",
        "POST /api/v1/govern/coding/devices/{device_id}/heartbeat": "HasCodingPilot",
        "POST /api/v1/govern/coding/sessions": "HasCodingPilot",
        "POST /api/v1/govern/coding/sessions/{session_id}/close": "HasCodingPilot",
        "POST /api/v1/govern/coding/sessions/{session_id}/mcp": "HasCodingMcp",
        "GET /api/v1/govern/coding/sessions/{session_id}/mcp": "HasCodingMcp",
        "DELETE /api/v1/govern/coding/sessions/{session_id}/mcp": "HasCodingMcp",
    }
    protected = resources["ProtectedApiRoute"]["Properties"]
    assert protected["RouteKey"] == "ANY /api/{proxy+}"
    assert protected["AuthorizationType"] == "JWT"
    assert service["Parameters"]["CodingPilotEnabled"]["Default"] == "false"


def test_issuance_pause_is_opt_in_and_independent_of_pilot_enabled():
    service = json.loads((ROOT / "service.json").read_text())
    pause = service["Parameters"]["CodingPauseIssuance"]
    assert pause["Type"] == "String"
    assert pause["Default"] == "false"
    assert pause["AllowedValues"] == ["true", "false"]
    task = service["Resources"]["Task"]["Properties"]
    env = {entry["Name"]: entry["Value"] for entry in task["ContainerDefinitions"][0]["Environment"]}
    assert env["CK_CODING_PAUSE_ISSUANCE"] == {"Ref": "CodingPauseIssuance"}
    assert env["CK_CODING_PILOT_ENABLED"] == {"Fn::If": ["HasCodingPilot", "true", "false"]}


def test_protected_coding_observation_is_opt_in_and_region_scoped():
    service = json.loads((ROOT / "service.json").read_text())
    param = service["Parameters"]["CodingRequireProtectedGateway"]
    assert param["Default"] == "false"
    assert param["AllowedValues"] == ["true", "false"]
    assert service["Conditions"]["HasCodingProtectedGateway"] == {
        "Fn::Equals": [{"Ref": "CodingRequireProtectedGateway"}, "true"],
    }
    policies = service["Resources"]["TaskRole"]["Properties"]["Policies"]
    condition, grant, unused = next(
        item["Fn::If"] for item in policies
        if item.get("Fn::If", [None])[0] == "HasCodingProtectedGateway"
    )
    assert unused == {"Ref": "AWS::NoValue"}
    assert condition == "HasCodingProtectedGateway"
    rule, = grant["PolicyDocument"]["Statement"]
    assert rule["Action"] == ["elasticloadbalancing:DescribeTargetHealth"]
    assert "aws:RequestedRegion" in rule["Condition"]["StringEquals"]


def test_gateway_decision_export_uses_an_opt_in_log_map_and_exact_secret():
    service = json.loads((ROOT / "service.json").read_text())
    for name in ("CodingDecisionLogGroups", "CodingDecisionCursorSecretArn"):
        assert service["Parameters"][name]["Default"] == ""
    assert {"Condition": "HasCodingProtectedGateway"} in service["Conditions"]["HasCodingDecisionEvidence"]["Fn::And"]
    resources = service["Resources"]
    container, = resources["Task"]["Properties"]["ContainerDefinitions"]
    env = {entry["Name"]: entry["Value"] for entry in container["Environment"]}
    assert env["CK_CODING_DECISION_LOG_GROUPS"] == {
        "Fn::If": ["HasCodingDecisionEvidence", {"Ref": "CodingDecisionLogGroups"}, ""],
    }
    inject = {"Name": "CK_CODING_DECISION_CURSOR_SECRET", "ValueFrom": {"Ref": "CodingDecisionCursorSecretArn"}}
    assert {"Fn::If": ["HasCodingDecisionEvidence", inject, {"Ref": "AWS::NoValue"}]} in container["Secrets"]
    execution_policy, = resources["ExecutionRole"]["Properties"]["Policies"]
    read, = execution_policy["PolicyDocument"]["Statement"]
    assert {"Fn::If": [
        "HasCodingDecisionEvidence", {"Ref": "CodingDecisionCursorSecretArn"}, {"Ref": "AWS::NoValue"},
    ]} in read["Resource"]
