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
