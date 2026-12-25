"""An operator approval applies to one exact tool invocation on one session."""

import boto3
import pytest
from moto import mock_aws

from services.govern_coding_mcp import (
    ApprovalError, CodingMcpTools, CodingToolApprovals, Tool, ToolSession,
)


@mock_aws
def test_only_the_approved_arguments_execute_once():
    table = boto3.resource("dynamodb", region_name="us-east-1").create_table(
        TableName="coding-test",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in ("pk", "sk")],
        BillingMode="PAY_PER_REQUEST",
    )
    approvals = CodingToolApprovals(table, lambda: 1000)
    executions = []
    tool = Tool(
        "Prepare a synthetic PR preview",
        {
            "type": "object",
            "properties": {"title": {"type": "string", "minLength": 1}},
            "required": ["title"],
            "additionalProperties": False,
        },
        executions.append,
        approval_required=True,
    )
    broker = CodingMcpTools({"pr_preview": tool, "export": tool}, approvals)
    session = ToolSession("pilot", "session-a", "developer", "v1",
                          frozenset({"pr_preview", "export"}), frozenset({"export"}))
    other = ToolSession("pilot", "session-b", "developer", "v1",
                        session.allowed_tools, session.blocked_tools)
    assert [entry["name"] for entry in broker.available(session)] == ["pr_preview"]
    assert broker.call(session, "export", {"title": "First"}).reason == "tool_not_allowed"
    first = broker.call(session, "pr_preview", {"title": "First"})
    assert first.state == "approval_required"

    with pytest.raises(ApprovalError, match="different_approver_required"):
        approvals.decide(session, first.approval_id, "developer", approve=True)
    with pytest.raises(ApprovalError, match="approval_not_available"):
        approvals.decide(other, first.approval_id, "operator", approve=True)
    approvals.decide(session, first.approval_id, "operator", approve=True)

    assert broker.call(session, "pr_preview", {"title": "Changed"}).state == "approval_required"
    assert executions == []
    assert broker.call(session, "pr_preview", {"title": "First"}).state == "allowed"
    assert broker.call(session, "pr_preview", {"title": "First"}).reason == "approval_consumed"
    assert executions == [{"title": "First"}]
