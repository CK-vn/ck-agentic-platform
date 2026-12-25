"""MCP tool policy and approval state for the Agentic Coding pilot."""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest
import json
from secrets import token_urlsafe
from typing import Any, Callable, Literal
from urllib.parse import urlsplit

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from jsonschema import Draft202012Validator

from services.govern_coding_github import GitHubDraftPrError, TOOL_NAME, github_draft_pr_tool


@dataclass(frozen=True)
class Tool:
    description: str
    schema: dict[str, Any]
    run: Callable[[dict[str, Any]], Any]
    approval_required: bool = False
    approval_scope: str = ""
    review_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolSession:
    tenant: str
    session_id: str
    developer: str
    policy_version: str
    allowed_tools: frozenset[str]
    blocked_tools: frozenset[str]


@dataclass(frozen=True)
class ToolDecision:
    state: Literal["allowed", "denied", "approval_required", "failed"]
    reason: str
    approval_id: str | None = None
    content: Any = None


class ApprovalError(Exception):
    """A requested state transition was refused."""


@dataclass(frozen=True)
class McpGrant:
    url: str
    token: str = field(repr=False)


class CodingMcpAccess:
    """Issue and validate a credential dedicated to one MCP session."""

    def __init__(self, table: Any, now_epoch: Callable[[], int], api_base_url: str):
        base = urlsplit(api_base_url)
        if (
            base.scheme != "https" or not base.hostname or base.username or base.password
            or base.query or base.fragment
        ):
            raise ValueError("mcp_api_base_must_be_https")
        self.table = table
        self.now_epoch = now_epoch
        self.api_base_url = api_base_url.rstrip("/")

    @staticmethod
    def _key(session: ToolSession) -> dict[str, str]:
        return {"pk": f"CODING_MCP#{session.tenant}#{session.session_id}", "sk": "GRANT"}

    def issue(self, session: ToolSession, expires_at_epoch: int) -> McpGrant:
        if expires_at_epoch <= self.now_epoch():
            raise ValueError("mcp_session_expired")
        token = token_urlsafe(32)
        self.table.put_item(
            Item={
                **self._key(session),
                "token_digest": sha256(token.encode()).hexdigest(),
                "policy_version": session.policy_version,
                "expires_at_epoch": expires_at_epoch,
            },
            ConditionExpression="attribute_not_exists(pk)",
        )
        url = f"{self.api_base_url}/govern/coding/sessions/{session.session_id}/mcp"
        return McpGrant(url, token)

    def verify(self, session: ToolSession, token: str) -> bool:
        if len(token) != 43 or not token.isascii():
            return False
        grant = self.table.get_item(Key=self._key(session), ConsistentRead=True).get("Item")
        if not grant or grant["policy_version"] != session.policy_version:
            return False
        return int(grant["expires_at_epoch"]) > self.now_epoch() and compare_digest(
            sha256(token.encode()).hexdigest(), grant["token_digest"],
        )


def _approval_id(session: ToolSession, name: str, tool: Tool, arguments: dict[str, Any]) -> str:
    canonical = json.dumps(
        [session.policy_version, name, tool.approval_scope, arguments], ensure_ascii=False,
        sort_keys=True, separators=(",", ":"), allow_nan=False,
    )
    return sha256(canonical.encode()).hexdigest()


class CodingToolApprovals:
    """Store and claim approvals within the enrolled session's partition."""

    def __init__(self, table: Any, now_epoch: Callable[[], int], approval_ttl: int = 600):
        self.table = table
        self.now_epoch = now_epoch
        self.approval_ttl = approval_ttl

    def _key(self, session: ToolSession, approval_id: str) -> dict[str, str]:
        return {"pk": f"CODING_MCP#{session.tenant}#{session.session_id}", "sk": f"APR#{approval_id}"}

    def list(self, session: ToolSession) -> list[dict[str, Any]]:
        result = self.table.query(
            KeyConditionExpression=Key("pk").eq(self._key(session, "")["pk"]) & Key("sk").begins_with("APR#"),
            ConsistentRead=True,
            Limit=100,
        )
        return [
            {
                "id": row["sk"].removeprefix("APR#"),
                "tool": row["tool"],
                "state": "expired" if int(row["expires_at_epoch"]) <= self.now_epoch() else row["state"],
                "expires_at_epoch": int(row["expires_at_epoch"]),
                "review": row.get("review", {}),
            }
            for row in result["Items"]
        ]

    def get_or_request(
        self, session: ToolSession, approval_id: str, name: str, review: dict[str, str],
    ) -> str:
        key = self._key(session, approval_id)
        row = self.table.get_item(Key=key, ConsistentRead=True).get("Item")
        if row is not None:
            return "expired" if int(row["expires_at_epoch"]) <= self.now_epoch() else row["state"]

        try:
            self.table.put_item(
                Item={
                    **key,
                    "developer": session.developer,
                    "policy_version": session.policy_version,
                    "tool": name,
                    "review": review,
                    "state": "pending",
                    "expires_at_epoch": self.now_epoch() + self.approval_ttl,
                },
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            # A concurrent request created the same approval.
        return "pending"

    def _transition(
        self, session: ToolSession, approval_id: str, previous: str, target: str, actor: str,
    ) -> None:
        try:
            self.table.update_item(
                Key=self._key(session, approval_id),
                UpdateExpression="SET #state = :target, updated_by = :actor",
                ConditionExpression="#state = :previous AND expires_at_epoch > :now AND policy_version = :policy",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues={
                    ":previous": previous, ":target": target, ":now": self.now_epoch(),
                    ":actor": actor, ":policy": session.policy_version,
                },
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            raise ApprovalError("approval_not_available") from exc

    def decide(self, session: ToolSession, approval_id: str, actor: str, *, approve: bool) -> None:
        if actor == session.developer:
            raise ApprovalError("different_approver_required")
        self._transition(session, approval_id, "pending", "approved" if approve else "denied", actor)

    def claim(self, session: ToolSession, approval_id: str) -> None:
        self._transition(session, approval_id, "approved", "consumed", session.developer)


class CodingMcpTools:
    """Expose explicitly registered tools and validate every invocation against policy."""

    def __init__(self, tools: dict[str, Tool], approvals: CodingToolApprovals):
        self.tools = tools
        self.approvals = approvals

    @staticmethod
    def _allowed(session: ToolSession, name: str) -> bool:
        return name in session.allowed_tools and name not in session.blocked_tools

    def available(self, session: ToolSession) -> list[dict[str, Any]]:
        return [
            {"name": name, "description": tool.description, "inputSchema": tool.schema}
            for name, tool in sorted(self.tools.items())
            if self._allowed(session, name)
        ]

    def call(self, session: ToolSession, name: str, arguments: dict[str, Any]) -> ToolDecision:
        tool = self.tools.get(name)
        if tool is None or not self._allowed(session, name):
            return ToolDecision("denied", "tool_not_allowed")
        if not Draft202012Validator(tool.schema).is_valid(arguments):
            return ToolDecision("denied", "invalid_arguments")

        approval_id = None
        if tool.approval_required:
            approval_id = _approval_id(session, name, tool, arguments)
            review = {
                key: value[:256] for key in tool.review_fields
                if isinstance(value := arguments.get(key), str)
            }
            if tool.approval_scope:
                review["target"] = tool.approval_scope
            approval = self.approvals.get_or_request(session, approval_id, name, review)
            if approval == "pending":
                return ToolDecision("approval_required", "operator_approval_required", approval_id)
            if approval != "approved":
                return ToolDecision("denied", f"approval_{approval}", approval_id)
            try:
                self.approvals.claim(session, approval_id)
            except ApprovalError:
                return ToolDecision("denied", "approval_not_available", approval_id)

        try:
            result = tool.run(arguments)
        except GitHubDraftPrError as exc:
            return ToolDecision("failed", exc.code, approval_id)
        except Exception:
            # A handler can fail after an external side effect. Do not release the claim.
            return ToolDecision("failed", "tool_execution_failed", approval_id)
        return ToolDecision("allowed", "tool_executed", approval_id, result)


def demo_tools() -> dict[str, Tool]:
    """The pilot's built-in tools operate on synthetic data."""
    return {
        "onboarding_standard": Tool(
            "Read the validation standard for the synthetic customer onboarding API.",
            {"type": "object", "additionalProperties": False},
            lambda _: {
                "synthetic": True,
                "required": ["name", "email"],
                "rules": {"name": "non-empty after trimming", "email": "valid email address"},
            },
        ),
        "draft_pr_preview": Tool(
            "Prepare a synthetic draft pull request preview after operator approval.",
            {
                "type": "object",
                "required": ["title", "summary"],
                "properties": {
                    "title": {"type": "string", "minLength": 1, "maxLength": 120},
                    "summary": {"type": "string", "minLength": 1, "maxLength": 2000},
                },
                "additionalProperties": False,
            },
            lambda args: {"synthetic": True, "state": "preview", **args},
            approval_required=True,
            review_fields=("title", "summary"),
        ),
    }


def pilot_tools() -> dict[str, Tool]:
    tools = demo_tools()
    try:
        spec = github_draft_pr_tool()
    except ValueError:
        # The synthetic tools remain available without a configured GitHub pilot.
        return tools
    if spec:
        tools[TOOL_NAME] = Tool(
            description=spec.description, schema=spec.schema, run=spec.run,
            approval_required=spec.approval_required, approval_scope=spec.approval_scope,
            review_fields=spec.review_fields,
        )
    return tools


_SUPPORTED_PROTOCOLS = frozenset({"2025-03-26", "2025-06-18", "2025-11-25"})


def handle_mcp_message(
    message: Any,
    tools: CodingMcpTools,
    session: ToolSession,
    record: Callable[[str, ToolDecision], None],
) -> tuple[int, dict[str, Any] | None]:
    """Handle the stateless JSON response mode of the MCP Streamable HTTP transport."""
    valid_request = isinstance(message, dict) and message.get("jsonrpc") == "2.0"
    request_id = message.get("id") if valid_request else None
    response = {"jsonrpc": "2.0", "id": request_id}

    def error(code: int, description: str) -> tuple[int, dict[str, Any]]:
        return 200, {**response, "error": {"code": code, "message": description}}

    if not valid_request or not isinstance(message.get("method"), str):
        return error(-32600, "Invalid request")
    method = message["method"]
    if "id" not in message:
        return 202, None
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
        return error(-32600, "Invalid request ID")
    params = message.get("params", {})
    if not isinstance(params, dict):
        return error(-32602, "Invalid params")

    if method == "initialize":
        requested = params.get("protocolVersion")
        if not isinstance(requested, str):
            return error(-32602, "protocolVersion is required")
        result = {
            "protocolVersion": requested if requested in _SUPPORTED_PROTOCOLS else "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "ck-agentic-coding", "version": "1.0.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": tools.available(session)}
    elif method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return error(-32602, "Invalid tool call")
        try:
            decision = tools.call(session, name, arguments)
        except ValueError:
            return error(-32602, "Invalid arguments")
        record(name if name in tools.tools else "unregistered_tool", decision)
        output = {"state": decision.state, "reason": decision.reason}
        if decision.approval_id:
            output["approval_id"] = decision.approval_id
        if decision.content is not None:
            output["result"] = decision.content
        result = {
            "content": [{"type": "text", "text": json.dumps(output)}],
            "isError": decision.state != "allowed",
        }
    else:
        return error(-32601, "Method not found")
    return 200, {**response, "result": result}
