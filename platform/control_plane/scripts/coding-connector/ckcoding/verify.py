"""Call the issued MCP gateway directly and check one allowed and one refused tool decision.

This tests the gateway with the session's grant. It does not start Kiro, so it says nothing
about how Kiro loads the server or what else Kiro can reach.
"""
from __future__ import annotations

import json

from .api import Api
from .errors import ConnectorError

PROTOCOL = "2025-06-18"
_PROTOCOLS = ("2025-03-26", "2025-06-18", "2025-11-25")
ALLOWED_TOOL = "onboarding_standard"
UNREGISTERED_TOOL = "ck_verify_unregistered_tool"
# Only these server values are printed, so a response can never put a credential on screen.
_STATES = {"allowed", "denied", "approval_required", "failed"}
_REASONS = {"tool_executed", "tool_not_allowed", "invalid_arguments", "operator_approval_required",
            "approval_denied", "approval_expired", "approval_consumed", "approval_not_available",
            "tool_execution_failed"}
# (tool, expected state, expected reason or None, expected isError)
CHECKS = ((ALLOWED_TOOL, "allowed", None, False), (UNREGISTERED_TOOL, "denied", "tool_not_allowed", True))


class McpClient:
    """Stateless MCP over HTTP POST; the underlying Api refuses redirects."""

    def __init__(self, url: str, token: str):
        self._url, self._api, self._headers, self._id = url, Api(url, token), {}, 0

    def _post(self, message: dict) -> dict:
        return self._api.send(self._url, f"MCP {message['method']}", message, headers=self._headers)

    def request(self, method: str, params: dict) -> dict:
        self._id += 1
        reply = self._post({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
        error = reply.get("error")
        if error is not None:
            code = error.get("code") if isinstance(error, dict) else None
            raise ConnectorError(f"MCP {method} returned JSON-RPC error "
                                 f"{code if isinstance(code, int) else 'without a code'}.")
        if reply.get("jsonrpc") != "2.0" or reply.get("id") != self._id or not isinstance(reply.get("result"), dict):
            raise ConnectorError(f"MCP {method} returned an invalid JSON-RPC response.")
        return reply["result"]

    def initialize(self) -> None:
        result = self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                             "clientInfo": {"name": "ck-coding-verify", "version": "0.1"}})
        version = result.get("protocolVersion")
        if version not in _PROTOCOLS:
            raise ConnectorError("MCP initialize did not agree a supported protocol version.")
        self._headers = {"MCP-Protocol-Version": version}
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def decision(self, tool: str) -> tuple:
        """Return (state, reason, isError). Tool content is read past and discarded."""
        result = self.request("tools/call", {"name": tool, "arguments": {}})
        try:
            output = json.loads(result["content"][0]["text"])
            state, reason = output["state"], output["reason"]
        except (KeyError, IndexError, TypeError, ValueError):
            raise ConnectorError(f"MCP tools/call {tool} returned no gateway decision.") from None
        return (state if isinstance(state, str) and state in _STATES else "unrecognised",
                reason if isinstance(reason, str) and reason in _REASONS else "unrecognised",
                result.get("isError"))


def run_checks(url: str, token: str, report=print) -> bool:
    client = McpClient(url, token)
    client.initialize()
    return run_checks_on(client, report)


def run_checks_on(client: McpClient, report=print) -> bool:
    """The allow and deny checks on an initialized client."""
    passed = True
    for tool, expected_state, expected_reason, expected_error in CHECKS:
        state, reason, is_error = client.decision(tool)
        ok = state == expected_state and expected_reason in (None, reason) and is_error is expected_error
        report(f"{'PASS' if ok else 'FAIL'} {tool}: {state} ({reason})")
        passed = passed and ok
    return passed
