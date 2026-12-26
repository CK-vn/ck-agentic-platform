"""Pilot acceptance: one session's credentials work, are refused outside policy, and die on revoke.

The connector calls the issued gateways itself. No client is started and no provider setting is
read or written. A route is only checked for refusal after revoke if it worked before.
"""
from __future__ import annotations

import time

from . import verify
from .api import Api
from .errors import ConnectorError

UNREGISTERED_MODEL = "ck-verify-unregistered-model"
POLL_SECONDS = 5
# What proves a revocation. Other refusals have other causes: the MCP route answers this code only for
# a session that is no longer active, and LiteLLM answers 401 for a dead key but 403 for model access.
_MCP_REVOKED = "coding_session_inactive"


def report(ok: bool, name: str, detail: str) -> bool:
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)
    return ok


def _status(err: ConnectorError) -> str:
    if err.status is None:
        return "no usable response"
    return f"{err.status} {err.code}" if err.code == _MCP_REVOKED else str(err.status)


class Probes:
    def __init__(self, harness: str, session: dict, outside_model: str | None = None):
        self._outside = outside_model
        self._harness = harness
        self._model = session["model_gateway"]  # None for Kiro
        gateway = session["mcp_gateway"]
        self._mcp = verify.McpClient(gateway["url"], gateway["token"]) if gateway else None
        self.proven = []  # routes that accepted the session credential, MCP first

    def _model_request(self, model: str) -> None:
        """One minimal request on the client's own protocol. The reply's content is discarded."""
        base = self._model["base_url"]
        base = base[:-3] if base.endswith("/v1") else base
        if self._harness == "claude-code":
            path, key, headers = "/v1/messages", "content", {"anthropic-version": "2023-06-01"}
            body = {"model": model, "max_tokens": 1, "messages": [{"role": "user", "content": "ping"}]}
        else:
            path, key, headers = "/v1/responses", "output", {}
            body = {"model": model, "max_output_tokens": 16, "input": "ping"}
        reply = Api(base, self._model["api_key"]).send(base + path, f"POST {path}", body, headers=headers)
        if key not in reply:
            raise ConnectorError(f"POST {path} returned no model reply.")

    def allow(self) -> bool:
        passed = True
        if self._mcp:
            try:
                self._mcp.initialize()
                if verify.run_checks_on(self._mcp):
                    self.proven.append("mcp")
                else:
                    passed = False
            except ConnectorError as err:
                passed = report(False, "mcp", str(err))
        else:
            print("SKIP mcp: the policy issued no MCP gateway")
        if not self._model:
            print("SKIP model: Kiro uses its native inference, which this session does not control")
            return passed
        try:
            self._model_request(self._model["model"])
        except ConnectorError as err:
            return report(False, "model issued", f"request failed ({_status(err)})")
        self.proven.append("model")
        report(True, "model issued", "accepted")
        passed = self._denied(UNREGISTERED_MODEL, "model unregistered name") and passed
        if self._outside:
            passed = self._denied(self._outside, f"model outside allowlist {self._outside}") and passed
        else:
            print("NOTE model allowlist: not checked. Refusing an unregistered name does not show that a "
                  "served model outside this key's allowlist is refused; pass --outside-model for that.")
        return passed

    def _denied(self, model: str, name: str) -> bool:
        try:
            self._model_request(model)
        except ConnectorError as err:
            ok = err.status == 403
            return report(ok, name, f"{'refused' if ok else 'denial unverified'} ({_status(err)})")
        return report(False, name, "accepted")

    def _refusal(self, route: str) -> tuple:
        """(revocation shown, description). An outage, server error or other refusal does not show it."""
        try:
            if route == "mcp":
                self._mcp.decision(verify.ALLOWED_TOOL)
            else:
                self._model_request(self._model["model"])
        except ConnectorError as err:
            expected = (403, _MCP_REVOKED) if route == "mcp" else (401, None)
            observed = (err.status, err.code if route == "mcp" else None)
            if observed == expected:
                return True, f"refused ({_status(err)})"
            return False, f"no refusal ({_status(err)})"
        return False, "still accepted"

    def refused(self) -> bool:
        passed = bool(self.proven)
        for route, issued in (("mcp", self._mcp), ("model", self._model)):
            if route in self.proven:
                ok, detail = self._refusal(route)
                passed = report(ok, f"{route} after revoke", detail) and passed
            elif issued:
                print(f"SKIP {route} after revoke: it never accepted the credential")
        return passed

    def await_revoke(self, session_id: str, seconds: int) -> bool:
        """Wait for someone else to revoke the session, then check every route that had worked."""
        if not self.proven:
            return report(False, "operator revoke", "no working route to watch")
        print(f"Revoke session {session_id} as an operator now. Waiting up to {seconds}s.", flush=True)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            time.sleep(POLL_SECONDS)
            if self._refusal(self.proven[0])[0]:  # MCP when available: polling it costs no model tokens
                report(True, "operator revoke", "refusal observed; confirm who revoked in the session timeline")
                return self.refused()
        return report(False, "operator revoke", "not observed")
