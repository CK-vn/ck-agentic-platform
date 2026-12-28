"""Pilot acceptance: one session's credentials work, are refused outside policy, and die on revoke.

The connector calls the issued gateways itself. No client is started and no provider setting is
read or written. A route is only checked for refusal after revoke if it worked before.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import verify
from .api import Api
from .errors import ConnectorError

UNREGISTERED_MODEL = "ck-verify-unregistered-model"
POLL_SECONDS = 5
# What proves a revocation. Other refusals have other causes: the MCP route answers this code only for
# a session that is no longer active, and LiteLLM answers 401 for a dead key but 403 for model access.
_MCP_REVOKED = "coding_session_inactive"
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}(?:[-+][0-9A-Za-z.]{1,32})?")
_MODEL_CASES = {"model_ping", "model_unregistered", "model_outside_policy", "model_after_revoke",
                "protected_wire", "stream_in_flight_after_revoke"}
_EXTERNAL_CASES = {
    "protected_wire": "protected_wire",
    "stream_in_flight_after_revoke": "protected_wire",
    "signed_in_acceptance": "signed_in",
    "tool_round_trip": "signed_in",
}


class Evidence:
    """Case metadata only. Response bodies, headers and exception messages stay out of this object."""

    def __init__(self, harness: str, environment: str | None, await_revoke: int | None):
        if environment is not None and not _LABEL.fullmatch(environment):
            raise ConnectorError("--environment requires a short alias using letters, digits, dots, underscores or hyphens.")
        self.harness = harness
        self.environment = {"name": environment, "source": "unspecified" if environment is None else "operator-reported"}
        self.version = None
        self.cases = {}
        for case in ("session_open", "mcp_allow_deny", "model_ping", "model_unregistered", "model_outside_policy",
                     "operator_revoke", "session_close", "mcp_after_revoke", "model_after_revoke", *_EXTERNAL_CASES):
            if harness == "kiro-cli" and case in _MODEL_CASES:
                self.record(case, "not_applicable", "native_inference")
            elif case == "operator_revoke" and not await_revoke:
                self.record(case, "not_applicable", "operator_revoke_not_requested")
            else:
                reason = "requires_separate_evidence" if case in _EXTERNAL_CASES else "prerequisite_unmet"
                self.record(case, "blocked", reason)

    def set_version(self, version: str) -> None:
        if _VERSION.fullmatch(version):
            self.version = version

    def record(self, case: str, status: str, error: str | None, started: float | None = None,
               *, operator_reported: bool = False) -> None:
        lane = _EXTERNAL_CASES.get(case, "cli_probe")
        source = "connector-observed" if lane == "cli_probe" else None
        self.cases[case] = {
            "case_id": case,
            "lane": lane,
            "source": "operator-reported" if operator_reported else source,
            "status": status,
            "error_code": error,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "latency_ms": None if started is None else round((time.monotonic() - started) * 1000),
        }

    def write(self, path: Path) -> None:
        payload = {"schema_version": 1, "harness": self.harness, "client_version": self.version,
                   "environment": self.environment, "cases": list(self.cases.values())}
        # Create a private sibling with an unpredictable name. Replace the directory entry, never
        # opening an existing report (which could be a symlink) for writing.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".ck-accept-", delete=False) as handle:
            temporary = Path(handle.name)
            try:
                os.fchmod(handle.fileno(), 0o600)
                json.dump(payload, handle, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)


def report(ok: bool, name: str, detail: str) -> bool:
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)
    return ok


def _status(err: ConnectorError) -> str:
    if err.status is None:
        return "no usable response"
    return f"{err.status} {err.code}" if err.code == _MCP_REVOKED else str(err.status)


class Probes:
    def __init__(self, harness: str, session: dict, outside_model: str | None = None,
                 evidence: Evidence | None = None):
        self._outside = outside_model
        self._harness = harness
        self._model = session["model_gateway"]  # None for Kiro
        gateway = session["mcp_gateway"]
        self._mcp = verify.McpClient(gateway["url"], gateway["token"]) if gateway else None
        self._evidence = evidence
        self.proven = []  # routes that accepted the session credential, MCP first

    def _observed(self, case: str, ok: bool, error: str, started: float, *, operator_reported: bool = False):
        if self._evidence is not None:
            self._evidence.record(case, "pass" if ok else "fail", None if ok else error, started,
                                  operator_reported=operator_reported)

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
            started = time.monotonic()
            try:
                self._mcp.initialize()
                passed = verify.run_checks_on(self._mcp)
                self._observed("mcp_allow_deny", passed, "mcp_decision_mismatch", started)
                if passed:
                    self.proven.append("mcp")
            except ConnectorError as err:
                self._observed("mcp_allow_deny", False, "mcp_probe_failed", started)
                passed = report(False, "mcp", str(err))
        else:
            print("SKIP mcp: the policy issued no MCP gateway")
        if not self._model:
            print("SKIP model: Kiro uses its native inference, which this session does not control")
            return passed
        started = time.monotonic()
        try:
            self._model_request(self._model["model"])
        except ConnectorError as err:
            self._observed("model_ping", False, "model_probe_failed", started)
            return report(False, "model issued", f"request failed ({_status(err)})")
        self.proven.append("model")
        self._observed("model_ping", True, "", started)
        report(True, "model issued", "accepted")
        passed = self._denied(UNREGISTERED_MODEL, "model unregistered name", "model_unregistered") and passed
        if self._outside:
            if self._evidence and self._outside in (UNREGISTERED_MODEL, self._model["model"]):
                self._evidence.record("model_outside_policy", "blocked", "outside_alias_unconfirmed")
                return report(False, "model allowlist", "supply a separate served alias outside policy")
            passed = self._denied(self._outside, f"model outside allowlist {self._outside}",
                                  "model_outside_policy") and passed
        else:
            print("NOTE model allowlist: not checked. Refusing an unregistered name does not show that a "
                  "served model outside this key's allowlist is refused; pass --outside-model for that.")
        return passed

    def _denied(self, model: str, name: str, case: str) -> bool:
        started = time.monotonic()
        claimed = case == "model_outside_policy"
        try:
            self._model_request(model)
        except ConnectorError as err:
            ok = err.status == 403
            self._observed(case, ok, "expected_http_403", started, operator_reported=claimed)
            return report(ok, name, f"{'refused' if ok else 'denial unverified'} ({_status(err)})")
        self._observed(case, False, "unexpected_acceptance", started, operator_reported=claimed)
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
                started = time.monotonic()
                ok, detail = self._refusal(route)
                self._observed(f"{route}_after_revoke", ok, "revocation_refusal_unverified", started)
                passed = report(ok, f"{route} after revoke", detail) and passed
            elif issued:
                print(f"SKIP {route} after revoke: it never accepted the credential")
        return passed

    def await_revoke(self, session_id: str, seconds: int) -> bool:
        """Wait for someone else to revoke the session, then check every route that had worked."""
        if not self.proven:
            return report(False, "operator revoke", "no working route to watch")
        print(f"Revoke session {session_id} as an operator now. Waiting up to {seconds}s.", flush=True)
        started = time.monotonic()
        deadline = started + seconds
        while time.monotonic() < deadline:
            time.sleep(POLL_SECONDS)
            if self._refusal(self.proven[0])[0]:  # MCP when available: polling it costs no model tokens
                self._observed("operator_revoke", True, "", started)
                report(True, "operator revoke", "refusal observed; confirm who revoked in the session timeline")
                return self.refused()
        self._observed("operator_revoke", False, "operator_refusal_not_observed", started)
        return report(False, "operator revoke", "not observed")
