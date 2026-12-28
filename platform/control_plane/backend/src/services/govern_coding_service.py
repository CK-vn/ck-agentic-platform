"""Pilot coding control plane: enrollment, devices, policy revisions, sessions and evidence.

One DynamoDB table (`CODING_TABLE_NAME`, keys `pk`/`sk`, TTL `expires_at_epoch`):

    CODE#<sha256>          CODE                        one-time enrollment code (hash only)
    T#<tenant>             DEVICE#<id>                 device, with the hash of its credential
    T#<tenant>             POLICYHEAD#<policy>         latest published revision number
    T#<tenant>             POLICY#<policy>#V#<n>       immutable revision
    T#<tenant>             ASSIGN#<harness>            revision in effect for a harness
    T#<tenant>             SESSION#<id>                session and its server-side gateway binding
    T#<tenant>             SLOT#<device>#<harness>     the one session that may hold a key
    T#<tenant>#S#<session> EVT#<observed_at>#<id>      evidence, in time order
    T#<tenant>#S#<session> EVTID#<id>                  evidence deduplication

The tenant is always `CODING_PILOT_TENANT`, never anything a caller sends. No plaintext code,
device credential or gateway key is stored or logged.

Session states: issuing, active, issue_failed, revoke_pending, revoked, revoke_failed. A device
gets a new key for a harness only after the previous session is `revoked` or `issue_failed`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import importlib
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Mapping, Optional

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from core import aws_clients
from core.config import settings
from models.govern_coding import KIRO_HARNESSES

logger = logging.getLogger(__name__)

CODE_TTL_S = 600
DEVICE_TTL_S = 30 * 24 * 3600
#: An issue call older than this is taken to be dead, so a revoke may act on its reservation.
ISSUE_WINDOW_S = 120
TERMINAL = ("revoked", "issue_failed")
_REVOKE_STATES = {"Confirmed": "revoked", "Pending": "revoke_pending", "Failed": "revoke_failed"}
_TOKEN = re.compile(r"^ckd_([0-9a-f]{32})\.([A-Za-z0-9_-]{20,128})$")
_CODE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,79}$")
_EVENT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_EVENT_DATA = (
    "decision", "model", "tool", "reason", "http_status", "state",
    "actor", "pr_number", "pr_url", "commit_sha",
)


def event_metadata(data: Mapping[str, Any]) -> Dict[str, Any]:
    """The event fields allowed in storage and in a session evidence export."""
    return {key: value[:256] if isinstance(value, str) else value for key, value in data.items()
            if key in _EVENT_DATA and isinstance(value, (str, int, bool))}


class CodingError(Exception):
    """`code` is a machine-readable reason; it never carries vendor text or credentials."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def now_epoch() -> int:
    return int(time.time())


def _iso(epoch: Optional[float] = None) -> str:
    at = datetime.now(timezone.utc) if epoch is None else datetime.fromtimestamp(epoch, timezone.utc)
    return at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _plain(value: Any) -> Any:
    """DynamoDB numbers come back as Decimal; hand out ordinary ints and floats."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _reason(exc: Any, default: str) -> str:
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and _CODE.match(code) else default


def pilot_subjects() -> frozenset:
    """Exact Cognito subjects in the pilot. Empty admits nobody."""
    return frozenset(s.strip() for s in os.environ.get("CODING_PILOT_SUBJECTS", "").split(",") if s.strip())


def require_pilot_subject(subject: str) -> None:
    if subject not in pilot_subjects():
        raise CodingError(403, "not_in_coding_pilot")


def _require_issuance_enabled() -> None:
    if os.environ.get("CK_CODING_PAUSE_ISSUANCE", "").strip().lower() == "true":
        raise CodingError(503, "coding_issuance_paused")


# --------------------------------------------------------------------------- gateway seam


class _Grant:
    def __init__(self, binding: Dict[str, Any], base_url: str, model: str, api_key: str, expires_at: Any):
        self.binding, self.base_url, self.model, self.api_key = binding, base_url, model, api_key
        self.expires_at = expires_at.isoformat() if isinstance(expires_at, datetime) else expires_at


class GatewayPort:
    """`services.govern_coding_gateway` with plain dicts for bindings, so they can be stored."""

    def __init__(self, module: Any):
        self._module = module
        self._gateway = module.get_coding_gateway()

    def _request(self, session_id: str, developer: str, harness: str, version: str = "") -> Any:
        return self._module.CodingIssueRequest(session_id=session_id, developer=developer, harness=harness,
                                               client_version=version)

    def _binding(self, row: Mapping[str, Any]) -> Any:
        return self._module.CodingBinding.from_dict(dict(row))

    def readiness(self, harness: str, version: str) -> Any:
        return self._gateway.readiness(harness, version)

    def reserve(self, session_id: str, developer: str, harness: str) -> Optional[Dict[str, Any]]:
        binding = self._gateway.reserve(self._request(session_id, developer, harness))
        return None if binding is None else binding.to_dict()

    def issue(self, session_id: str, developer: str, harness: str, binding: Mapping[str, Any], version: str) -> Optional[_Grant]:
        grant = self._gateway.issue(self._request(session_id, developer, harness, version), self._binding(binding))
        if grant is None:
            return None
        return _Grant(grant.binding.to_dict(), grant.base_url, grant.model, grant.api_key, grant.expires_at)

    def revoke(self, binding: Mapping[str, Any], requested_by: Optional[str] = None) -> str:
        return self._gateway.revoke(self._binding(binding), requested_by=requested_by).state


def gateway_provider() -> Any:
    try:
        return GatewayPort(importlib.import_module("services.govern_coding_gateway"))
    except ImportError as exc:
        logger.error("coding gateway adapter is not available: %s", type(exc).__name__)
        raise CodingError(503, "gateway_not_integrated") from None


# --------------------------------------------------------------------------- service


class CodingService:
    def __init__(self, table: Any, tenant: str):
        self.table, self.tenant = table, tenant
        self.pk = f"T#{tenant}"

    @classmethod
    def from_env(cls) -> "CodingService":
        name = os.environ.get("CODING_TABLE_NAME", "").strip()
        tenant = os.environ.get("CODING_PILOT_TENANT", "").strip()
        if not name or not tenant:
            raise CodingError(503, "coding_pilot_not_configured")
        region = os.environ.get("AWS_REGION") or settings.AWS_REGION
        return cls(aws_clients.resource("dynamodb", region).Table(name), tenant)

    # -- storage helpers

    def _get(self, sk: str, pk: Optional[str] = None) -> Optional[Dict[str, Any]]:
        item = self.table.get_item(Key={"pk": pk or self.pk, "sk": sk}, ConsistentRead=True).get("Item")
        return None if item is None else _plain(item)

    def _list(self, prefix: str) -> List[Dict[str, Any]]:
        kwargs: Dict[str, Any] = {
            "KeyConditionExpression": Key("pk").eq(self.pk) & Key("sk").begins_with(prefix), "ConsistentRead": True}
        items: List[Dict[str, Any]] = []
        while True:
            page = self.table.query(**kwargs)
            items.extend(page["Items"])
            if "LastEvaluatedKey" not in page:
                return _plain(items)
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def _put(self, item: Dict[str, Any], condition: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
        put: Dict[str, Any] = {"TableName": self.table.name, "Item": item, **extra}
        if condition:
            put["ConditionExpression"] = condition
        return {"Put": put}

    def _transact(self, items: List[Dict[str, Any]]) -> bool:
        """False when a condition failed. Anything else is a store failure and raises."""
        try:
            self.table.meta.client.transact_write_items(TransactItems=items)
        except ClientError as exc:
            reasons = exc.response.get("CancellationReasons") or []
            if exc.response["Error"]["Code"] == "TransactionCanceledException" and any(
                    r.get("Code") in ("ConditionalCheckFailed", "TransactionConflict") for r in reasons):
                return False
            raise
        return True

    def _update_session(self, session_id: str, values: Dict[str, Any], expected: Optional[str] = None) -> bool:
        """With `expected`, only from that state; False when the session has moved on."""
        kwargs: Dict[str, Any] = {
            "Key": {"pk": self.pk, "sk": f"SESSION#{session_id}"},
            "UpdateExpression": "SET " + ", ".join(f"#{k} = :{k}" for k in values),
            "ExpressionAttributeNames": {f"#{k}": k for k in values},
            "ExpressionAttributeValues": {f":{k}": v for k, v in values.items()},
        }
        if expected:
            kwargs["ConditionExpression"] = "#state = :expected"
            kwargs["ExpressionAttributeNames"]["#state"] = "state"
            kwargs["ExpressionAttributeValues"][":expected"] = expected
        try:
            self.table.update_item(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise
        return True

    # -- enrollment and devices

    def create_enrollment(self, subject: str, device_name: str) -> Dict[str, str]:
        _require_issuance_enabled()
        code = secrets.token_urlsafe(24)
        expires = now_epoch() + CODE_TTL_S
        self.table.put_item(Item={
            "pk": f"CODE#{_sha(code)}", "sk": "CODE", "tenant": self.tenant, "owner": subject,
            "device_name": device_name, "created_at": _iso(), "expires_at_epoch": expires},
            ConditionExpression="attribute_not_exists(pk)")
        return {"code": code, "expires_at": _iso(expires)}

    def pending_enrollment(self, code: str) -> Dict[str, Any]:
        record = self._get("CODE", pk=f"CODE#{_sha(code)}")
        if (not record or record["tenant"] != self.tenant or "consumed_at" in record
                or record["expires_at_epoch"] <= now_epoch()):
            raise CodingError(401, "enrollment_code_invalid")
        return record

    def exchange(self, code: str, record: Mapping[str, Any]) -> Dict[str, str]:
        """Consume the code and create the device in one transaction."""
        require_pilot_subject(record["owner"])
        _require_issuance_enabled()
        device_id, secret = uuid.uuid4().hex, secrets.token_urlsafe(32)
        token, expires = f"ckd_{device_id}.{secret}", now_epoch() + DEVICE_TTL_S
        consumed = {"Update": {
            "TableName": self.table.name, "Key": {"pk": f"CODE#{_sha(code)}", "sk": "CODE"},
            "UpdateExpression": "SET consumed_at = :at, device_id = :device",
            "ConditionExpression": "attribute_exists(pk) AND attribute_not_exists(consumed_at) "
                                   "AND expires_at_epoch > :now AND tenant = :tenant",
            "ExpressionAttributeValues": {":at": _iso(), ":device": device_id, ":now": now_epoch(),
                                          ":tenant": self.tenant}}}
        device = self._put({
            "pk": self.pk, "sk": f"DEVICE#{device_id}", "device_id": device_id, "owner": record["owner"],
            "device_name": record["device_name"], "token_hash": _sha(token), "created_at": _iso(),
            "token_expires_epoch": expires, "harnesses": []}, "attribute_not_exists(pk)")
        if not self._transact([consumed, device]):
            raise CodingError(401, "enrollment_code_invalid")
        return {"device_id": device_id, "device_token": token, "expires_at": _iso(expires)}

    def authenticate_device(self, token: str) -> Dict[str, Any]:
        match = _TOKEN.match(token or "")
        device = self._get(f"DEVICE#{match.group(1)}") if match else None
        if (not device or not hmac.compare_digest(device["token_hash"], _sha(token))
                or device.get("token_revoked_at")
                or device["token_expires_epoch"] <= now_epoch()):
            raise CodingError(401, "device_credential_invalid")
        require_pilot_subject(device["owner"])
        return device

    def heartbeat(self, device: Mapping[str, Any], harnesses: List[Dict[str, str]],
                  applied_policy_version: Optional[int]) -> Dict[str, str]:
        seen = _iso()
        self.table.update_item(
            Key={"pk": self.pk, "sk": f"DEVICE#{device['device_id']}"},
            UpdateExpression="SET last_seen_at = :seen, harnesses = :h, applied_policy_version = :v",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":seen": seen, ":h": harnesses, ":v": applied_policy_version})
        return {"last_seen_at": seen}

    def list_devices(self, owner: Optional[str]) -> List[Dict[str, Any]]:
        fields = ("device_id", "device_name", "owner", "created_at", "last_seen_at", "harnesses",
                  "applied_policy_version", "token_revoked_at")
        return [{**{f: d.get(f) for f in fields}, "expires_at": _iso(d["token_expires_epoch"]),
                 "report_source": "device"}
                for d in self._list("DEVICE#") if owner is None or d["owner"] == owner]

    def revoke_device(self, device_id: str, actor: str) -> Dict[str, Any]:
        key = f"DEVICE#{device_id}"
        device = self._get(key) if re.fullmatch(r"[0-9a-f]{32}", device_id) else None
        if not device:
            raise CodingError(404, "device_not_found")
        self.table.update_item(
            Key={"pk": self.pk, "sk": key},
            UpdateExpression="SET token_revoked_at = if_not_exists(token_revoked_at, :at), "
                             "token_revoked_by = if_not_exists(token_revoked_by, :actor)",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":at": _iso(), ":actor": actor},
        )
        sessions = [
            {"session_id": row["session_id"], "state": self._settle(row, actor)}
            for row in self._list("SESSION#")
            if row["device_id"] == device_id and row["state"] not in TERMINAL
        ]
        return {"state": "revoked", "sessions": sessions}

    # -- policy

    def publish(self, policy_id: str, body: Mapping[str, Any], actor: str) -> Dict[str, Any]:
        expected = body["expected_version"]
        if expected:
            self._refuse_harness_removal(policy_id, expected, body["harnesses"])
        version, at = expected + 1, _iso()
        document = {k: v for k, v in body.items() if k != "expected_version"}
        revision = {**document, "pk": self.pk, "sk": f"POLICY#{policy_id}#V#{version:08d}", "policy_id": policy_id,
                    "version": version, "published_by": actor, "published_at": at}
        head = {"pk": self.pk, "sk": f"POLICYHEAD#{policy_id}", "policy_id": policy_id, "version": version}
        items = [
            self._put(revision, "attribute_not_exists(pk)"),
            self._put(head, "attribute_not_exists(pk)") if expected == 0 else
            self._put(head, "#v = :expected", ExpressionAttributeNames={"#v": "version"},
                      ExpressionAttributeValues={":expected": expected}),
        ]
        items += [self._put({"pk": self.pk, "sk": f"ASSIGN#{h}", "harness": h, "policy_id": policy_id,
                             "version": version, "assigned_by": actor, "assigned_at": at})
                  for h in sorted(set(body["harnesses"]))]
        if not self._transact(items):
            raise CodingError(409, "policy_revision_conflict")
        return {"policy_id": policy_id, "version": version, "published_by": actor, "published_at": at}

    def _refuse_harness_removal(self, policy_id: str, expected: int, harnesses: List[str]) -> None:
        """Dropping a harness would leave it on the older revision while the policy list shows the
        new one. The pilot refuses that; a harness another policy has taken over may be left out."""
        previous = self._get(f"POLICY#{policy_id}#V#{expected:08d}")
        for harness in set((previous or {}).get("harnesses", [])) - set(harnesses):
            assignment = self._get(f"ASSIGN#{harness}")
            if assignment and assignment["policy_id"] == policy_id:
                raise CodingError(409, "policy_harness_removal_unsupported")

    def _revision(self, policy_id: str, version: int) -> Dict[str, Any]:
        item = self._get(f"POLICY#{policy_id}#V#{version:08d}")
        if not item:
            raise CodingError(503, "policy_revision_missing")
        return item

    def list_policies(self) -> List[Dict[str, Any]]:
        out = []
        for head in self._list("POLICYHEAD#"):
            revision = self._revision(head["policy_id"], head["version"])
            out.append({k: v for k, v in revision.items() if k not in ("pk", "sk")})
        return out

    # -- sessions

    def session(self, session_id: str, owner: Optional[str] = None) -> Dict[str, Any]:
        """Server-side view, including the gateway binding. Never return it to a client as is."""
        item = self._get(f"SESSION#{session_id}") if re.fullmatch(r"[0-9a-f]{32}", session_id) else None
        if not item or (owner is not None and item["owner"] != owner):
            raise CodingError(404, "session_not_found")
        return item

    def list_sessions(self, owner: Optional[str]) -> List[Dict[str, Any]]:
        fields = ("session_id", "device_id", "owner", "harness", "version", "policy_id", "policy_version",
                  "model_route", "state", "created_at", "revoked_at")
        return [{f: s.get(f) for f in fields}
                for s in self._list("SESSION#") if owner is None or s["owner"] == owner]

    def open_session(self, device: Mapping[str, Any], harness: str, version: str) -> Dict[str, Any]:
        _require_issuance_enabled()
        owner, device_id = device["owner"], device["device_id"]
        assignment = self._get(f"ASSIGN#{harness}")
        if not assignment:
            raise CodingError(409, "no_policy_assigned")
        policy = self._revision(assignment["policy_id"], assignment["version"])
        mcp_required = policy["mcp_enabled"]
        if harness in KIRO_HARNESSES and not mcp_required:
            raise CodingError(409, "mcp_not_enabled_by_policy")
        if mcp_required:
            from services.govern_coding_mcp import CodingMcpAccess

            try:
                CodingMcpAccess(self.table, now_epoch, os.environ.get("CK_CODING_MCP_API_BASE_URL", ""))
            except ValueError:
                raise CodingError(503, "mcp_gateway_not_configured") from None
        gateway = gateway_provider()
        try:
            readiness = gateway.readiness(harness, version)
        except Exception as exc:  # noqa: BLE001 - reported as a reason code, never as vendor text
            raise CodingError(503, _reason(exc, "gateway_unavailable")) from None
        if not readiness.ready:
            raise CodingError(503, _reason(readiness, "gateway_not_ready"))
        native = readiness.model_route == "native"
        if native and harness not in KIRO_HARNESSES:
            raise CodingError(503, "gateway_route_invalid")
        if not native and policy["models"] and readiness.model not in policy["models"]:
            raise CodingError(409, "model_not_allowed_by_policy")

        previous = self._free_slot(device_id, harness, owner)
        session_id = uuid.uuid4().hex
        binding = None
        if not native:
            try:
                binding = gateway.reserve(session_id, owner, harness)
            except Exception as exc:  # noqa: BLE001
                raise CodingError(503, _reason(exc, "gateway_unavailable")) from None
            if binding is None:
                raise CodingError(503, "gateway_reservation_missing")

        session = {
            "pk": self.pk, "sk": f"SESSION#{session_id}", "session_id": session_id, "device_id": device_id,
            "owner": owner, "harness": harness, "version": version, "policy_id": policy["policy_id"],
            "policy_version": policy["version"], "model_route": readiness.model_route,
            "state": "active" if native else "issuing", "created_at": _iso(),
            "issue_open": not native, "issue_started_epoch": now_epoch()}
        if binding is not None:
            session["binding"] = binding
        slot = {"pk": self.pk, "sk": f"SLOT#{device_id}#{harness}", "session_id": session_id}
        claim = (self._put(slot, "attribute_not_exists(pk)") if previous is None else
                 self._put(slot, "session_id = :previous", ExpressionAttributeValues={":previous": previous}))
        device_still_active = {"ConditionCheck": {
            "TableName": self.table.name,
            "Key": {"pk": self.pk, "sk": f"DEVICE#{device_id}"},
            "ConditionExpression": "token_expires_epoch > :now AND attribute_not_exists(token_revoked_at)",
            "ExpressionAttributeValues": {":now": now_epoch()},
        }}
        if not self._transact([device_still_active, self._put(session, "attribute_not_exists(pk)"), claim]):
            current_device = self._get(f"DEVICE#{device_id}")
            if not current_device or current_device.get("token_revoked_at") or current_device["token_expires_epoch"] <= now_epoch():
                raise CodingError(401, "device_credential_invalid")
            raise CodingError(409, "session_issue_in_progress")

        result = {"session_id": session_id, "policy_version": policy["version"],
                  "model_route": readiness.model_route, "mcp_required": mcp_required}
        if native:
            self._lifecycle(session_id, "session_opened", {"state": "active"})
            return result
        grant = self._issue(gateway, session, binding)
        self._lifecycle(session_id, "session_opened", {"state": "active", "model": grant.model})
        result["model_gateway"] = {"base_url": grant.base_url, "model": grant.model, "api_key": grant.api_key}
        result["expires_at"] = grant.expires_at
        return result

    def _free_slot(self, device_id: str, harness: str, owner: str) -> Optional[str]:
        """The slot's last session, once it can no longer hold a live key."""
        slot = self._get(f"SLOT#{device_id}#{harness}")
        if not slot:
            return None
        prior = self.session(slot["session_id"])
        if prior["state"] not in TERMINAL:
            if self._issue_in_flight(prior):
                raise CodingError(409, "session_issue_in_progress")
            if self._settle(prior, owner) != "revoked":
                raise CodingError(503, "prior_session_revoke_unconfirmed")
        return slot["session_id"]

    def _issue(self, gateway: Any, session: Mapping[str, Any], binding: Dict[str, Any]) -> Any:
        session_id, owner = session["session_id"], session["owner"]
        try:
            grant = gateway.issue(session_id, owner, session["harness"], binding, session["version"])
            if grant is None:
                raise CodingError(502, "gateway_grant_missing")
        except Exception as exc:  # noqa: BLE001 - the key may or may not exist: reconcile it
            code = _reason(exc, "gateway_issue_failed")
            logger.error("coding key issue failed for session %s: %s", session_id, code)
            state = self._gateway_revoke(gateway, binding, owner)
            state = "issue_failed" if state == "revoked" else state
            self._update_session(session_id, {"state": state, "issue_open": False})
            self._lifecycle(session_id, "session_issue_failed", {"state": state, "reason": code})
            raise CodingError(502, code) from None
        issued = {"state": "active", "issue_open": False, "binding": grant.binding}
        if self._update_session(session_id, issued, expected="issuing"):
            return grant
        # Revoked while the key was being issued: retire it and hand nothing out.
        state = self._gateway_revoke(gateway, grant.binding, owner)
        self._update_session(session_id, {"state": state, "issue_open": False, "binding": grant.binding})
        self._lifecycle(session_id, "revoke_result", {"state": state})
        raise CodingError(409, "session_revoked_during_issue")

    @staticmethod
    def _issue_in_flight(session: Mapping[str, Any]) -> bool:
        return bool(session.get("issue_open")) and now_epoch() - session["issue_started_epoch"] < ISSUE_WINDOW_S

    @staticmethod
    def _gateway_revoke(gateway: Any, binding: Mapping[str, Any], requested_by: str) -> str:
        try:
            gateway = gateway or gateway_provider()
            return _REVOKE_STATES.get(gateway.revoke(binding, requested_by), "revoke_pending")
        except Exception as exc:  # noqa: BLE001 - unconfirmed stays unconfirmed
            logger.error("coding key revoke unconfirmed: %s", _reason(exc, "gateway_revoke_failed"))
            return "revoke_pending"

    def _settle(self, session: Mapping[str, Any], requested_by: str) -> str:
        """Drive one session towards `revoked` and return the state the gateway supports."""
        session_id = session["session_id"]
        if session["state"] in TERMINAL:
            return session["state"]
        if self._issue_in_flight(session):
            # The key may not exist yet, so a confirmation now would be false. The issuing
            # request sees this state and revokes what it minted.
            state = "revoke_pending"
        elif "binding" not in session:
            state = "revoked"
        else:
            state = self._gateway_revoke(None, session["binding"], requested_by)
        values = {"state": state, "revoke_requested_by": requested_by}
        if state == "revoked":
            values["revoked_at"] = _iso()
        if not self._update_session(session_id, values, expected=session["state"]):
            return self.session(session_id)["state"]
        self._lifecycle(session_id, "revoke_result", {"state": state, "actor": requested_by})
        return state

    def revoke(self, session_id: str, actor: str) -> str:
        return self._settle(self.session(session_id), actor)

    # -- evidence

    def _lifecycle(self, session_id: str, kind: str, data: Dict[str, Any]) -> None:
        self.record_event(session_id, event_id=uuid.uuid4().hex, type=kind, source="control_plane",
                          observed_at=_iso(), data=data)

    def record_event(self, session_id: str, *, event_id: str, type: str, source: str, observed_at: str,
                     request_id: Optional[str] = None, data: Optional[Mapping[str, Any]] = None) -> bool:
        """Store one piece of evidence once. False when `event_id` is already recorded."""
        if not _EVENT_ID.match(event_id):
            raise CodingError(400, "event_id_invalid")
        session = self.session(session_id)
        pk = f"{self.pk}#S#{session_id}"
        # Allowlisted scalars only: prompts, headers and keys have nowhere to go.
        event = {"pk": pk, "sk": f"EVT#{observed_at}#{event_id}", "event_id": event_id, "type": type[:64],
                 "source": source, "observed_at": observed_at, "policy_version": session["policy_version"],
                 "data": event_metadata(data or {})}
        if request_id:
            event["request_id"] = request_id[:128]
        return self._transact([
            self._put({"pk": pk, "sk": f"EVTID#{event_id}"}, "attribute_not_exists(pk)"), self._put(event)])

    def events(self, session_id: str, owner: Optional[str], limit: int,
               cursor: Optional[str] = None) -> Dict[str, Any]:
        session = self.session(session_id, owner)
        pk = f"{self.pk}#S#{session_id}"
        kwargs: Dict[str, Any] = {
            "KeyConditionExpression": Key("pk").eq(pk) & Key("sk").begins_with("EVT#"),
            "Limit": limit, "ConsistentRead": True}
        if cursor:
            try:
                sk = base64.b64decode(cursor, altchars=b"-_", validate=True).decode()
            except (binascii.Error, ValueError):
                raise CodingError(400, "cursor_invalid") from None
            if not sk.startswith("EVT#"):
                raise CodingError(400, "cursor_invalid")
            kwargs["ExclusiveStartKey"] = {"pk": pk, "sk": sk}
        page = self.table.query(**kwargs)
        out: Dict[str, Any] = {"items": [
            {k: v for k, v in _plain(i).items() if k not in ("pk", "sk")} for i in page["Items"]]}
        if cursor is None:
            # Enrollment is context on the first page, outside the session-ledger page size.
            device = self._get(f"DEVICE#{session['device_id']}")
            if device and device["owner"] == session["owner"]:
                out["items"].insert(0, {
                    "event_id": f"enrollment-{device['device_id']}",
                    "type": "device_enrolled",
                    "source": "control_plane",
                    "observed_at": device["created_at"],
                    "data": {},
                })
        if "LastEvaluatedKey" in page:
            out["next_cursor"] = base64.urlsafe_b64encode(page["LastEvaluatedKey"]["sk"].encode()).decode()
        return out
