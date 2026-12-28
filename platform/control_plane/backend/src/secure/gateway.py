"""CK-managed LiteLLM virtual keys and runtime readback for ONE registry binding.

Everything here targets the binding's own endpoint with the binding's own master-key
secret (never another gateway's, never an env fallback), over a no-redirect transport.
Every failure is a reason code; nothing is turned into "no keys" or "no models".

Pinned to LiteLLM v1.106.6 (verified against that tag's source):
  POST /key/generate   -> {"key": <plaintext, once>, "token_id": <sha256 hash>, "expires", ...}
  GET  /key/list       ?page=&size<=100&return_full_object=true -> {"keys":[...], "total_pages"}
  GET  /key/info       ?key=<hash> -> {"info": {..., "status": active|expired|revoked|deleted}}
  POST /key/delete     {"keys":[<hash>]} -> {"deleted_keys":[...]}
  POST /key/{k}/regenerate is an Enterprise feature on this build, so rotation here is
  "issue a replacement with the remaining budget, then delete the old key".

Key requests are built from an allowlist. Client input can never set `team_id`,
`guardrails`, `disable_global_guardrails`, `logging`, `key`, `permissions` or any
metadata, so a caller cannot opt a key out of server-side policy or callbacks.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .clients import (
    ClientConfig, HttpResponse, SecretResolver, TransportError, VendorFailure, load_secret, query, status_code, utcnow,
)
from .contracts import IntegrationBinding, SourceMeta, SourceResult, empty, live, partial, unavailable

KEY_ID = re.compile(r"^[0-9a-f]{64}$")
_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .:/_+-]{0,127}$")

MAX_BUDGET_USD = 1000.0
MAX_RPM = 10_000
MAX_TPM = 10_000_000
DURATIONS = ("1h", "1d", "7d", "30d", "90d")
BUDGET_DURATIONS = ("1d", "7d", "30d")

# Server-written key metadata. Read back to decide ownership; never accepted from a client.
CK_OWNER = "ck_owner"
CK_MANAGED = "ck_managed"
CK_INTEGRATION = "ck_integration_id"
CK_GATEWAY = "ck_gateway_id"
CK_ROTATED_FROM = "ck_rotated_from"
CK_CODING_SESSION_ID = "ck_coding_session_id"
CK_CODING_MODEL_ALIAS = "ck_coding_model_alias"

KeyState = Literal["active", "expired", "blocked", "revoked"]


class KeySpec(BaseModel):
    """What a caller may ask for. Every bound is mandatory: no unlimited key."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alias: str
    models: List[str] = Field(min_length=1, max_length=20)
    max_budget: float = Field(gt=0, le=MAX_BUDGET_USD)
    budget_duration: Literal["1d", "7d", "30d"]
    duration: Literal["1h", "1d", "7d", "30d", "90d"]
    rpm_limit: int = Field(ge=1, le=MAX_RPM)
    tpm_limit: int = Field(ge=1, le=MAX_TPM)

    @field_validator("alias")
    @classmethod
    def _alias(cls, v: str) -> str:
        if not _ALIAS.match(v):
            raise ValueError("alias must be 1-64 characters of letters, digits, space, . _ -")
        return v

    @field_validator("models")
    @classmethod
    def _models(cls, v: List[str]) -> List[str]:
        if any(not isinstance(m, str) or not _MODEL.match(m) for m in v):
            raise ValueError("invalid model name")
        if len(set(v)) != len(v):
            raise ValueError("duplicate model")
        return sorted(v)


class KeyView(BaseModel):
    """One key as CK shows it. Never carries the plaintext key."""

    model_config = ConfigDict(frozen=True)

    key_id: Optional[str] = None  # the LiteLLM hash; OPERATOR+ only (needed to revoke/rotate)
    alias: Optional[str] = None
    display_suffix: Optional[str] = None  # LiteLLM's masked key_name tail, e.g. "...a1b2"
    state: KeyState
    models: List[str] = []
    max_budget: Optional[float] = None
    budget_duration: Optional[str] = None
    spend: Optional[float] = None
    rpm_limit: Optional[int] = None
    tpm_limit: Optional[int] = None
    expires_at: Optional[str] = None
    created_at: Optional[str] = None
    owner: Optional[str] = None  # OPERATOR+ only
    ck_managed: bool = False


def _ts(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _num(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _int(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def key_state(row: Dict[str, Any], now: datetime) -> KeyState:
    status = row.get("status")
    if status == "deleted":
        return "revoked"
    if row.get("blocked") is True or status == "revoked":  # LiteLLM calls a blocked key "revoked"
        return "blocked"
    exp = _ts(row.get("expires"))
    if exp is not None and exp <= now:
        return "expired"
    return "active"


def metadata_of(row: Dict[str, Any]) -> Dict[str, Any]:
    md = row.get("metadata")
    if isinstance(md, str):
        try:
            md = json.loads(md)
        except ValueError:
            md = None
    return md if isinstance(md, dict) else {}


def view_of(row: Dict[str, Any], *, now: datetime, key_id: Optional[str], privileged: bool) -> KeyView:
    md = metadata_of(row)
    name = row.get("key_name")
    suffix = name[-4:] if isinstance(name, str) and len(name) >= 8 else None
    models = row.get("models") if isinstance(row.get("models"), list) else []
    return KeyView(
        key_id=key_id if privileged and isinstance(key_id, str) and KEY_ID.match(key_id) else None,
        alias=row.get("key_alias") if isinstance(row.get("key_alias"), str) else None,
        display_suffix=f"...{suffix}" if suffix else None,
        state=key_state(row, now),
        models=[m for m in models if isinstance(m, str)],
        max_budget=_num(row.get("max_budget")), budget_duration=row.get("budget_duration") if isinstance(row.get("budget_duration"), str) else None,
        spend=_num(row.get("spend")), rpm_limit=_int(row.get("rpm_limit")), tpm_limit=_int(row.get("tpm_limit")),
        expires_at=row.get("expires") if isinstance(row.get("expires"), str) else None,
        created_at=row.get("created_at") if isinstance(row.get("created_at"), str) else None,
        owner=md.get(CK_OWNER) if privileged and isinstance(md.get(CK_OWNER), str) else None,
        ck_managed=md.get(CK_MANAGED) is True,
    )


# --------------------------------------------------------------------------- transport


Transport = Callable[..., HttpResponse]


def default_transport(method: str, url: str, *, headers, timeout: float, max_bytes: int, body: Optional[bytes] = None) -> HttpResponse:
    from core import safe_fetch

    try:
        resp = safe_fetch.fetch_internal(url, method=method, headers=dict(headers), body=body, timeout=timeout, max_bytes=max_bytes)
    except safe_fetch.SafeFetchError as exc:
        reason = getattr(exc, "reason", "")
        raise TransportError("timeout" if reason == "fetch_timeout" else "tls_error" if reason == "tls_error" else "connect_failed") from None
    return HttpResponse(status=resp.status, body=resp.body, headers=resp.headers, truncated=resp.truncated)


class GatewayAdmin:
    """Admin calls against one binding. Writes are only reachable from approved executors."""

    def __init__(
        self,
        binding: IntegrationBinding,
        *,
        resolve_secret: SecretResolver,
        transport: Optional[Transport] = None,
        config: Optional[ClientConfig] = None,
        clock: Callable[[], datetime] = utcnow,
    ):
        self.binding = binding
        self._resolve = resolve_secret
        self._transport = transport or default_transport
        self._cfg = config or ClientConfig(timeout_s=15.0)
        self._clock = clock

    def _meta(self, **kw: Any) -> SourceMeta:
        return SourceMeta(system="litellm", gateway_id=self.binding.gateway_id, region=self.binding.region,
                          fetched_at=self._clock(), complete=True, **kw)

    def _master(self) -> str:
        secret = load_secret(self._resolve, self.binding.master_secret_arn)
        key = (secret.get("master_key") or secret.get("api_key")) if isinstance(secret, dict) else secret
        if not isinstance(key, str) or not key:
            raise VendorFailure("secret_malformed")
        return key

    def _call(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None, **params: Any) -> Any:
        q = query(**params)
        url = f"{self.binding.gateway_endpoint}{path}" + (f"?{q}" if q else "")
        headers = {"Accept": "application/json", "Authorization": f"Bearer {self._master()}"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        try:
            resp = self._transport(method, url, headers=headers, timeout=self._cfg.timeout_s, max_bytes=self._cfg.max_bytes, body=body)
        except TransportError as exc:
            raise VendorFailure(exc.code) from None
        code = status_code(resp.status)
        if code:
            raise VendorFailure(code, resp.status)
        if resp.truncated:
            raise VendorFailure("response_too_large", resp.status)
        try:
            return json.loads(resp.body)
        except (ValueError, UnicodeDecodeError):
            raise VendorFailure("bad_response", resp.status) from None

    # ------------------------------------------------------------------ reads

    def list_keys(self, cursor: Optional[str] = None) -> SourceResult[Any]:
        """Raw key rows (hash in `token`), page cursor = LiteLLM page number."""
        if cursor is not None and not re.fullmatch(r"[1-9][0-9]{0,5}", cursor):
            return unavailable(self._meta(), "bad_cursor")
        page = int(cursor or 1)
        rows: List[Dict[str, Any]] = []
        for read in range(self._cfg.pages):
            try:
                body = self._call("GET", "/key/list", page=page, size=self._cfg.size, return_full_object="true")
            except VendorFailure as exc:
                if read == 0:
                    return unavailable(self._meta(), exc.code)
                return partial(rows, self._meta(), f"{exc.code}_after_page_{read}", next_cursor=str(page))
            keys = body.get("keys") if isinstance(body, dict) else None
            total = body.get("total_pages") if isinstance(body, dict) else None
            if not isinstance(keys, list) or not isinstance(total, int) or isinstance(total, bool):
                if read == 0:
                    return unavailable(self._meta(), "bad_response")
                return partial(rows, self._meta(), f"bad_response_after_page_{read}", next_cursor=str(page))
            rows += [k for k in keys if isinstance(k, dict)]
            if page >= total:
                ok = self._meta(last_success_at=self._clock())
                skipped = len(keys) - sum(isinstance(k, dict) for k in keys)
                if skipped:
                    return partial(rows, ok, f"skipped_rows:{skipped}")
                return live(rows, ok) if rows else empty(rows, ok)
            page += 1
        return partial(rows, self._meta(last_success_at=self._clock()), "page_limit", next_cursor=str(page))

    def keys_by_alias(self, alias: str) -> List[Dict[str, Any]]:
        """Live keys carrying exactly `alias`, for reconciling an issuance whose answer was lost.
        Raises VendorFailure: an unreadable or truncated answer is never "no such key"."""
        body = self._call("GET", "/key/list", key_alias=alias, page=1, size=self._cfg.size, return_full_object="true")
        keys = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(keys, list) or body.get("total_pages") not in (0, 1) or not all(isinstance(k, dict) for k in keys):
            raise VendorFailure("bad_response")
        return [k for k in keys if k.get("key_alias") == alias]  # the gateway's filter is not trusted to be exact

    def key_info(self, key_id: str) -> Optional[Dict[str, Any]]:
        """The key's info row, `None` when LiteLLM has never heard of it. Raises VendorFailure."""
        if not KEY_ID.match(key_id or ""):
            return None
        try:
            body = self._call("GET", "/key/info", key=key_id)
        except VendorFailure as exc:
            if exc.status == 404:
                return None
            raise
        info = body.get("info") if isinstance(body, dict) else None
        if not isinstance(info, dict):
            raise VendorFailure("bad_response")
        return info

    # ------------------------------------------------------------------ writes (executors only)

    def generate(self, spec: KeySpec, *, owner: str, rotated_from: Optional[str] = None,
                 max_budget: Optional[float] = None, duration: Optional[str] = None,
                 alias: str | None = None, protected_coding_session: str | None = None) -> dict[str, Any]:
        metadata: Dict[str, Any] = {
            CK_OWNER: owner, CK_MANAGED: True, CK_INTEGRATION: self.binding.id, CK_GATEWAY: self.binding.gateway_id,
        }
        if rotated_from:
            metadata[CK_ROTATED_FROM] = rotated_from
        if protected_coding_session is not None:
            # Only the dedicated coding executor supplies this after checking the session and lease.
            metadata[CK_CODING_SESSION_ID] = protected_coding_session
            metadata[CK_CODING_MODEL_ALIAS] = spec.models[0]
        body = {
            "key_alias": alias or spec.alias, "models": list(spec.models),
            "max_budget": spec.max_budget if max_budget is None else max_budget,
            "budget_duration": spec.budget_duration, "duration": duration or spec.duration,
            "rpm_limit": spec.rpm_limit, "tpm_limit": spec.tpm_limit, "metadata": metadata,
        }
        out = self._call("POST", "/key/generate", body)
        if not isinstance(out, dict) or not isinstance(out.get("key"), str) or not KEY_ID.match(str(out.get("token_id") or "")):
            raise VendorFailure("bad_response")
        return out

    def delete(self, key_id: str) -> bool:
        out = self._call("POST", "/key/delete", {"keys": [key_id]})
        deleted = out.get("deleted_keys") if isinstance(out, dict) else None
        return isinstance(deleted, list) and key_id in deleted


def spec_from_row(row: Dict[str, Any]) -> KeySpec:
    """Bounds of an existing key, for its replacement. Refuses unbounded keys."""
    return KeySpec(
        alias=str(row.get("key_alias") or "rotated-key")[:64],
        models=[m for m in (row.get("models") or []) if isinstance(m, str)],
        max_budget=_num(row.get("max_budget")) or 0,
        budget_duration=row.get("budget_duration"),
        duration="1h",  # replaced by the remaining lifetime below
        rpm_limit=_int(row.get("rpm_limit")) or 0,
        tpm_limit=_int(row.get("tpm_limit")) or 0,
    )


def remaining_seconds(row: Dict[str, Any], now: datetime) -> Optional[int]:
    exp = _ts(row.get("expires"))
    return None if exp is None else int((exp - now).total_seconds())


def rotated_alias(alias: str, now: datetime) -> str:
    base = re.sub(r"-rot-\d{12}$", "", alias)[:47]
    return f"{base}-rot-{now:%Y%m%d%H%M}"


# --------------------------------------------------------------------------- runtime config readback


class TelemetryPosture(BaseModel):
    """What the gateway's stored config declares. Declared is not delivered: a trace still
    needs the end-to-end canary."""

    parameter_version: Optional[int] = None
    callbacks: List[str] = []
    langfuse_otel: bool = False
    legacy_langfuse_callback: bool = False  # would double-trace next to langfuse_otel
    message_logging_off: bool = False
    dynamic_callback_disabling_off: bool = False
    configured_models: List[str] = []
    guardrails: List[str] = []
    issues: List[str] = []
    compliant: bool = False


def _names(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def posture_of(config: Dict[str, Any], version: Optional[int]) -> TelemetryPosture:
    ls = config.get("litellm_settings") if isinstance(config.get("litellm_settings"), dict) else {}
    callbacks = sorted(set(_names(ls.get("callbacks")) + _names(ls.get("success_callback")) + _names(ls.get("failure_callback"))))
    otel = "langfuse_otel" in callbacks
    legacy = "langfuse" in callbacks
    logging_off = ls.get("turn_off_message_logging") is True
    disabling_off = ls.get("allow_dynamic_callback_disabling") is False
    models = sorted({m["model_name"] for m in (config.get("model_list") or []) if isinstance(m, dict) and isinstance(m.get("model_name"), str)})
    guardrails = sorted({g["guardrail_name"] for g in (ls.get("guardrails") or config.get("guardrails") or [])
                         if isinstance(g, dict) and isinstance(g.get("guardrail_name"), str)})
    issues = []
    if not otel:
        issues.append("langfuse_otel_not_configured")
    if legacy:
        issues.append("legacy_langfuse_callback_enabled")
    if not logging_off:
        issues.append("message_logging_on")
    if not disabling_off:
        issues.append("dynamic_callback_disabling_allowed")
    return TelemetryPosture(
        parameter_version=version, callbacks=callbacks, langfuse_otel=otel, legacy_langfuse_callback=legacy,
        message_logging_off=logging_off, dynamic_callback_disabling_off=disabling_off,
        configured_models=models, guardrails=guardrails, issues=issues, compliant=not issues,
    )


def read_config(binding: IntegrationBinding, ssm_client: Callable[[str], Any]) -> "tuple[Dict[str, Any], Optional[int]]":
    """The binding's own SSM config, parsed. Raises VendorFailure(code) on any failure."""
    import yaml

    try:
        resp = ssm_client(binding.region).get_parameter(Name=binding.config_parameter_arn)
    except Exception as exc:  # noqa: BLE001 - the boto3 text names the parameter and account
        code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        raise VendorFailure({"AccessDeniedException": "config_access_denied", "ParameterNotFound": "config_missing"}.get(code, "config_unreadable")) from None
    param = resp.get("Parameter") or {}
    if param.get("Type") == "SecureString":
        # Read without decryption by design (the read role has no kms:Decrypt); an encrypted
        # config is reported as unsupported, never parsed as ciphertext.
        raise VendorFailure("config_securestring_unsupported")
    try:
        parsed = yaml.safe_load(param.get("Value") or "")
    except yaml.YAMLError:
        raise VendorFailure("config_unparseable") from None
    if not isinstance(parsed, dict):
        raise VendorFailure("config_unparseable")
    version = param.get("Version")
    return parsed, version if isinstance(version, int) else None


# --------------------------------------------------------------------------- model access

_PROFILE_PREFIX = re.compile(r"^(us|eu|apac|global|us-gov|ca|jp|au)\.")


def foundation_model_id(litellm_model: str) -> Optional[str]:
    """`bedrock/us.amazon.nova-micro-v1:0` -> `amazon.nova-micro-v1:0`; None for non-Bedrock."""
    if not isinstance(litellm_model, str) or not litellm_model.startswith("bedrock/"):
        return None
    mid = litellm_model.split("/", 1)[1]
    if mid.startswith("converse/"):
        mid = mid.split("/", 1)[1]
    return _PROFILE_PREFIX.sub("", mid) or None


def bedrock_access(bedrock: Any, model_id: str) -> "tuple[str, Optional[str]]":
    """(available | permission_denied | unsupported | unverified, reason). Read-only;
    never accepts a marketplace agreement."""
    try:
        r = bedrock.get_foundation_model_availability(modelId=model_id)
    except Exception as exc:  # noqa: BLE001
        code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if code == "AccessDeniedException":
            return "unverified", "availability_probe_denied"
        if code in ("ResourceNotFoundException", "ValidationException"):
            return "unsupported", "model_not_found"
        return "unverified", "availability_probe_failed"
    if (r.get("regionAvailability") or "") == "NOT_AVAILABLE":
        return "unsupported", "not_in_region"
    if (r.get("authorizationStatus") or "") != "AUTHORIZED":
        return "permission_denied", "not_authorized"
    if (r.get("entitlementAvailability") or "") != "AVAILABLE":
        return "permission_denied", "no_entitlement"
    if ((r.get("agreementAvailability") or {}).get("status") or "") != "AVAILABLE":
        return "permission_denied", "agreement_not_accepted"
    return "available", None


class ModelStatus(BaseModel):
    model: str
    configured: bool
    served: Optional[bool]  # None when /v1/models could not be read
    bedrock_model_id: Optional[str] = None
    access: str  # available | permission_denied | unsupported | unverified
    access_reason: Optional[str] = None
    state: Literal["available", "configured", "permission_denied", "unverified"]


def model_state(configured: bool, served: Optional[bool], access: str) -> str:
    if access == "permission_denied":
        return "permission_denied"
    if served and access == "available":
        return "available"
    if served is None or access == "unverified":
        return "unverified"
    return "configured"


def window(days: int, now: datetime) -> "tuple[datetime, datetime]":
    return now - timedelta(days=days), now
