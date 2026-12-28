"""Frozen data contract shared by every Secure read path, plus the validated binding models.

SourceResult
------------
`{state, data, source, next_cursor?}` with six states. The invariants that make a
failure impossible to mistake for a measurement are enforced here, not left to callers:

* `unavailable` / `not_configured` carry `data = null`, `complete = false` and a reason.
* `live` / `empty` / `partial` / `stale` carry data (an empty list or a measured-zero model
  for `empty`). Zero therefore only appears after a read that succeeded.
* `live` and `empty` are complete; `partial` and `stale` are not and say why.
* `reason` is a short machine code (`[a-z0-9_.:-]`, 80 chars), never upstream text, so a
  vendor error body, URL, ARN or secret cannot ride along in it.

`live` with a `next_cursor` means "this page was read in full, more pages exist".
`partial` means the read itself stopped early (page bound, mid-walk failure, skipped rows).

Bindings
--------
`IntegrationBinding` is the server-side record of one managed gateway: endpoints, region,
ECS/SSM/Secrets Manager references (ARNs, never values) and an optional Langfuse project.
References are cross-checked (partition, account, region, resource type) so a binding can
not point gateway B at gateway A's secret by typo. `PublicIntegration` is the sanitized view
for VIEWER+; `AdminIntegration` adds the references for the ADMIN who needs them.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Generic, List, Literal, Optional, TypeVar
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator

from .protected_routes import ApprovedQualification, Protocol as ProtectedProtocol

T = TypeVar("T")

_REASON = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,79}$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_GATEWAY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$")
_ID = re.compile(r"^sec-[0-9a-f]{16}$")
_ARN = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]+):([a-z0-9-]*):(\d{12}):(.+)$")


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


def _aware(v: Optional[datetime]) -> Optional[datetime]:
    if v is not None and (v.tzinfo is None or v.tzinfo.utcoffset(v) is None):
        raise ValueError("timestamps must be timezone-aware")
    return v


# --------------------------------------------------------------------------- SourceResult


class SourceState(str, Enum):
    LIVE = "live"
    EMPTY = "empty"
    NOT_CONFIGURED = "not_configured"
    UNAVAILABLE = "unavailable"
    PARTIAL = "partial"
    STALE = "stale"


class SourceMeta(_Frozen):
    system: str
    region: str
    fetched_at: datetime
    complete: bool
    gateway_id: Optional[str] = None
    project_id: Optional[str] = None
    window_start: Optional[datetime] = None
    window_end: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    expected_delay_s: Optional[int] = Field(default=None, ge=0)
    reason: Optional[str] = None

    @field_validator("fetched_at", "window_start", "window_end", "last_success_at")
    @classmethod
    def _tz(cls, v):
        return _aware(v)

    @field_validator("reason")
    @classmethod
    def _reason_is_a_code(cls, v):
        if v is not None and not _REASON.match(v):
            raise ValueError("reason must be a short machine code, not free text")
        return v


_FAILED = {SourceState.UNAVAILABLE, SourceState.NOT_CONFIGURED}


class SourceResult(_Frozen, Generic[T]):
    state: SourceState
    data: Optional[T] = None
    source: SourceMeta
    next_cursor: Optional[str] = None

    @model_validator(mode="after")
    def _invariants(self):
        s, src = self.state, self.source
        if s in _FAILED:
            if self.data is not None:
                raise ValueError(f"{s.value} must not carry data")
            if src.complete:
                raise ValueError(f"{s.value} cannot be complete")
            if not src.reason:
                raise ValueError(f"{s.value} requires a reason code")
        else:
            if self.data is None:
                raise ValueError(f"{s.value} requires data (use unavailable for a failed read)")
        if s in (SourceState.LIVE, SourceState.EMPTY) and not src.complete:
            raise ValueError(f"{s.value} must be complete")
        if s in (SourceState.PARTIAL, SourceState.STALE):
            if src.complete:
                raise ValueError(f"{s.value} cannot be complete")
            if not src.reason:
                raise ValueError(f"{s.value} requires a reason code")
        if s is SourceState.STALE and src.last_success_at is None:
            raise ValueError("stale requires last_success_at")
        return self


def _with(source: SourceMeta, complete: bool, reason: Optional[str]) -> SourceMeta:
    # model_validate, not model_copy: the reason-code check must run on every constructor.
    return SourceMeta.model_validate({**source.model_dump(), "complete": complete, "reason": reason})


def live(data: Any, source: SourceMeta, next_cursor: Optional[str] = None) -> SourceResult[Any]:
    return SourceResult[Any](state=SourceState.LIVE, data=data, source=_with(source, True, None), next_cursor=next_cursor)


def empty(data: Any, source: SourceMeta) -> SourceResult[Any]:
    """A successful read that found nothing. `data` is the empty collection or measured-zero model."""
    return SourceResult[Any](state=SourceState.EMPTY, data=data, source=_with(source, True, None))


def partial(data: Any, source: SourceMeta, reason: str, next_cursor: Optional[str] = None) -> SourceResult[Any]:
    return SourceResult[Any](state=SourceState.PARTIAL, data=data, source=_with(source, False, reason), next_cursor=next_cursor)


def stale(data: Any, source: SourceMeta, reason: str) -> SourceResult[Any]:
    return SourceResult[Any](state=SourceState.STALE, data=data, source=_with(source, False, reason))


def unavailable(source: SourceMeta, reason: str) -> SourceResult[Any]:
    return SourceResult[Any](state=SourceState.UNAVAILABLE, data=None, source=_with(source, False, reason))


def not_configured(source: SourceMeta, reason: str) -> SourceResult[Any]:
    return SourceResult[Any](state=SourceState.NOT_CONFIGURED, data=None, source=_with(source, False, reason))


# --------------------------------------------------------------------------- capabilities


class CapabilityState(str, Enum):
    AVAILABLE = "available"
    NOT_CONFIGURED = "not_configured"
    PERMISSION_DENIED = "permission_denied"
    VERSION_MISMATCH = "version_mismatch"
    SCOPE_MISMATCH = "scope_mismatch"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    UNVERIFIED = "unverified"


class Capability(_Frozen):
    name: str
    state: CapabilityState
    reason: Optional[str] = None
    observed_version: Optional[str] = Field(default=None, max_length=40)

    @field_validator("reason")
    @classmethod
    def _code(cls, v):
        if v is not None and not _REASON.match(v):
            raise ValueError("reason must be a short machine code")
        return v


# Claims that no read-only probe can prove. They stay `unverified` until the end-to-end
# canary (a scoped key, a real request, a correlated trace) writes evidence.
UNPROVEN = {
    "enforcement": "requires_end_to_end_canary",
    "tracing": "requires_end_to_end_canary",
}


class CapabilityReport(_Frozen):
    integration_id: str
    probed_at: datetime
    capabilities: Dict[str, Capability] = Field(default_factory=dict)

    @field_validator("probed_at")
    @classmethod
    def _tz(cls, v):
        return _aware(v)

    @staticmethod
    def _unproven() -> Dict[str, Capability]:
        return {k: Capability(name=k, state=CapabilityState.UNVERIFIED, reason=r) for k, r in UNPROVEN.items()}

    @classmethod
    def empty(cls, integration_id: str, now: datetime) -> "CapabilityReport":
        return cls(integration_id=integration_id, probed_at=now, capabilities=cls._unproven())

    @classmethod
    def merge(cls, integration_id: str, now: datetime, *reports: "CapabilityReport") -> "CapabilityReport":
        """Union of probe reports. Unproven claims default to `unverified` and are never
        upgraded by a probe, whatever the probes saw."""
        caps = cls._unproven()
        for rep in reports:
            for name, cap in rep.capabilities.items():
                if name in UNPROVEN:
                    continue
                caps[name] = cap
        return cls(integration_id=integration_id, probed_at=now, capabilities=dict(sorted(caps.items())))


# --------------------------------------------------------------------------- binding


def derive_integration_id(region: str, gateway_id: str) -> str:
    """Stable id from (region, gateway). Independent of scan position or insertion order."""
    return "sec-" + hashlib.sha256(f"{region}|{gateway_id}".encode()).hexdigest()[:16]


def is_integration_id(value: str) -> bool:
    return bool(_ID.match(value or ""))


def _endpoint(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    p = urlsplit(v)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ValueError("endpoint must be a plain https origin")
    if p.path not in ("", "/"):
        raise ValueError("endpoint must not carry a path")
    try:
        if p.port not in (None, 443):
            raise ValueError("endpoint port must be 443")
    except ValueError as exc:
        raise ValueError("endpoint port must be 443") from exc
    try:
        ipaddress.ip_address(p.hostname)
    except ValueError:
        pass
    else:
        raise ValueError("endpoint must be a hostname, not an IP literal")
    return f"https://{p.hostname.lower()}"


class PrivateGatewayOutputs(_Frozen):
    """Deployment outputs that can be compared with live AWS inventory."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    gateway_endpoint: str
    vpc_id: str = Field(pattern=r"^vpc-[0-9a-f]{8,17}$")
    alb_arn: str
    alb_dns_name: str
    private_dns_zone_id: str = Field(pattern=r"^Z[A-Z0-9]+$")
    private_certificate_arn: str

    @field_validator("gateway_endpoint")
    @classmethod
    def _private_origin(cls, value: str) -> str:
        # Use the exact origin emitted by Terraform so URL parsing and Route 53
        # agree on the hostname before any network request.
        if _endpoint(value) != value or not re.fullmatch(
            r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value,
        ):
            raise ValueError("expected a canonical HTTPS origin with a DNS name")
        return value


def parse_arn(value: str, service: str, resource_re: str) -> "re.Match[str]":
    m = _ARN.match(value or "")
    if not m or m.group(2) != service:
        raise ValueError(f"expected a {service} ARN")
    resource = m.group(5)
    if any(c in resource for c in "*?") or not re.fullmatch(resource_re, resource):
        raise ValueError(f"unsupported {service} resource in ARN")
    return m


class GuardrailBinding(_Frozen):
    scope: Literal["global", "team", "key"]
    scope_id: str = Field(min_length=1, max_length=128)
    guardrail_id: str = Field(min_length=1, max_length=64)
    numeric_version: StrictInt = Field(ge=1)  # published versions only; DRAFT is not a binding
    mode: Literal["enforce", "observe"]
    input_enabled: StrictBool
    output_enabled: StrictBool
    revision: StrictInt = Field(ge=1)


_ROLLOUT = ("unknown", "in_sync", "pending")


def _rollout(desired: Optional[int], observed: Optional[int]) -> str:
    if desired is None or observed is None:
        return "unknown"
    return "in_sync" if desired == observed else "pending"


_REVISION = Field(default=None, ge=0)


class IntegrationBinding(_Frozen):
    id: str
    gateway_id: str
    gateway_endpoint: str
    region: str
    cluster_arn: str
    service_arn: str
    config_parameter_arn: str
    master_secret_arn: str
    langfuse_endpoint: Optional[str] = None
    langfuse_project_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    langfuse_secret_arn: Optional[str] = None
    langfuse_public_key_field: str = "langfuse_public_key"
    langfuse_secret_key_field: str = "langfuse_secret_key"
    guardrail_bindings: List[GuardrailBinding] = Field(default_factory=list)
    protected_qualifications: Dict[ProtectedProtocol, ApprovedQualification] = Field(default_factory=dict)
    capabilities: Optional[CapabilityReport] = None
    desired_revision: Optional[int] = _REVISION
    observed_revision: Optional[int] = _REVISION
    rollout_state: Literal["unknown", "in_sync", "pending"] = "unknown"
    binding_version: int = Field(default=1, ge=1)
    discovered_at: Optional[datetime] = None
    verified_at: Optional[datetime] = None

    @model_validator(mode="before")
    @classmethod
    def _derive_rollout(cls, data: Any):
        if isinstance(data, dict):
            derived = _rollout(data.get("desired_revision"), data.get("observed_revision"))
            given = data.get("rollout_state")
            if given is not None and given != derived:
                raise ValueError("rollout_state is derived from revisions and cannot be set")
            data = {**data, "rollout_state": derived}
        return data

    @field_validator("gateway_id")
    @classmethod
    def _gw(cls, v):
        if not _GATEWAY_ID.match(v):
            raise ValueError("invalid gateway_id")
        return v

    @field_validator("region")
    @classmethod
    def _region(cls, v):
        if not _REGION.match(v):
            raise ValueError("invalid region")
        return v

    @field_validator("gateway_endpoint", "langfuse_endpoint")
    @classmethod
    def _ep(cls, v):
        return _endpoint(v)

    @field_validator("discovered_at", "verified_at")
    @classmethod
    def _tz(cls, v):
        return _aware(v)

    @model_validator(mode="after")
    def _cross_checks(self):
        if self.id != derive_integration_id(self.region, self.gateway_id):
            raise ValueError("id does not match region and gateway_id")

        cluster = parse_arn(self.cluster_arn, "ecs", r"cluster/[A-Za-z0-9_-]{1,255}")
        service = parse_arn(self.service_arn, "ecs", r"service/[A-Za-z0-9_-]{1,255}(/[A-Za-z0-9_-]{1,255})?")
        param = parse_arn(self.config_parameter_arn, "ssm", r"parameter/[A-Za-z0-9_.\-/]{1,1010}")
        master = parse_arn(self.master_secret_arn, "secretsmanager", r"secret:[A-Za-z0-9/_+=.@-]{1,512}")
        local = [cluster, service, param, master]
        if any(m.group(3) != self.region for m in local):
            raise ValueError("every reference must be in the binding region")
        partitions = {m.group(1) for m in local}
        accounts = {m.group(4) for m in local}

        parts = service.group(5).split("/")
        if len(parts) == 3 and parts[1] != cluster.group(5).split("/", 1)[1]:
            raise ValueError("service does not belong to the cluster")

        lf = (self.langfuse_endpoint, self.langfuse_project_id, self.langfuse_secret_arn)
        if any(lf) and not all(lf):
            raise ValueError("langfuse endpoint, project and secret are all-or-nothing")
        if self.langfuse_secret_arn:
            m = parse_arn(self.langfuse_secret_arn, "secretsmanager", r"secret:[A-Za-z0-9/_+=.@-]{1,512}")
            partitions.add(m.group(1))
            accounts.add(m.group(4))
        if len(partitions) != 1 or len(accounts) != 1:
            raise ValueError("references span partitions or accounts")
        return self

    @classmethod
    def create(cls, **fields: Any) -> "IntegrationBinding":
        """Build a binding, deriving `id` from region and gateway_id."""
        fields.setdefault("id", derive_integration_id(fields.get("region", ""), fields.get("gateway_id", "")))
        return cls(**fields)

    def updated(self, **changes: Any) -> "IntegrationBinding":
        """Validated copy. `model_copy(update=)` would skip every check above."""
        merged = {**self.model_dump(), **changes}
        merged.pop("rollout_state", None)  # derived from the (possibly changed) revisions
        return IntegrationBinding.model_validate(merged)


class PublicIntegration(_Frozen):
    """Sanitized view for VIEWER+: no ARNs, no account ids, no secret references."""

    id: str
    gateway_id: str
    gateway_endpoint: str
    region: str
    langfuse_configured: bool
    langfuse_endpoint: Optional[str] = None
    langfuse_project_id: Optional[str] = None
    guardrail_bindings: List[GuardrailBinding] = Field(default_factory=list)
    capabilities: Dict[str, CapabilityState] = Field(default_factory=dict)
    verified_at: Optional[datetime] = None
    desired_revision: Optional[int] = None
    observed_revision: Optional[int] = None
    rollout_state: str = "unknown"
    binding_version: int = 1

    @classmethod
    def from_binding(cls, b: IntegrationBinding) -> "PublicIntegration":
        caps = {k: c.state for k, c in b.capabilities.capabilities.items()} if b.capabilities else {}
        return cls(
            id=b.id, gateway_id=b.gateway_id, gateway_endpoint=b.gateway_endpoint, region=b.region,
            langfuse_configured=b.langfuse_secret_arn is not None,
            langfuse_endpoint=b.langfuse_endpoint, langfuse_project_id=b.langfuse_project_id,
            guardrail_bindings=b.guardrail_bindings, capabilities=caps, verified_at=b.verified_at,
            desired_revision=b.desired_revision, observed_revision=b.observed_revision,
            rollout_state=b.rollout_state, binding_version=b.binding_version,
        )


class AdminIntegration(PublicIntegration):
    """ADMIN view: adds the references an operator needs. References, never values."""

    references: Dict[str, Optional[str]] = Field(default_factory=dict)

    @classmethod
    def from_binding(cls, b: IntegrationBinding) -> "AdminIntegration":  # type: ignore[override]
        base = PublicIntegration.from_binding(b).model_dump()
        refs = {
            "cluster_arn": b.cluster_arn, "service_arn": b.service_arn,
            "config_parameter_arn": b.config_parameter_arn, "master_secret_arn": b.master_secret_arn,
            "langfuse_secret_arn": b.langfuse_secret_arn,
        }
        return cls(**base, references=refs)
