"""Integration registry: read-only listing plus explicit ADMIN discovery/verify/reconcile.

Reads (`list_integrations`, `get_binding`, `probe_binding`) never write. A failed or
unconfigured store is reported as such; it is never replaced by a synthetic binding, and
nothing is auto-created because a GET found the table empty.

Writes happen through discovery, verification, qualification or reconciliation. Each write
is bound to the exact target the caller approved and
raises `StaleTarget` (HTTP 409 `requires_new_approval`) instead of writing when it has moved.
`discover()` / `plan_discovery()` are read-only previews. The routes reach the writers only through
`secure.registry_gate` executors, after approval and a strict durable audit event. Discovery works from existing deployment records and real
tagged inventory. Private gateways require AWS and TLS evidence even when the record
includes ECS ARNs. Legacy tag inventory requires the load balancer and CloudFront
distribution to confirm the gateway endpoint. Ambiguity or a missing match is reported as
`unresolved`; a name is never guessed.

IDs are `derive_integration_id(region, gateway_id)`, so scan order, insertion order and
re-discovery cannot change them, and every listing is sorted by id.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from ipaddress import IPv4Network
from typing import Any, Callable, Dict, List, Literal, Mapping, Optional, Protocol, Tuple, Union

from pydantic import BaseModel, ConfigDict, StrictInt, ValidationError

from .clients import ClientConfig, Transport, VendorFailure, default_transport, get_json
from .contracts import (
    CapabilityReport, IntegrationBinding, PrivateGatewayOutputs, PublicIntegration, SourceMeta, SourceResult,
    derive_integration_id, empty, is_integration_id, live, not_configured, parse_arn, partial, unavailable,
)
from .protected_routes import ApprovedQualification, Protocol as ProtectedProtocol

MAX_PAGE = 100
DEFAULT_PAGE = 50
PARTITION_KEY = "INTEGRATION"
GATEWAY_TEMPLATE = "llm-gateway"
FOUNDATION_TEMPLATE = "foundation-stack"
PRIVATE_INGRESS = "private_alb"
PRIVATE_OUTPUTS = ("private_dns_zone_id", "private_certificate_arn")
# Matches the Terraform private_inference listener rules.
_PRIVATE_INFERENCE_PATHS = {
    "GET": ("/v1/models",),
    "POST": ("/v1/chat/completions", "/v1/messages", "/v1/responses"),
}
_RULE_CONDITION_CONFIG = {
    "http-request-method": "HttpRequestMethodConfig",
    "path-pattern": "PathPatternConfig",
    "source-ip": "SourceIpConfig",
}

# Fields that discovery owns. Everything else on a binding (guardrail bindings, revisions,
# capabilities) is server-managed state that re-discovery must not overwrite.
_IDENTITY = (
    "gateway_endpoint", "cluster_arn", "service_arn", "config_parameter_arn", "master_secret_arn",
    "langfuse_endpoint", "langfuse_project_id", "langfuse_secret_arn",
)


# ----------------------------------------------------------------------------- persisted deployment shape

#: Deployment rows persist `aws_region` (models.deployment.Deployment; DeploymentService._to_item).
#: That is the AUTHORITATIVE field. `region` is a LEGACY key kept only for rows written before
#: `aws_region` existed or by older fixtures: it is honoured when `aws_region` is absent, ignored
#: when equal, and a disagreement fails closed. No other fallback (not the control-plane region,
#: not an ARN, not an output) is ever used to pick a region.
AUTHORITATIVE_REGION_FIELD = "aws_region"
LEGACY_REGION_FIELD = "region"
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")


def _region_field(value: Any) -> Tuple[Optional[str], bool]:
    """(stripped string or None, ok). None/blank are absent; a non-string is not ok."""
    if value is None:
        return None, True
    if not isinstance(value, str):
        return None, False
    value = value.strip()
    return (value or None), True


def deployment_region(rec: Mapping[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """The region of a persisted deployment record: (region, None) or (None, reason code).

    Reasons: `region_missing` (neither field present), `region_conflict` (both present and
    different), `region_invalid` (a non-string or an unrecognised region name)."""
    auth, ok_a = _region_field(rec.get(AUTHORITATIVE_REGION_FIELD))
    legacy, ok_l = _region_field(rec.get(LEGACY_REGION_FIELD))
    if not (ok_a and ok_l):
        return None, "region_invalid"
    if auth and legacy and auth != legacy:
        return None, "region_conflict"
    region = auth or legacy
    if not region:
        return None, "region_missing"
    if not _REGION.match(region):
        return None, "region_invalid"
    return region, None


def is_deployed(rec: Mapping[str, Any]) -> bool:
    """`status` is a DeploymentStatus member in a freshly serialized item and a plain string once read back."""
    status = rec.get("status")
    return str(getattr(status, "value", status) or "").lower() == "deployed"


# ----------------------------------------------------------------------------- errors


class RegistryError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


#: Store codes after which a WRITE may still have committed (a read timeout, an unclassified
#: error). Everything else is a definite "not written": throttled, denied, missing, unreachable
#: (connect failed before the request was sent) and conflict.
_AMBIGUOUS_WRITE = frozenset({"store_timeout", "store_error"})


class StoreError(RegistryError):
    @property
    def ambiguous_write(self) -> bool:
        return self.code in _AMBIGUOUS_WRITE


class StoreNotConfigured(StoreError):
    def __init__(self):
        super().__init__("table_not_configured")


class BindingNotFound(RegistryError):
    def __init__(self):
        super().__init__("binding_not_found")


class StaleTarget(RegistryError):
    """The approved target no longer matches the registry or inventory (HTTP 409).

    Raised before any write (preflight: zero writes), except mid-batch in `apply_discovery`
    where `written` lists the entries already persisted and `not_attempted` the ones skipped
    when a later one conflicted."""

    def __init__(self, written: Optional[List[str]] = None, not_attempted: Optional[List[str]] = None):
        super().__init__("requires_new_approval")
        self.written = list(written or [])
        self.not_attempted = list(not_attempted or [])


@dataclass(frozen=True)
class FailedWrite:
    integration_id: str
    code: str  # a store reason code, never store text
    ambiguous: bool  # True only when a read-back could not tell whether the write committed


class PartialApply(RegistryError):
    """A write failed after the batch started. The outcome is NOT success.

    `written` were persisted (including ones confirmed by read-back after a timeout),
    `failed` carries the entry that stopped the batch, `not_attempted` were never tried.
    `ambiguous` is true when a store timeout could not be resolved by reading back: the
    executor must reconcile that entry from the store, never replay the approval."""

    def __init__(self, written: List[str], failed: List[FailedWrite], not_attempted: List[str]):
        super().__init__("partial_apply")
        self.written, self.failed, self.not_attempted = list(written), list(failed), list(not_attempted)
        self.ambiguous = any(f.ambiguous for f in failed)

    def detail(self) -> Dict[str, Any]:
        return {
            "code": self.code, "ambiguous": self.ambiguous, "written": self.written,
            "failed": [{"integration_id": f.integration_id, "code": f.code, "ambiguous": f.ambiguous} for f in self.failed],
            "not_attempted": self.not_attempted,
        }


class WriteOutcomeUnknown(RegistryError):
    """A single write timed out and the read-back failed too: it may or may not have committed."""

    def __init__(self, cause_code: str):
        super().__init__("write_outcome_unknown")
        self.cause_code = cause_code


class BindingInvalid(RegistryError):
    def __init__(self):
        super().__init__("binding_invalid")


# ----------------------------------------------------------------------------- stores


_PROTECTED_QUALIFICATIONS = "protected_qualifications_json"
_QUALIFICATIONS_SCHEMA_VERSION = 1


class _StoredQualifications(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: StrictInt
    binding_version: StrictInt
    qualifications: Dict[ProtectedProtocol, ApprovedQualification]


def _binding_storage_fields(binding: IntegrationBinding) -> Dict[str, Any]:
    """Keep the base document readable by older replicas. Qualifications share its conditional write."""
    fields = {
        "binding_json": binding.model_dump_json(exclude={"protected_qualifications"}),
        "binding_version": binding.binding_version,
    }
    if binding.protected_qualifications:
        fields[_PROTECTED_QUALIFICATIONS] = _StoredQualifications(
            schema_version=_QUALIFICATIONS_SCHEMA_VERSION, binding_version=binding.binding_version,
            qualifications=binding.protected_qualifications,
        ).model_dump_json()
    return fields


class IntegrationStore(Protocol):
    def read_page(self, *, after: Optional[str], limit: int) -> List[Mapping[str, Any]]: ...
    def get(self, integration_id: str) -> Optional[Mapping[str, Any]]: ...
    def put(self, binding: IntegrationBinding) -> None: ...


class NotConfiguredStore:
    """Used when SECURE_INTEGRATIONS_TABLE_NAME is unset. Reads say so; writes refuse."""

    def read_page(self, *, after, limit):
        raise StoreNotConfigured()

    def get(self, integration_id):
        raise StoreNotConfigured()

    def put(self, binding):
        raise StoreNotConfigured()


_DDB_CODES = {
    "AccessDeniedException": "store_access_denied",
    "UnrecognizedClientException": "store_access_denied",
    "ResourceNotFoundException": "store_missing",
    "ProvisionedThroughputExceededException": "store_throttled",
    "ThrottlingException": "store_throttled",
    "RequestLimitExceeded": "store_throttled",
    "ConditionalCheckFailedException": "store_conflict",
}


def _ddb_error(exc: Exception) -> StoreError:
    response = getattr(exc, "response", None)
    code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
    if code is None:
        try:
            from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError
        except ImportError:  # pragma: no cover
            return StoreError("store_error")
        if isinstance(exc, ReadTimeoutError):
            return StoreError("store_timeout")  # request was sent; a write may have committed
        if isinstance(exc, (ConnectTimeoutError, EndpointConnectionError)):
            return StoreError("store_unreachable")  # never reached the service
    return StoreError(_DDB_CODES.get(code or "", "store_error"))


class DynamoIntegrationStore:
    """Single-partition table (pk=INTEGRATION, sk=id). Reads use Query/GetItem only."""

    def __init__(self, table: Any):
        self._t = table

    @staticmethod
    def _record(item: Mapping[str, Any]) -> Dict[str, Any]:
        return {"id": item["sk"], "binding_json": item.get("binding_json"),
                "binding_version": item.get("binding_version"),
                _PROTECTED_QUALIFICATIONS: item.get(_PROTECTED_QUALIFICATIONS)}

    def read_page(self, *, after: Optional[str], limit: int) -> List[Mapping[str, Any]]:
        from boto3.dynamodb.conditions import Key

        cond = Key("pk").eq(PARTITION_KEY)
        if after is not None:
            cond = cond & Key("sk").gt(after)
        items: List[Mapping[str, Any]] = []
        start = None
        try:
            for _ in range(5):  # Query returns <=1 MiB per call; our items are far smaller
                kw: Dict[str, Any] = {"KeyConditionExpression": cond, "Limit": limit - len(items), "ScanIndexForward": True}
                if start:
                    kw["ExclusiveStartKey"] = start
                resp = self._t.query(**kw)
                items += [self._record(i) for i in resp.get("Items", [])]
                start = resp.get("LastEvaluatedKey")
                if not start or len(items) >= limit:
                    break
        except Exception as exc:  # noqa: BLE001
            raise _ddb_error(exc) from None
        return items[:limit]

    def get(self, integration_id: str) -> Optional[Mapping[str, Any]]:
        try:
            item = self._t.get_item(Key={"pk": PARTITION_KEY, "sk": integration_id}, ConsistentRead=True).get("Item")
        except Exception as exc:  # noqa: BLE001
            raise _ddb_error(exc) from None
        return self._record(item) if item else None

    def put(self, binding: IntegrationBinding) -> None:
        """Optimistic write: a stale binding_version is refused rather than overwritten."""
        item = {
            "pk": PARTITION_KEY, "sk": binding.id, "gateway_id": binding.gateway_id, "region": binding.region,
            **_binding_storage_fields(binding),
        }
        kw: Dict[str, Any] = {"Item": item}
        if binding.binding_version == 1:
            kw["ConditionExpression"] = "attribute_not_exists(pk)"
        else:
            kw.update(ConditionExpression="binding_version = :prev", ExpressionAttributeValues={":prev": binding.binding_version - 1})
        try:
            self._t.put_item(**kw)
        except Exception as exc:  # noqa: BLE001
            raise _ddb_error(exc) from None


# ----------------------------------------------------------------------------- discovery inputs


@dataclass(frozen=True)
class EcsMatch:
    cluster_arn: str
    service_arn: str
    endpoint_confirmed: bool


@dataclass(frozen=True)
class LangfuseRef:
    endpoint: str
    project_id: str
    secret_arn: str


@dataclass(frozen=True)
class Rollout:
    desired_revision: Optional[int]
    observed_revision: Optional[int]


class DeploymentSource(Protocol):
    def list_gateway_records(self) -> List[Dict[str, Any]]: ...


class Inventory(Protocol):
    def find_ecs_service(self, record: Mapping[str, Any]) -> Union[EcsMatch, str]: ...
    def read_rollout(self, binding: IntegrationBinding) -> Rollout: ...


class LangfuseDirectory(Protocol):
    def resolve(self, region: str) -> Union[LangfuseRef, str]: ...


class Candidate(BaseModel):
    integration_id: Optional[str] = None
    gateway_id: Optional[str] = None
    region: Optional[str] = None
    status: Literal["resolved", "unresolved"]
    reason: Optional[str] = None
    action: Optional[Literal["create", "update", "unchanged"]] = None
    warnings: List[str] = []


class DiscoveryReport(BaseModel):
    applied: bool
    candidates: List[Candidate]
    written: List[str]
    confirmed_after_error: List[str] = []  # written entries whose put raised a timeout but read back as committed


class PlanEntry(BaseModel):
    """One write a discovery plan would make. Carries hashes, not references."""

    model_config = {"frozen": True}
    integration_id: str
    action: Literal["create", "update"]
    expected_version: int  # 0 for create, else the stored binding_version
    identity_sha256: str


@dataclass(frozen=True)
class DiscoveryPlan:
    """Read-only preview of discovery plus the digest an approval is bound to."""

    entries: Tuple[PlanEntry, ...]
    plan_digest: str
    candidates: Tuple[Candidate, ...]
    bindings: Dict[str, IntegrationBinding] = field(default_factory=dict, repr=False)

    def report(self) -> DiscoveryReport:
        return DiscoveryReport(applied=False, candidates=list(self.candidates), written=[])


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def identity_sha256(binding: IntegrationBinding) -> str:
    return hashlib.sha256(_canonical({f: getattr(binding, f) for f in _IDENTITY}).encode()).hexdigest()


def digest_entries(entries: List[PlanEntry], gateway_id: Optional[str] = None) -> str:
    """A targeted plan also binds the selected id. Without one the digest is unchanged, so
    approvals requested for the full plan still match."""
    rows = [[e.integration_id, e.action, e.expected_version, e.identity_sha256] for e in sorted(entries, key=lambda e: e.integration_id)]
    bound = rows if gateway_id is None else {"gateway_id": gateway_id, "entries": rows}
    return hashlib.sha256(_canonical(bound).encode()).hexdigest()


_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def _ssm_arn_from_name(name: str, master_arn: str) -> str:
    _, partition, _, region, account = master_arn.split(":")[:5]
    return f"arn:{partition}:ssm:{region}:{account}:parameter/{name.lstrip('/')}"


# ----------------------------------------------------------------------------- registry


class IntegrationRegistry:
    def __init__(
        self,
        store: IntegrationStore,
        *,
        now: Callable[[], datetime],
        region: str = "us-east-1",
        client_factory: Optional[Callable[[IntegrationBinding], Tuple[Any, Optional[Any]]]] = None,
        deployments: Optional[DeploymentSource] = None,
        inventory: Optional[Inventory] = None,
        langfuse: Optional[LangfuseDirectory] = None,
    ):
        self._store, self._now, self._region = store, now, region
        self._clients, self._deployments, self._inventory, self._langfuse = client_factory, deployments, inventory, langfuse

    # ---------------------------------------------------------------- reads (no writes)

    def _meta(self, **kw: Any) -> SourceMeta:
        return SourceMeta(system="ck-integration-registry", region=self._region, fetched_at=self._now(), complete=True, **kw)

    @staticmethod
    def _parse(record: Mapping[str, Any]) -> IntegrationBinding:
        base = json.loads(record["binding_json"])
        if isinstance(base, dict):
            base.pop("protected_qualifications", None)  # Only the versioned item attribute can qualify a route.
        b = IntegrationBinding.model_validate(base)
        if b.id != record["id"]:
            raise ValueError("record id mismatch")
        # Keep valid binding data available for revocation, even when admission evidence is unusable.
        raw, item_version = record.get(_PROTECTED_QUALIFICATIONS), record.get("binding_version")
        if not isinstance(raw, str) or type(item_version) not in (int, Decimal) or item_version != b.binding_version:
            return b
        try:
            metadata = _StoredQualifications.model_validate_json(raw)
        except ValidationError:
            return b
        if (metadata.schema_version != _QUALIFICATIONS_SCHEMA_VERSION or metadata.binding_version != b.binding_version
                or any(q.evidence.integration_id != b.id or q.evidence.protocol != protocol
                       for protocol, q in metadata.qualifications.items())):
            return b
        return b.updated(protected_qualifications=metadata.qualifications)

    def list_integrations(self, limit: int = DEFAULT_PAGE, cursor: Optional[str] = None) -> SourceResult[Any]:
        meta = self._meta()
        if cursor is not None and not is_integration_id(cursor):
            return unavailable(meta, "bad_cursor")
        limit = max(1, min(limit, MAX_PAGE))
        try:
            rows = sorted(self._store.read_page(after=cursor, limit=limit + 1), key=lambda r: r["id"])
        except StoreNotConfigured:
            return not_configured(meta, "table_not_configured")
        except StoreError as exc:
            return unavailable(meta, exc.code)
        more = len(rows) > limit
        rows = rows[:limit]
        next_cursor = rows[-1]["id"] if more else None

        good: List[PublicIntegration] = []
        bad = 0
        for r in rows:
            try:
                good.append(PublicIntegration.from_binding(self._parse(r)))
            except (ValidationError, ValueError, KeyError, TypeError):
                bad += 1
        ok = self._meta(last_success_at=self._now())
        if not rows:
            return empty([], ok)
        if bad and not good:
            return unavailable(meta, f"invalid_records:{bad}")
        if bad:
            return partial(good, ok, f"invalid_records:{bad}", next_cursor=next_cursor)
        return live(good, ok, next_cursor=next_cursor)

    def get_binding(self, integration_id: str) -> IntegrationBinding:
        if not is_integration_id(integration_id):
            raise BindingNotFound()
        record = self._store.get(integration_id)  # StoreError propagates as a typed failure
        if record is None:
            raise BindingNotFound()
        try:
            return self._parse(record)
        except (ValidationError, ValueError, KeyError, TypeError):
            raise BindingInvalid() from None

    def probe_binding(self, integration_id: str) -> CapabilityReport:
        """Read-only probes of both vendors. Persists nothing."""
        return self._probe(self.get_binding(integration_id))

    # ---------------------------------------------------------------- commands (write)

    def _save(self, binding: IntegrationBinding) -> None:
        self._store.put(binding)

    def _probe(self, binding: IntegrationBinding) -> CapabilityReport:
        if self._clients is None:
            raise RegistryError("probe_not_configured")
        litellm, langfuse = self._clients(binding)
        reports = [litellm.capabilities()] + ([langfuse.capabilities()] if langfuse is not None else [])
        return CapabilityReport.merge(binding.id, self._now(), *reports)

    def _load_expected(self, integration_id: str, expected_version: int) -> IntegrationBinding:
        binding = self.get_binding(integration_id)
        if binding.binding_version != expected_version:
            raise StaleTarget()  # nothing probed, nothing written
        return binding

    def _confirm(self, binding: IntegrationBinding) -> str:
        """After an ambiguous write error, what the store shows: written | superseded | unknown.

        An absent or older row proves nothing: a timed-out request may still complete after
        this read, so it is `unknown`, never "not written". Only these are definite:
        * written: the stored row is exactly the intended binding (version and identity);
        * superseded: another writer holds this version or a newer one, so our conditional
          put can never succeed later (it requires binding_version == ours - 1)."""
        try:
            record = self._store.get(binding.id)
        except StoreError:
            return "unknown"
        if record is None:
            return "unknown"
        try:
            stored = self._parse(record)
        except (ValidationError, ValueError, KeyError, TypeError):
            return "unknown"
        if stored == binding:
            return "written"
        return "superseded" if stored.binding_version >= binding.binding_version else "unknown"

    def _write(self, binding: IntegrationBinding) -> bool:
        """Conditional put. Returns True when it only succeeded by read-back after an error.

        Conflict re-raises (the caller maps it to StaleTarget). After an ambiguous failure the
        store is read back: exactly our binding -> success; someone else holds the version ->
        store_conflict; anything else -> WriteOutcomeUnknown (no definitive failure, no retry)."""
        try:
            self._save(binding)
            return False
        except StoreError as exc:
            if not exc.ambiguous_write:
                raise
            outcome = self._confirm(binding)
            if outcome == "written":
                return True
            if outcome == "superseded":
                raise StoreError("store_conflict") from None
            raise WriteOutcomeUnknown(exc.code) from None

    def _save_expected(self, updated: IntegrationBinding) -> None:
        """Conditional write. A concurrent change between load and write is stale, not an overwrite."""
        try:
            self._write(updated)
        except StoreError as exc:
            if exc.code == "store_conflict":
                raise StaleTarget() from None
            raise

    def verify(self, integration_id: str, *, expected_version: int) -> IntegrationBinding:
        """Probe both vendors and persist the result at exactly `expected_version + 1`."""
        binding = self._load_expected(integration_id, expected_version)
        report = self._probe(binding)
        updated = binding.updated(capabilities=report, verified_at=self._now(), binding_version=expected_version + 1)
        self._save_expected(updated)
        return updated

    def publish_protected_qualification(self, integration_id: str, qualification: ApprovedQualification, *,
                                        expected_version: int) -> IntegrationBinding:
        """Persist the approval executor's verified qualification with a conditional write."""
        binding = self._load_expected(integration_id, expected_version)
        qualifications = {**binding.protected_qualifications, qualification.evidence.protocol: qualification}
        updated = binding.updated(protected_qualifications=qualifications, binding_version=expected_version + 1)
        self._save_expected(updated)
        return updated

    def reconcile(self, integration_id: str, *, expected_version: int) -> IntegrationBinding:
        """Refresh desired/observed config revision from SSM and the ECS deployment."""
        binding = self._load_expected(integration_id, expected_version)
        if self._inventory is None:
            raise RegistryError("inventory_not_configured")
        rollout = self._inventory.read_rollout(binding)
        desired = rollout.desired_revision if rollout.desired_revision is not None else binding.desired_revision
        observed = rollout.observed_revision if rollout.observed_revision is not None else binding.observed_revision
        if (desired, observed) == (binding.desired_revision, binding.observed_revision):
            return binding
        updated = binding.updated(desired_revision=desired, observed_revision=observed, binding_version=expected_version + 1)
        self._save_expected(updated)
        return updated

    def set_guardrail_bindings(self, integration_id: str, bindings: List[Any], *, expected_version: int) -> IntegrationBinding:
        """Replace the desired guardrail bindings at exactly `expected_version + 1` (Secure T07).

        Desired state only: the gateway enforces it after a redeploy, see secure.guardrails."""
        binding = self._load_expected(integration_id, expected_version)
        updated = binding.updated(guardrail_bindings=[b.model_dump() if hasattr(b, "model_dump") else b for b in bindings],
                                  binding_version=expected_version + 1)
        self._save_expected(updated)
        return updated

    def guardrail_bound_anywhere(self, guardrail_id: str) -> List[str]:
        """Integration ids whose desired bindings name `guardrail_id`. Raises StoreError /
        RegistryError when the registry cannot be fully read: callers refuse, never assume unbound."""
        found, cursor = [], None
        for _ in range(100):  # ponytail: 100 pages x MAX_PAGE integrations; a larger registry fails closed
            rows = sorted(self._store.read_page(after=cursor, limit=MAX_PAGE), key=lambda r: r["id"])
            for r in rows:
                try:
                    b = self._parse(r)
                except (ValidationError, ValueError, KeyError, TypeError):
                    raise RegistryError("binding_invalid") from None
                if any(g.guardrail_id == guardrail_id for g in b.guardrail_bindings):
                    found.append(b.id)
            if len(rows) < MAX_PAGE:
                return found
            cursor = rows[-1]["id"]
        raise RegistryError("registry_too_large")

    # ---------------------------------------------------------------- discovery (plan, then apply)

    def discover(self) -> DiscoveryReport:
        """Read-only preview. Never writes."""
        return self.plan_discovery().report()

    def plan_discovery(self, *, gateway_id: Optional[str] = None) -> DiscoveryPlan:
        """Resolve every candidate and bind the would-be writes into a digest. Side-effect free.

        `gateway_id` limits the plan to the deployed gateway with exactly that deployment id;
        other gateways are not resolved and so cannot be written."""
        if self._deployments is None:
            raise RegistryError("discovery_not_configured")
        try:
            records = self._deployments.list_gateway_records()
        except Exception:  # noqa: BLE001
            raise RegistryError("deployments_unreadable") from None
        prepared = []
        for r in records:
            selected = gateway_id is None or r.get("deployment_id") == gateway_id
            if selected and r.get("template_id") == GATEWAY_TEMPLATE and is_deployed(r):
                region, reason = deployment_region(r)
                prepared.append((r, region, reason))
        prepared.sort(key=lambda t: (t[1] or "", str(t[0].get("deployment_id"))))
        candidates: List[Candidate] = []
        bindings: Dict[str, IntegrationBinding] = {}
        entries: List[PlanEntry] = []
        for rec, region, reason in prepared:
            if reason:  # the row's region cannot be established: report it, derive nothing from it
                gid = rec.get("deployment_id")
                candidates.append(Candidate(gateway_id=gid if isinstance(gid, str) else None, status="unresolved", reason=reason))
                continue
            cand, binding, discovered = self._resolve({**rec, LEGACY_REGION_FIELD: region})
            candidates.append(cand)
            if binding is not None and cand.action in ("create", "update") and discovered is not None:
                bindings[binding.id] = binding
                entries.append(PlanEntry(
                    integration_id=binding.id, action=cand.action,
                    expected_version=0 if cand.action == "create" else binding.binding_version - 1,
                    identity_sha256=identity_sha256(discovered),
                ))
        candidates.sort(key=lambda c: c.integration_id or "")
        entries.sort(key=lambda e: e.integration_id)
        return DiscoveryPlan(entries=tuple(entries), plan_digest=digest_entries(entries, gateway_id),
                             candidates=tuple(candidates), bindings=bindings)

    def apply_discovery(self, *, expected_digest: str, gateway_id: Optional[str] = None) -> DiscoveryReport:
        """Write the plan the approval was bound to, and only that plan.

        Re-plans from live inventory and store state. If the digest differs (a candidate
        appeared, changed or vanished, an endpoint or ARN changed, or a stored binding_version
        moved) raises StaleTarget before any write (preflight, zero writes). Each write is a
        conditional put. Once writes start, nothing is reported as success unless every entry
        was written: a conflict raises StaleTarget(written, not_attempted); any other failure
        raises PartialApply, ambiguous when a timeout could not be resolved by read-back."""
        if not isinstance(expected_digest, str) or not _DIGEST.match(expected_digest):
            raise StaleTarget()
        plan = self.plan_discovery(gateway_id=gateway_id)
        if plan.plan_digest != expected_digest:
            raise StaleTarget()
        written: List[str] = []
        confirmed: List[str] = []
        ids = [e.integration_id for e in plan.entries]
        for i, integration_id in enumerate(ids):
            rest = ids[i + 1:]
            try:
                if self._write(plan.bindings[integration_id]):
                    confirmed.append(integration_id)
                written.append(integration_id)
            except WriteOutcomeUnknown as exc:
                raise PartialApply(written, [FailedWrite(integration_id, exc.cause_code, True)], rest) from None
            except StoreError as exc:
                if exc.code == "store_conflict":
                    raise StaleTarget(written, rest) from None
                raise PartialApply(written, [FailedWrite(integration_id, exc.code, False)], rest) from None
        return DiscoveryReport(applied=True, candidates=list(plan.candidates), written=written, confirmed_after_error=confirmed)

    def _resolve(self, rec: Mapping[str, Any]) -> Tuple[Candidate, Optional[IntegrationBinding], Optional[IntegrationBinding]]:
        gid, region = rec.get("deployment_id"), rec.get("region")
        cand = Candidate(gateway_id=gid if isinstance(gid, str) else None, region=region if isinstance(region, str) else None, status="unresolved")

        def fail(reason: str) -> Tuple[Candidate, None, None]:
            cand.reason = reason
            return cand, None, None

        if not (isinstance(gid, str) and isinstance(region, str)):
            return fail("record_invalid")
        cand.integration_id = derive_integration_id(region, gid)
        outputs = rec.get("outputs") or {}
        endpoint, master = outputs.get("gateway_endpoint"), outputs.get("master_key_secret_arn")
        if not endpoint:
            return fail("endpoint_missing")
        if not master:
            return fail("master_secret_missing")

        ingress = outputs.get("ingress_mode") or "cloudfront"
        if ingress not in ("cloudfront", PRIVATE_INGRESS) or (
            ingress == "cloudfront" and any(outputs.get(key) for key in PRIVATE_OUTPUTS)
        ):
            return fail("ingress_mode_invalid")

        if ingress == "cloudfront" and outputs.get("cluster_arn") and outputs.get("service_arn"):
            cluster_arn, service_arn = outputs["cluster_arn"], outputs["service_arn"]
        else:
            if self._inventory is None:
                return fail("inventory_not_configured")
            match = self._inventory.find_ecs_service(rec)
            if isinstance(match, str):
                return fail(match)
            if not match.endpoint_confirmed:
                return fail("endpoint_unconfirmed")
            cluster_arn, service_arn = match.cluster_arn, match.service_arn

        param = outputs.get("config_parameter_arn")
        if not param:
            if not outputs.get("config_parameter_name"):
                return fail("config_parameter_missing")
            try:
                param = _ssm_arn_from_name(outputs["config_parameter_name"], master)
            except ValueError:
                return fail("master_secret_malformed")

        lf: Dict[str, Any] = {}
        if self._langfuse is not None:
            ref = self._langfuse.resolve(region)
            if isinstance(ref, str):
                cand.warnings.append(ref)
            elif ref is not None:
                lf = dict(langfuse_endpoint=ref.endpoint, langfuse_project_id=ref.project_id, langfuse_secret_arn=ref.secret_arn)
        else:
            cand.warnings.append("langfuse_not_configured")

        try:
            binding = IntegrationBinding.create(
                gateway_id=gid, region=region, gateway_endpoint=endpoint, cluster_arn=cluster_arn, service_arn=service_arn,
                config_parameter_arn=param, master_secret_arn=master, discovered_at=self._now(), **lf,
            )
        except ValidationError:
            return fail("binding_invalid")

        try:
            existing_rec = self._store.get(binding.id)
        except StoreError as exc:
            return fail(exc.code)
        cand.status = "resolved"
        if existing_rec is None:
            cand.action = "create"
            return cand, binding, binding
        try:
            existing = self._parse(existing_rec)
        except (ValidationError, ValueError, KeyError, TypeError):
            return fail("existing_binding_invalid")
        if all(getattr(existing, f) == getattr(binding, f) for f in _IDENTITY):
            cand.action = "unchanged"
            return cand, None, binding
        cand.action = "update"
        fresh = {f: getattr(binding, f) for f in _IDENTITY}
        return cand, existing.updated(**fresh, binding_version=existing.binding_version + 1, capabilities=None, verified_at=None), binding


# ----------------------------------------------------------------------------- AWS-backed inputs
#
# Read-only implementations of the discovery protocols. They are exercised in unit tests with
# stubbed clients; running them against the real account is a separate, reviewed step.


class AwsDeploymentSource:
    """Deployed llm-gateway rows from the deployments table (Scan with a filter, bounded)."""

    def __init__(self, table: Any, max_pages: int = 20):
        self._t, self._max = table, max_pages

    @classmethod
    def from_control_plane(cls) -> AwsDeploymentSource:
        from core import aws_clients, region_config
        from core.config import settings

        dynamodb = aws_clients.resource("dynamodb", region_config.table_region("DEPLOYMENTS"))
        return cls(dynamodb.Table(settings.DEPLOYMENTS_TABLE_NAME))

    def get_gateway_record(self, deployment_id: str) -> Optional[Mapping[str, Any]]:
        """Read the exact deployment row for an already identified registry binding."""
        return self._t.get_item(
            Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"},
            ConsistentRead=True,
            ProjectionExpression=(
                "deployment_id, template_id, #status, aws_region, #region, aws_account, #outputs, "
                "#parameters.private_ingress.admin_cidrs"
            ),
            ExpressionAttributeNames={
                "#status": "status", "#region": "region", "#outputs": "outputs", "#parameters": "parameters",
            },
        ).get("Item")

    def _scan(self, template_id: str) -> List[Dict[str, Any]]:
        from boto3.dynamodb.conditions import Attr

        out: List[Dict[str, Any]] = []
        start = None
        for _ in range(self._max):
            kw: Dict[str, Any] = {"FilterExpression": Attr("template_id").eq(template_id)}
            if start:
                kw["ExclusiveStartKey"] = start
            resp = self._t.scan(**kw)
            out += resp.get("Items", [])
            start = resp.get("LastEvaluatedKey")
            if not start:
                return out
        raise RegistryError("deployments_scan_truncated")  # never act on a partial inventory

    def list_gateway_records(self) -> List[Dict[str, Any]]:
        return self._scan(GATEWAY_TEMPLATE)

    def list_foundation_records(self) -> List[Dict[str, Any]]:
        return self._scan(FOUNDATION_TEMPLATE)


def _in_account(arn: Any, service: str, resource: str, region: str, account: Any) -> bool:
    if not isinstance(arn, str):
        return False
    try:
        parsed = parse_arn(arn, service, resource)
    except ValueError:
        return False
    return (parsed.group(3), parsed.group(4)) == (region, account)


def _private_ops_sources(params: Mapping[str, Any]) -> set[str]:
    ingress = params.get("private_ingress")
    cidrs = ingress.get("admin_cidrs") if isinstance(ingress, dict) else None
    if not isinstance(cidrs, list) or not all(isinstance(cidr, str) and "/" in cidr for cidr in cidrs):
        return set()
    try:
        networks = [IPv4Network(cidr, strict=False) for cidr in cidrs]
    except ValueError:
        return set()
    return {str(network) for network in networks} if all(network.prefixlen for network in networks) else set()


def _fixed_forbidden(actions: List[Mapping[str, Any]]) -> bool:
    return (
        len(actions) == 1 and actions[0].get("Type") == "fixed-response"
        and actions[0].get("FixedResponseConfig", {}).get("StatusCode") == "403"
    )


def _forwards_only_to(actions: List[Mapping[str, Any]], target_group_arn: str) -> bool:
    if len(actions) != 1 or actions[0].get("Type") != "forward":
        return False
    action = actions[0]
    direct = action.get("TargetGroupArn")
    if "ForwardConfig" not in action:
        return direct == target_group_arn
    groups = action["ForwardConfig"].get("TargetGroups") or []
    return (
        direct in (None, target_group_arn) and len(groups) == 1
        and groups[0].get("TargetGroupArn") == target_group_arn and groups[0].get("Weight", 1) > 0
    )


def _rule_conditions(conditions: List[Mapping[str, Any]]) -> Optional[frozenset[Tuple[str, Tuple[str, ...]]]]:
    values_by_field: Dict[str, Tuple[str, ...]] = {}
    for condition in conditions:
        name = condition.get("Field")
        config_name = _RULE_CONDITION_CONFIG.get(name)
        if not config_name or name in values_by_field:
            return None
        config = condition.get(config_name) or {}
        legacy = condition.get("Values") or []
        values = config.get("Values", legacy if name == "path-pattern" else [])
        if (
            condition.get("RegexValues") or config.get("RegexValues")
            or not values or (legacy and sorted(legacy) != sorted(values))
        ):
            return None
        values_by_field[name] = tuple(sorted(values))
    return frozenset(values_by_field.items())


def _confirms_private_rules(elb: Any, listener_arn: str, target_group_arn: str, ops_sources: set[str]) -> bool:
    expected = {
        frozenset({("http-request-method", (method,)), ("path-pattern", paths)})
        for method, paths in _PRIVATE_INFERENCE_PATHS.items()
    }
    expected.update(frozenset({("source-ip", (cidr,))}) for cidr in ops_sources)
    rule_count = len(expected) + 1  # DescribeRules includes the default rule.
    if rule_count > 400:
        return False
    result = elb.describe_rules(ListenerArn=listener_arn, PageSize=rule_count)
    rules = result.get("Rules") or []
    if result.get("NextMarker") or len(rules) != rule_count or len({r.get("Priority") for r in rules}) != rule_count:
        return False
    default_seen = False
    for rule in rules:
        conditions = rule.get("Conditions") or []
        actions = rule.get("Actions") or []
        if rule.get("Transforms"):
            return False
        if rule.get("IsDefault") is True:
            if default_seen or rule.get("Priority") != "default" or conditions or not _fixed_forbidden(actions):
                return False
            default_seen = True
            continue
        match = _rule_conditions(conditions)
        if (
            rule.get("IsDefault") is not False or match is None or match not in expected
            or not _forwards_only_to(actions, target_group_arn)
        ):
            return False
        expected.remove(match)
    return default_seen and not expected


class AwsInventory:
    """Resolve ECS from tagged inventory and read rollout state. `client(service, region)`."""

    def __init__(self, client: Callable[[str, str], Any], max_pages: int = 5, *,
                 private_transport: Transport = default_transport):
        self._client, self._max = client, max_pages
        self._private_transport = private_transport

    def confirms_private_binding(self, record: Optional[Mapping[str, Any]], binding: IntegrationBinding,
                                 service: Mapping[str, Any]) -> bool:
        """Prove private routing to the ECS service and target group in the caller's live snapshot."""
        if (not binding.verified_at or not record or not is_deployed(record)
                or record.get("template_id") != GATEWAY_TEMPLATE or record.get("deployment_id") != binding.gateway_id
                or deployment_region(record) != (binding.region, None)
                or (service.get("clusterArn"), service.get("serviceArn")) != (binding.cluster_arn, binding.service_arn)):
            return False
        account = record.get("aws_account")
        if not _in_account(binding.service_arn, "ecs", r"service/[\w-]+/[\w-]+", binding.region, account):
            return False
        outputs, params = record.get("outputs"), record.get("parameters")
        if (not isinstance(outputs, Mapping) or not isinstance(params, Mapping)
                or outputs.get("ingress_mode") != PRIVATE_INGRESS or outputs.get("cloudfront_distribution_id")
                or outputs.get("gateway_endpoint") != binding.gateway_endpoint
                or outputs.get("master_key_secret_arn") != binding.master_secret_arn):
            return False
        recorded_service = outputs.get("cluster_arn"), outputs.get("service_arn")
        if recorded_service != (None, None) and recorded_service != (binding.cluster_arn, binding.service_arn):
            return False
        param = outputs.get("config_parameter_arn")
        name = outputs.get("config_parameter_name")
        if not param and isinstance(name, str) and name:
            param = _ssm_arn_from_name(name, binding.master_secret_arn)
        if param != binding.config_parameter_arn:
            return False
        ops_sources = _private_ops_sources(params)
        if not ops_sources:
            return False
        try:
            evidence = PrivateGatewayOutputs.model_validate(outputs)
        except ValidationError:
            return False
        return self._confirms_private(service, evidence, binding.region, account, ops_sources)

    def find_ecs_service(self, rec: Mapping[str, Any]) -> Union[EcsMatch, str]:
        region, reason = deployment_region(rec)
        if reason:
            return reason
        outputs = rec.get("outputs") or {}
        params = rec.get("parameters") or {}
        project = params.get("project_name") or rec.get("project_name")
        env = params.get("environment")
        private = outputs.get("ingress_mode") == PRIVATE_INGRESS
        try:
            cluster, service_arn = outputs.get("cluster_arn"), outputs.get("service_arn")
            ops_sources = _private_ops_sources(params) if private else set()
            if private and (not ops_sources or bool(cluster) != bool(service_arn) or outputs.get("cloudfront_distribution_id")):
                return "endpoint_unconfirmed"
            if private and cluster and service_arn:
                arns = [service_arn]
            else:
                if not (project and env):
                    return "inventory_tags_missing"
                arns, error = self._tagged_services(region, str(project), str(env))
                if error:
                    return error
            if not arns:
                return "ecs_service_not_found"
            evidence = PrivateGatewayOutputs.model_validate(outputs) if private else None
            ecs = self._client("ecs", region)
            confirmed: List[EcsMatch] = []
            for arn in sorted(arns):
                parts = arn.split("/")
                if len(parts) != 3:
                    continue  # old-format ARN has no cluster; cannot be confirmed
                if private and not _in_account(arn, "ecs", r"service/[\w-]+/[\w-]+", region, rec.get("aws_account")):
                    continue
                services = ecs.describe_services(cluster=parts[1], services=[arn]).get("services", [])
                if len(services) != 1:
                    continue
                svc = services[0]
                if evidence is not None:
                    expected_cluster = f"{parts[0].rsplit(':', 1)[0]}:cluster/{parts[1]}"
                    if svc.get("serviceArn") != arn or svc.get("clusterArn") != expected_cluster or (
                        cluster and cluster != expected_cluster
                    ) or not self._confirms_private(svc, evidence, region, rec.get("aws_account"), ops_sources):
                        continue
                elif not self._confirms(svc, outputs, region):
                    continue
                confirmed.append(EcsMatch(cluster_arn=svc["clusterArn"], service_arn=svc["serviceArn"], endpoint_confirmed=True))
        except ValidationError:
            return "endpoint_unconfirmed"
        except Exception as exc:  # noqa: BLE001
            response = getattr(exc, "response", None)
            code = response.get("Error", {}).get("Code", "") if isinstance(response, dict) else ""
            return "inventory_denied" if "AccessDenied" in code or "Unauthorized" in code else "inventory_error"
        if len(confirmed) == 1:
            if evidence is not None and not self._private_endpoint_ready(evidence.gateway_endpoint):
                return "private_endpoint_unavailable"
            return confirmed[0]
        return "ecs_service_ambiguous" if len(confirmed) > 1 else "endpoint_unconfirmed"

    def _tagged_services(self, region: str, project: str, env: str) -> Tuple[List[str], Optional[str]]:
        filters = [{"Key": "Module", "Values": [GATEWAY_TEMPLATE]}, {"Key": "Project", "Values": [project]},
                   {"Key": "Environment", "Values": [env]}]
        tagging = self._client("resourcegroupstaggingapi", region)
        pages = tagging.get_paginator("get_resources").paginate(TagFilters=filters, ResourceTypeFilters=["ecs:service"])
        arns: List[str] = []
        for i, page in enumerate(pages):
            if i >= self._max:
                return [], "inventory_truncated"
            arns.extend(m["ResourceARN"] for m in page.get("ResourceTagMappingList", []))
        return arns, None

    def _confirms_private(self, svc: Mapping[str, Any], evidence: PrivateGatewayOutputs,
                          region: str, account: Any, ops_sources: set[str]) -> bool:
        lbs = svc.get("loadBalancers") or []
        if svc.get("status") != "ACTIVE" or len(lbs) != 1:
            return False
        target = lbs[0]
        tg_arn = target.get("targetGroupArn")
        if target.get("containerName") != "litellm" or target.get("containerPort") != 4000 or not all((
            _in_account(tg_arn, "elasticloadbalancing", r"targetgroup/[\w-]+/[0-9a-f]+", region, account),
            _in_account(evidence.alb_arn, "elasticloadbalancing", r"loadbalancer/app/[\w-]+/[0-9a-f]+", region, account),
            _in_account(evidence.private_certificate_arn, "acm", r"certificate/[0-9a-f-]+", region, account),
        )):
            return False
        elb = self._client("elbv2", region)
        groups = elb.describe_target_groups(TargetGroupArns=[tg_arn]).get("TargetGroups", [])
        if len(groups) != 1:
            return False
        group = groups[0]
        if (group.get("TargetGroupArn"), group.get("VpcId"), group.get("TargetType"), group.get("Port"),
            group.get("LoadBalancerArns")) != (tg_arn, evidence.vpc_id, "ip", 4000, [evidence.alb_arn]):
            return False
        load_balancers = elb.describe_load_balancers(LoadBalancerArns=[evidence.alb_arn]).get("LoadBalancers", [])
        if len(load_balancers) != 1:
            return False
        lb = load_balancers[0]
        if (lb.get("LoadBalancerArn"), lb.get("VpcId"), lb.get("DNSName"), lb.get("Type"), lb.get("Scheme")) != (
            evidence.alb_arn, evidence.vpc_id, evidence.alb_dns_name, "application", "internal",
        ):
            return False
        listeners = elb.describe_listeners(LoadBalancerArn=evidence.alb_arn, PageSize=2)
        if listeners.get("NextMarker") or len(listeners.get("Listeners", [])) != 1:
            return False
        listener = listeners["Listeners"][0]
        arn = listener.get("ListenerArn", "")
        listener_prefix = evidence.alb_arn.replace(":loadbalancer/app/", ":listener/app/", 1) + "/"
        certificates = [cert.get("CertificateArn") for cert in listener.get("Certificates", [])]
        if (
            (listener.get("Protocol"), listener.get("Port"), certificates)
            != ("HTTPS", 443, [evidence.private_certificate_arn])
            or not re.fullmatch(re.escape(listener_prefix) + r"[0-9a-f]+", arn)
            or not _fixed_forbidden(listener.get("DefaultActions") or [])
            or not _confirms_private_rules(elb, arn, tg_arn, ops_sources)
        ):
            return False
        return self._confirms_private_dns(evidence, region, lb["CanonicalHostedZoneId"])

    def _confirms_private_dns(self, evidence: PrivateGatewayOutputs, region: str, alb_zone: str) -> bool:
        dns = self._client("route53", region)
        zone_id = evidence.private_dns_zone_id
        zone = dns.get_hosted_zone(Id=zone_id)
        if not zone["HostedZone"]["Config"].get("PrivateZone") or not any(
            (vpc.get("VPCId"), vpc.get("VPCRegion")) == (evidence.vpc_id, region) for vpc in zone.get("VPCs", [])
        ):
            return False
        name = evidence.gateway_endpoint.removeprefix("https://") + "."
        records = dns.list_resource_record_sets(HostedZoneId=zone_id, StartRecordName=name,
                                                StartRecordType="A", MaxItems="2")["ResourceRecordSets"]
        matches = [r for r in records if (r.get("Name"), r.get("Type")) == (name, "A")]
        if len(matches) != 1 or "SetIdentifier" in matches[0]:
            return False
        alias = matches[0].get("AliasTarget") or {}
        target = alias.get("DNSName", "").lower().rstrip(".").removeprefix("dualstack.")
        return bool(alb_zone) and alias.get("HostedZoneId") == alb_zone and target == evidence.alb_dns_name

    def _private_endpoint_ready(self, endpoint: str) -> bool:
        # This route crosses the ops-only listener rule. It needs no credential.
        # The same hostname-validating transport is used by the gateway admin client.
        try:
            data = get_json(self._private_transport, f"{endpoint}/health/readiness", {}, ClientConfig(max_bytes=4096))
        except VendorFailure:
            return False
        return isinstance(data, dict) and data.get("status") == "healthy"

    def _confirms(self, service: Mapping[str, Any], outputs: Mapping[str, Any], region: str) -> bool:
        """ECS service -> target group -> ALB DNS == outputs.alb_dns_name, and that DNS is the origin
        of the CloudFront distribution that serves outputs.gateway_endpoint."""
        alb_dns, dist_id, endpoint = outputs.get("alb_dns_name"), outputs.get("cloudfront_distribution_id"), outputs.get("gateway_endpoint")
        lbs = service.get("loadBalancers") or []
        if not (alb_dns and dist_id and endpoint and lbs and lbs[0].get("targetGroupArn")):
            return False
        elb = self._client("elbv2", region)
        tg = elb.describe_target_groups(TargetGroupArns=[lbs[0]["targetGroupArn"]])["TargetGroups"][0]
        lb = elb.describe_load_balancers(LoadBalancerArns=tg["LoadBalancerArns"][:1])["LoadBalancers"][0]
        if lb.get("DNSName", "").lower() != str(alb_dns).lower():
            return False
        distribution = self._client("cloudfront", "us-east-1").get_distribution(Id=dist_id)["Distribution"]
        dist = distribution["DistributionConfig"]
        host = re.sub(r"^https://", "", str(endpoint)).rstrip("/").lower()
        names = {a.lower() for a in (dist.get("Aliases", {}).get("Items") or [])}
        domain = distribution.get("DomainName", "").lower()
        origins = {o.get("DomainName", "").lower() for o in dist.get("Origins", {}).get("Items", [])}
        return host in (names | {domain}) and str(alb_dns).lower() in origins

    def read_rollout(self, binding: IntegrationBinding) -> Rollout:
        ssm, ecs = self._client("ssm", binding.region), self._client("ecs", binding.region)
        p = ssm.get_parameter(Name=binding.config_parameter_arn)["Parameter"]
        desired = p.get("Version") if isinstance(p.get("Version"), int) else None
        cluster = binding.cluster_arn.split("/", 1)[1]
        svc = ecs.describe_services(cluster=cluster, services=[binding.service_arn])["services"][0]
        primary = next((d for d in svc.get("deployments", []) if d.get("status") == "PRIMARY"), None)
        # ponytail: observed is inferred (primary deployment COMPLETED, started after the last
        # parameter write, all tasks running). A runtime config-hash endpoint would observe it
        # directly; that arrives with the gateway callback work.
        observed = None
        if primary and desired is not None and primary.get("rolloutState") == "COMPLETED" \
                and primary.get("createdAt") and p.get("LastModifiedDate") and primary["createdAt"] >= p["LastModifiedDate"] \
                and primary.get("runningCount") == primary.get("desiredCount"):
            observed = desired
        return Rollout(desired_revision=desired, observed_revision=observed)


class FoundationLangfuseDirectory:
    """Langfuse host + seed secret from the deployed foundation stack in the same region.

    `project_lookup(endpoint, secret_arn)` asks Langfuse which project the key belongs to
    (see clients.langfuse.fetch_project_id); the project id is never taken from a guess."""

    def __init__(self, foundation_records: Callable[[], List[Dict[str, Any]]], describe_secret: Callable[[str, str], str],
                 project_lookup: Callable[[str, str], Optional[str]]):
        self._records, self._describe, self._project = foundation_records, describe_secret, project_lookup

    def resolve(self, region: str) -> Union[LangfuseRef, str]:
        try:
            recs = []
            for r in self._records():
                out = r.get("outputs") or {}
                if not (is_deployed(r) and out.get("langfuse_host") and out.get("langfuse_secret_name")):
                    continue  # not a usable Langfuse source, whatever its region
                row_region, reason = deployment_region(r)
                if reason:  # could be this region's: never skip it silently
                    return "langfuse_record_invalid"
                if row_region == region:
                    recs.append(r)
            if not recs:
                return "langfuse_not_found"
            if len(recs) > 1:
                return "langfuse_ambiguous"
            out = recs[0]["outputs"]
            host = str(out["langfuse_host"])
            endpoint = host if host.startswith("https://") else f"https://{host}"
            arn = self._describe(region, out["langfuse_secret_name"])
            project = self._project(endpoint.rstrip("/"), arn)
        except Exception:  # noqa: BLE001
            return "langfuse_lookup_failed"
        return LangfuseRef(endpoint=endpoint.rstrip("/"), project_id=project, secret_arn=arn) if project else "langfuse_project_unresolved"
