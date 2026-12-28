"""Model gateway keys for the agentic coding pilot.

One coding session gets at most one bounded LiteLLM key on ONE configured registry binding. Issue and
revoke go through the existing gateway key commands (`secure.commands` gate, strict audit, the executors
in `api.routes.llm_gateway`); this module never calls `/key/generate` or `/key/delete` itself.

"Server authorized" means two things, both checked before any key exists: the pilot is switched on in
server configuration, and an exact-scope policy auto-approves `coding_gateway_key` create AND revoke
for the integration (POST /approval-policies/coding-pilot). Without the second, a session key could be
issued that nobody can withdraw unattended. A stricter `llm_gateway_key` decision still blocks issuance.

Caller contract:
  1. `binding = reserve(request)` and persist it, BEFORE
  2. `grant = issue(request, binding)` (once per session), persist `grant.binding`, hand out `grant.api_key`
     once and drop it;
  3. `revoke(binding)` with whichever of the two was persisted, again while it answers `Pending`.
  Mark the session revoked before calling revoke and never call issue for it afterwards.

`developer` must be the authenticated subject the server recorded, never a client value.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException

from api.routes import llm_gateway as routes  # importing it registers the key executors
from core.aws_clients import RoleAssumptionError
from core.rbac import Role
from secure import commands, policy_gate, protected_routes
from secure import gateway as gw
from secure.access import same_principal
from secure.clients import VendorFailure
from secure.contracts import IntegrationBinding, SourceMeta, SourceResult, unavailable
from secure.registry import BindingInvalid, BindingNotFound, RegistryError

NATIVE_HARNESS = "kiro-cli"  # Kiro inference stays on its native route; only its tools are governed
_MODEL_ENV = {"claude-code": "CK_CODING_CLAUDE_MODELS", "codex-cli": "CK_CODING_CODEX_MODELS"}
#: An issuance whose answer was lost cannot still be in flight after this.
SETTLED_AFTER = timedelta(minutes=10)
_CODE = re.compile(r"^[a-z][a-z0-9_:]{0,79}$")
_SESSION_UUID4 = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")


# --------------------------------------------------------------------------- shapes


@dataclass(frozen=True)
class CodingIssueRequest:
    session_id: str
    developer: str
    harness: str
    client_version: str = ""


@dataclass(frozen=True)
class CodingBinding:
    """What a session's key is bound to. No secret in it; `key_id` is restricted metadata."""

    session_id: str
    developer: str
    harness: str
    integration_id: str
    gateway_id: str
    gateway_endpoint: str
    key_alias: str
    model: str
    reserved_at: str
    key_id: Optional[str] = None
    guardrail_revision: int | None = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CodingBinding":
        return cls(**{k: data.get(k) for k in cls.__dataclass_fields__})


@dataclass(frozen=True)
class CodingModelGrant:
    binding: CodingBinding
    base_url: str
    model: str
    api_key: str = field(repr=False)  # hand out once; never store or log
    expires_at: Optional[str] = None


@dataclass(frozen=True)
class CodingRevokeResult:
    state: str  # Confirmed | Pending | Failed, as the gateway reported it
    code: str
    key_ids: Tuple[str, ...] = ()
    approval_request_id: Optional[str] = None


@dataclass(frozen=True)
class CodingReadiness:
    ready: bool
    code: str
    model_route: str  # gateway | native
    model: Optional[str] = None


class CodingGatewayError(Exception):
    """No key was handed out. `code` is safe to show; `cleanup` says what became of a possible orphan."""

    def __init__(self, code: str, cleanup: Optional[CodingRevokeResult] = None):
        super().__init__(code)
        self.code, self.cleanup = code, cleanup


# --------------------------------------------------------------------------- server configuration


@dataclass(frozen=True)
class CodingGatewayConfig:
    enabled: bool = False
    integration_id: str = ""
    models: Mapping[str, Tuple[str, ...]] = field(default_factory=dict)  # per harness; the first is the one issued
    max_budget: float = 0.0
    ttl: str = "1h"
    rpm_limit: int = 60
    tpm_limit: int = 100_000
    valid: bool = True
    codex_integration_id: str = ""
    require_protected_gateway: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "CodingGatewayConfig":
        models = {h: tuple(m.strip() for m in env.get(name, "").split(",") if m.strip()) for h, name in _MODEL_ENV.items()}
        protected_flag = env.get("CK_CODING_REQUIRE_PROTECTED_GATEWAY", "").strip().lower()
        base = cls(
            enabled=env.get("CK_CODING_PILOT_ENABLED", "").strip().lower() == "true",
            integration_id=env.get("CK_CODING_GATEWAY_INTEGRATION_ID", "").strip(),
            codex_integration_id=env.get("CK_CODING_CODEX_GATEWAY_INTEGRATION_ID", "").strip(),
            models={h: m for h, m in models.items() if m},
            require_protected_gateway=protected_flag not in ("", "false"),
        )
        try:
            if protected_flag not in ("", "false", "true"):
                raise ValueError("protected gateway flag")
            cfg = replace(
                base,
                max_budget=float(env.get("CK_CODING_KEY_MAX_BUDGET_USD", "")),
                ttl=env.get("CK_CODING_KEY_TTL", "1h"),
                rpm_limit=int(env.get("CK_CODING_KEY_RPM", "60")),
                tpm_limit=int(env.get("CK_CODING_KEY_TPM", "100000")),
            )
            if cfg.ttl not in ("1h", "1d"):
                raise ValueError("ttl")
            cfg.spec("probe", ["probe"])  # the budget and limit bounds
            for allowed in cfg.models.values():
                cfg.spec("probe", list(allowed))
        except ValueError:  # includes pydantic's ValidationError
            return replace(base, valid=False)
        return cfg

    def spec(self, alias: str, models: list) -> gw.KeySpec:
        return gw.KeySpec(alias=alias, models=models, max_budget=self.max_budget, budget_duration="1d",
                          duration=self.ttl, rpm_limit=self.rpm_limit, tpm_limit=self.tpm_limit)


# --------------------------------------------------------------------------- adapter


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _detail_code(exc: HTTPException, fallback: str) -> str:
    code = exc.detail.get("code") if isinstance(exc.detail, dict) else exc.detail
    return code if isinstance(code, str) and _CODE.match(code) else fallback


def _owns(row: Mapping[str, Any], binding: CodingBinding) -> bool:
    """Every server-written mark of this session's key. Anything less is someone else's key."""
    md = gw.metadata_of(dict(row))
    owner = md.get(gw.CK_OWNER)
    return (row.get("key_alias") == binding.key_alias and md.get(gw.CK_MANAGED) is True
            and md.get(gw.CK_INTEGRATION) == binding.integration_id and md.get(gw.CK_GATEWAY) == binding.gateway_id
            and isinstance(owner, str) and same_principal(owner, binding.developer))


class CodingGateway:
    def __init__(self, config: CodingGatewayConfig, *, now: Callable[[], datetime] = _now):
        self.config, self._clock = config, now

    # ------------------------------------------------------------------ readiness

    def _integration(self, harness: str) -> IntegrationBinding:
        """The configured, verified registry binding. Raises CodingGatewayError."""
        cfg = self.config
        if not cfg.enabled:
            raise CodingGatewayError("pilot_disabled")
        integration_id = cfg.integration_id
        if harness == "codex-cli" and cfg.codex_integration_id:
            integration_id = cfg.codex_integration_id
        if not integration_id:
            raise CodingGatewayError("integration_not_configured")
        if not cfg.valid:
            raise CodingGatewayError("config_invalid")
        try:
            found = routes._registry().get_binding(integration_id)
        except BindingNotFound:
            raise CodingGatewayError("integration_not_found") from None
        except BindingInvalid:
            raise CodingGatewayError("binding_invalid") from None
        except RegistryError:
            raise CodingGatewayError("registry_unavailable") from None
        if found.verified_at is None:
            raise CodingGatewayError("integration_unverified")
        return found

    def _preapproved(self, integration_id: str) -> None:
        from services import approval_policy_engine as engine

        kind = policy_gate.CODING_KEY_KIND
        for resource, verb in ((integration_id, "create"), (f"{integration_id}/{'0' * 64}", "revoke")):
            try:
                v = engine.evaluate(kind=kind, resource_id=resource, action=verb)
                console = engine.evaluate(kind="llm_gateway_key", resource_id=resource, action=verb)
            except Exception:  # noqa: BLE001 - an unevaluated gate is not an approval
                raise CodingGatewayError("policy_unreadable") from None
            if not (v.policy_read_ok and console.policy_read_ok):
                raise CodingGatewayError("policy_unreadable")
            exact = (v.snapshot.get("resource_kind"), v.snapshot.get("resource_pattern"), v.snapshot.get("action_pattern"))
            if not (v.governed and v.mode == engine.MODE_AUTO_APPROVE
                    and exact == (kind, policy_gate.coding_scope(integration_id, verb), verb)):
                raise CodingGatewayError("policy_not_preapproved")
            # A rule someone wrote for gateway keys that is stricter than auto-approval still applies.
            if console.governed and console.mode != engine.MODE_AUTO_APPROVE:
                raise CodingGatewayError("policy_not_preapproved")

    def _protected_check(self, found: IntegrationBinding, harness: str, alias: str, client_version: str,
                         *, observe: bool) -> tuple[int, datetime | None]:
        protocol = protected_routes.PROTOCOLS.get(harness)
        if protocol is None:
            raise CodingGatewayError("harness_not_configured")
        try:
            evidence = protected_routes.qualification_for(found, protocol, alias, client_version, self._clock())
            observed_at = None
            if observe:
                observed_at = protected_routes.observe_live(found, evidence, self._clock, require_private_ingress=True)
            return evidence.guardrail_revision, observed_at
        except protected_routes.ProtectedRouteError as exc:
            raise CodingGatewayError(exc.code) from None

    def _check(self, harness: str, client_version: str, *, observe: bool = False) -> IntegrationBinding:
        found = self._integration(harness)
        allowed = self.config.models.get(harness)
        if not allowed:
            raise CodingGatewayError("harness_not_configured")
        protected = self.config.require_protected_gateway
        # The legacy hook refuses /v1/responses. Bank mode needs positive proof of route support.
        if not protected and harness == "codex-cli" and any(g.scope == "global" for g in found.guardrail_bindings):
            raise CodingGatewayError("route_refused_by_guardrail")
        if protected:
            self._preapproved(found.id)
            self._protected_check(found, harness, allowed[0], client_version, observe=observe)
            if not observe:
                # The executor will observe the routing before using the gateway credential.
                return found
        served = routes._runtime().litellm(found).list_models()
        if served.data is None:
            raise CodingGatewayError("models_unavailable")
        if set(allowed) - set(served.data):
            raise CodingGatewayError("model_not_served")
        if not protected:
            self._preapproved(found.id)
        return found

    def readiness(self, harness: str, client_version: str = "") -> CodingReadiness:
        if harness == NATIVE_HARNESS:
            on = self.config.enabled
            return CodingReadiness(on, "native_model_route" if on else "pilot_disabled", "native")
        try:
            self._check(harness, client_version, observe=True)
        except CodingGatewayError as e:
            return CodingReadiness(False, e.code, "gateway")
        return CodingReadiness(True, "ready", "gateway", self.config.models[harness][0])

    # ------------------------------------------------------------------ issue

    def reserve(self, request: CodingIssueRequest) -> Optional[CodingBinding]:
        """The binding to persist before `issue`. Reads only; None for a native-route harness."""
        if request.harness == NATIVE_HARNESS:
            return None
        found = self._integration(request.harness)
        return self._reservation(request, found)

    def _reservation(self, request: CodingIssueRequest, found: IntegrationBinding) -> CodingBinding:
        allowed = self.config.models.get(request.harness)
        if not allowed:
            raise CodingGatewayError("harness_not_configured")
        developer = commands.normalize_principal(request.developer)
        if not developer or not request.session_id:
            raise CodingGatewayError("request_invalid")
        digest = hashlib.sha256("\x1f".join((found.id, request.session_id, developer)).encode()).hexdigest()
        return CodingBinding(
            session_id=request.session_id, developer=developer, harness=request.harness, integration_id=found.id,
            gateway_id=found.gateway_id, gateway_endpoint=found.gateway_endpoint,
            key_alias=f"{routes.CODING_ALIAS_PREFIX}{digest[:40]}", model=allowed[0], reserved_at=self._clock().isoformat(),
        )

    def issue(self, request: CodingIssueRequest, binding: Optional[CodingBinding] = None) -> Optional[CodingModelGrant]:
        if request.harness == NATIVE_HARNESS:
            return None
        if binding is None:
            raise CodingGatewayError("binding_required")
        found = self._check(request.harness, request.client_version)
        if binding != replace(self.reserve(request), reserved_at=binding.reserved_at):
            raise CodingGatewayError("binding_mismatch")

        actor = commands.Actor(binding.developer, Role.VIEWER)  # the policy authorizes, not a console role
        payload = {"op": "create", "integration_id": found.id, "owner": binding.developer,
                   "spec": self.config.spec(binding.key_alias, [binding.model]).model_dump(),
                   "write_only_fields": [routes.KEY_RECIPIENT]}
        if self.config.require_protected_gateway:
            payload["protected_admission"] = {"harness": request.harness, "client_version": request.client_version,
                                              "binding_version": found.binding_version, "session_id": binding.session_id,
                                              "reserved_at": binding.reserved_at}
        try:
            intent = commands.prepare_command(
                actor, routes.CODING_KEY_CREATE_ACTION, found.id, routes._create_revision(payload),
                f"coding-issue-{binding.key_alias}", payload=payload,
                label=f"{found.gateway_id}: coding session key",
                justification=f"Issue a coding session key on gateway {found.gateway_id}",
            )
            routes._audit_requested(actor, intent, {"integration_id": found.id})
            if intent.status == commands.PENDING:  # policy changed since `_check`: leave nothing to approve later
                commands.cancel_command(actor, intent.intent_id, comment="coding sessions need preapproval")
                raise CodingGatewayError("policy_not_preapproved")
            out = routes._run(intent, transient={routes.KEY_RECIPIENT: True})
        except commands.CommandError as e:
            raise CodingGatewayError(e.code) from None
        except HTTPException as e:
            code = _detail_code(e, "gateway_refused")
            if code != "outcome_unknown":
                # Nothing was written by THIS call; another call's live key must not be touched.
                raise CodingGatewayError(code) from None
            raise CodingGatewayError("issuance_outcome_unknown", self.revoke(binding)) from None

        if "key" not in out:
            raise CodingGatewayError("already_issued")  # the plaintext was shown once; revoke and start a new session
        return CodingModelGrant(
            binding=replace(binding, key_id=out["key_id"], guardrail_revision=out.get("guardrail_revision")),
            base_url=binding.gateway_endpoint.rstrip("/") + ("/v1" if binding.harness == "codex-cli" else ""),
            model=binding.model, api_key=out["key"], expires_at=out["key_view"].get("expires_at"),
        )

    # ------------------------------------------------------------------ the session's own binding

    def _same_binding(self, binding: CodingBinding) -> tuple[IntegrationBinding | None, str, str]:
        """(integration, state, code) for a persisted binding; no integration unless it is still the same one."""
        try:
            found = routes._registry().get_binding(binding.integration_id)
        except (BindingNotFound, BindingInvalid):
            return None, "Failed", "integration_unusable"
        except RegistryError:
            return None, "Pending", "registry_unavailable"
        if (found.gateway_id, found.gateway_endpoint) != (binding.gateway_id, binding.gateway_endpoint):
            return None, "Failed", "binding_changed"
        return found, "", ""

    def usage(self, binding: CodingBinding, start: datetime, end: datetime, cursor: Optional[str] = None) -> SourceResult[Any]:
        """What the gateway recorded for this session's key. Read only; the key need not still exist."""
        found, _, code = self._same_binding(binding) if binding.key_id else (None, "", "no_key_issued")
        if found is None:
            meta = SourceMeta(system="litellm", gateway_id=binding.gateway_id, region=routes._aws_region(),
                              fetched_at=self._clock(), complete=True, window_start=start, window_end=end)
            return unavailable(meta, code)
        return routes._runtime().litellm(found).list_usage(start, end, cursor, key_id=binding.key_id)

    def decision_binding(self, binding: CodingBinding) -> IntegrationBinding | None:
        """Resolve the exact current registry binding for a historical session, even after revoke."""
        found, _, code = self._same_binding(binding)
        if code == "registry_unavailable":
            raise CodingGatewayError(code)
        return found if found is not None and found.verified_at is not None else None

    # ------------------------------------------------------------------ revoke

    def revoke(self, binding: CodingBinding, requested_by: Optional[str] = None) -> CodingRevokeResult:
        """Delete this session's key and report what the gateway then says. Works with the pilot off."""
        found, state, code = self._same_binding(binding)
        if found is None:
            return CodingRevokeResult(state, code)

        admin = routes._runtime().admin(found)
        try:
            rows = admin.keys_by_alias(binding.key_alias)
            owned = [r["token"] for r in rows if _owns(r, binding) and gw.KEY_ID.match(str(r.get("token") or ""))]
            foreign = len(owned) < len(rows)
            if binding.key_id and binding.key_id not in owned:
                info = admin.key_info(binding.key_id)
                if info is not None and info.get("status") != "deleted":
                    if _owns(info, binding):
                        owned.append(binding.key_id)
                    else:
                        foreign = True
        except VendorFailure:
            return CodingRevokeResult("Pending", "gateway_unavailable")

        if not owned:
            if foreign:
                return CodingRevokeResult("Failed", "key_not_owned")
            if binding.key_id:
                return CodingRevokeResult("Confirmed", "already_revoked", (binding.key_id,))
            if self._clock() - datetime.fromisoformat(binding.reserved_at) < SETTLED_AFTER:
                return CodingRevokeResult("Pending", "not_settled")
            return CodingRevokeResult("Confirmed", "no_key_found")

        actor = commands.Actor(commands.normalize_principal(requested_by or binding.developer), Role.VIEWER)
        results = [self._delete(actor, found, binding, key_id) for key_id in owned]
        worst = next((r for state in ("Failed", "Pending") for r in results if r.state == state), results[0])
        return replace(worst, key_ids=tuple(owned))

    @staticmethod
    def _revoke_action(target: str) -> str:
        """The session-key command, unless someone wrote a stricter gateway-key rule for this key:
        then the revoke is an ordinary console-kind command and that rule decides it."""
        from services import approval_policy_engine as engine

        try:
            v = engine.evaluate(kind="llm_gateway_key", resource_id=target, action="revoke")
        except Exception as exc:
            raise commands.PolicyUnavailable(
                f"gateway key policy could not be evaluated ({type(exc).__name__})"
            ) from None
        if not v.policy_read_ok:
            raise commands.PolicyUnavailable("gateway key policy could not be read")
        stricter = v.governed and v.mode != engine.MODE_AUTO_APPROVE
        return routes.KEY_REVOKE_ACTION if stricter else routes.CODING_KEY_REVOKE_ACTION

    def _delete(self, actor: "commands.Actor", found: Any, binding: CodingBinding, key_id: str) -> CodingRevokeResult:
        payload = {"op": "revoke", "integration_id": found.id, "key_id": key_id, "owner": actor.principal,
                   "key_alias": binding.key_alias, "key_owner": binding.developer}
        intent_id, state, code = None, "Pending", "revoke_not_confirmed"
        try:
            intent = commands.prepare_command(
                actor, self._revoke_action(f"{found.id}/{key_id}"), f"{found.id}/{key_id}", routes._key_revision(payload),
                f"coding-revoke-{uuid.uuid4().hex}", payload=payload,  # every attempt is its own audited command
                label=f"{found.gateway_id}: revoke coding session key",
                justification=f"Revoke a coding session key on gateway {found.gateway_id}",
            )
            intent_id = intent.intent_id
            routes._audit_requested(actor, intent, {"integration_id": found.id, "key_id": key_id})
            if intent.status == commands.PENDING:
                return CodingRevokeResult("Pending", "approval_required", approval_request_id=intent_id)
            routes._run(intent)
        except HTTPException as e:
            code = _detail_code(e, "gateway_refused")
            if code == "gateway_refused":
                state = "Failed"
        except commands.CommandError as e:
            code = e.code
        except VendorFailure:
            code = "gateway_unavailable"
        try:  # only the gateway's own answer confirms a revoke
            info = routes._runtime().admin(found).key_info(key_id)
        except VendorFailure:
            return CodingRevokeResult("Pending", "gateway_unavailable", approval_request_id=intent_id)
        if info is None or info.get("status") == "deleted":
            return CodingRevokeResult("Confirmed", "revoked", approval_request_id=intent_id)
        return CodingRevokeResult(state, code, approval_request_id=intent_id)


def get_coding_gateway() -> CodingGateway:
    return CodingGateway(CodingGatewayConfig.from_env(os.environ))


def enforce_protected_issuance(
    lease: commands.ExecutionLease, binding: IntegrationBinding, spec: gw.KeySpec,
    *, validate_models: Callable[[], None],
) -> tuple[str, int] | None:
    """Check routing before authenticated model discovery and recheck the lease before generation."""
    gateway = get_coding_gateway()
    admission = lease.payload.get("protected_admission")
    if not gateway.config.require_protected_gateway and admission is None:
        validate_models()
        return None
    try:
        if (not isinstance(admission, dict) or lease.action != routes.CODING_KEY_CREATE_ACTION
                or lease.target != binding.id or lease.transient.get(routes.KEY_RECIPIENT) is not True):
            raise CodingGatewayError("protected_admission_required")
        harness, version = admission.get("harness"), admission.get("client_version")
        session_id, reserved_at = admission.get("session_id"), admission.get("reserved_at")
        if (not isinstance(harness, str) or not isinstance(version, str)
                or not isinstance(session_id, str) or not _SESSION_UUID4.fullmatch(session_id)
                or not isinstance(reserved_at, str) or not reserved_at):
            raise CodingGatewayError("protected_admission_required")
        current = gateway._integration(harness)
        if current != binding or binding.binding_version != admission.get("binding_version"):
            raise CodingGatewayError("binding_mismatch")
        if gateway.config.models.get(harness, ())[:1] != tuple(spec.models):
            raise CodingGatewayError("protected_qualification_mismatch")
        revision, observed_at = gateway._protected_check(binding, harness, spec.models[0], version, observe=True)
        if observed_at is None:
            raise CodingGatewayError("protected_observation_unavailable")
        validate_models()
        gateway._preapproved(binding.id)
        request = CodingIssueRequest(session_id, lease.requested_by, harness, version)
        _verify_session_reservation(gateway, binding, request, reserved_at, spec)
        if gateway._integration(harness) != binding:
            raise CodingGatewayError("binding_mismatch")
        commands.verify_executed(lease.intent_id, lease.revision, lease.lease_id)
        protected_routes.require_fresh(observed_at, gateway._clock())
        return session_id, revision
    except (CodingGatewayError, protected_routes.ProtectedRouteError, commands.CommandError) as exc:
        raise commands.DefinitiveFailure(exc.code, {"code": exc.code}, 503) from None


def _verify_session_reservation(
    gateway: CodingGateway, binding: IntegrationBinding, request: CodingIssueRequest, reserved_at: str, spec: gw.KeySpec,
) -> None:
    from services.govern_coding_service import CodingError, CodingService

    try:
        row = CodingService.from_env().session(request.session_id)
    except CodingError as exc:
        code = "protected_session_mismatch" if exc.status == 404 else "protected_session_unavailable"
        raise CodingGatewayError(code) from None
    except (BotoCoreError, ClientError, RoleAssumptionError):
        raise CodingGatewayError("protected_session_unavailable") from None
    saved = row.get("binding")
    if (row.get("session_id") != request.session_id or row.get("state") != "issuing" or row.get("issue_open") is not True
            or row.get("model_route") != "gateway"
            or (row.get("harness"), row.get("version")) != (request.harness, request.client_version)
            or not isinstance(row.get("owner"), str) or not same_principal(row["owner"], request.developer)
            or not isinstance(saved, dict)):
        raise CodingGatewayError("protected_session_mismatch")
    reserved = gateway._reservation(request, binding)
    if (gateway.config.spec(reserved.key_alias, [reserved.model]) != spec
            or CodingBinding.from_dict(saved) != replace(reserved, reserved_at=reserved_at)):
        raise CodingGatewayError("protected_session_mismatch")
