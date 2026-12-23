"""Versioned guardrail evaluation and gateway runtime binding (Secure T07).

Three things live here, each with a narrow contract:

* `evaluate_guardrail` runs ONE standalone Bedrock ApplyGuardrail call and normalizes the
  answer to allowed | blocked | anonymized | error. It is what the Playground shows. It is
  never evidence that gateway inference is protected (`path="standalone_apply_guardrail"`,
  `gateway_enforcement_proof=False`): that needs the gateway path itself
  (templates/llm-gateway/runtime/test_secure_guardrail_enforcement.py offline, a canary live).
* `plan_guardrail_binding` turns "bind guardrail G at numeric version N to integration I"
  into an approval intent (`guardrail:deploy`). Only a published numeric version that
  Bedrock reports READY can be bound; DRAFT is test-only. Scope is `global` only: gateway
  keys are actor-scoped today and there is no verified team/use-case source, so a team or key
  scope would be a client claim and is refused.
* `effective_binding` reads what the registry wants (desired) against what the gateway's own
  rendered config declares (runtime) and the rollout revision, and says which is true.
  Declared is not enforced: `enforcement` stays `unverified` until a canary proves it.

The executor writes only the registry (desired state). The gateway enforces the binding after
it is redeployed with the matching template parameters; until the config read back shows the
same guardrail, version and binding revision, the effective state is `pending`.

Audit: every evaluation and every binding command writes a strict durable event BEFORE the
call or write (secure.guardrail_audit). Details carry ids, counts and codes, never text.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field

from . import commands, guardrail_audit as audit
from .contracts import GuardrailBinding, IntegrationBinding

ACT_DEPLOY = "guardrail:deploy"
ACT_DELETE = "guardrail:delete"
GUARDRAIL_CLASS = "ck_secure_guardrails.CKSecureBedrockGuardrail"
NUMERIC = re.compile(r"^[1-9][0-9]{0,7}$")
GUARDRAIL_ID = re.compile(r"^[a-z0-9]{1,64}$")
#: The inference routes the gateway runtime hook scans. Every other route is refused there.
SUPPORTED_PATHS = ("/chat/completions", "/v1/chat/completions", "/v1/messages")

Outcome = Literal["allowed", "blocked", "anonymized", "error"]
Direction = Literal["INPUT", "OUTPUT"]


class GuardrailEvaluation(BaseModel):
    outcome: Outcome
    guardrail_id: str
    version: str
    direction: Direction
    is_test: bool
    binding_id: Optional[str] = None
    binding_revision: Optional[int] = None
    #: Present only for `anonymized`: what Bedrock would forward instead of the input.
    transformed_text: Optional[str] = None
    #: Which policy fired and how. Never the matched text.
    policies: List[Dict[str, Any]] = Field(default_factory=list)
    error_code: Optional[str] = None
    evaluated_at: datetime
    path: Literal["standalone_apply_guardrail"] = "standalone_apply_guardrail"
    gateway_enforcement_proof: Literal[False] = False
    audit: str = "recorded"


class GuardrailError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def detail(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message}


# --------------------------------------------------------------------------- normalization

_POLICY_LISTS = (
    ("topicPolicy", "topics", "name"),
    ("contentPolicy", "filters", "type"),
    ("wordPolicy", "customWords", None),
    ("wordPolicy", "managedWordLists", "type"),
    ("sensitiveInformationPolicy", "piiEntities", "type"),
    ("sensitiveInformationPolicy", "regexes", "name"),
    ("contextualGroundingPolicy", "filters", "type"),
)


def _policies(resp: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for a in resp.get("assessments") or []:
        for policy, key, label in _POLICY_LISTS:
            for item in (a.get(policy) or {}).get(key) or []:
                action = item.get("action")
                if action in ("BLOCKED", "ANONYMIZED"):
                    out.append({"policy": policy, "name": item.get(label) if label else "custom_word", "action": action})
    return out


def normalize(resp: Dict[str, Any]) -> Tuple[Outcome, List[Dict[str, Any]], Optional[str], Optional[str]]:
    """(outcome, policies, transformed_text, error_code) for one ApplyGuardrail response.

    An intervention is `blocked` only when some policy BLOCKED, `anonymized` when every firing
    policy ANONYMIZED. An intervention with neither, or a 200 carrying an exception marker, is
    an `error`: it is not quietly reported as allowed, nor inflated into a block."""
    if "Exception" in str((resp.get("Output") or {}).get("__type", "")):
        return "error", [], None, "guardrail_exception_in_response"
    action = resp.get("action")
    if action == "NONE":
        return "allowed", [], None, None
    if action != "GUARDRAIL_INTERVENED":
        return "error", [], None, "unknown_action"
    policies = _policies(resp)
    if any(p["action"] == "BLOCKED" for p in policies):
        return "blocked", policies, None, None
    if policies:
        text = "".join(o.get("text") or "" for o in resp.get("outputs") or [] if isinstance(o, dict))
        return "anonymized", policies, text, None
    return "error", [], None, "unclassified_intervention"


# --------------------------------------------------------------------------- evaluation


def check_version(version: str, *, is_test: bool) -> str:
    if version == "DRAFT":
        if not is_test:
            raise GuardrailError(400, "draft_is_test_only", "DRAFT can only be evaluated as test traffic (is_test=true)")
        return version
    if not NUMERIC.match(version or ""):
        raise GuardrailError(400, "invalid_version", "version must be a published numeric version, or DRAFT for a test")
    return version


def _binding_for(binding: IntegrationBinding, guardrail_id: str) -> Optional[GuardrailBinding]:
    return next((g for g in binding.guardrail_bindings if g.scope == "global" and g.guardrail_id == guardrail_id), None)


def evaluate_guardrail(
    actor: Any, binding_id: Optional[str], guardrail_id: str, version: str, direction: str, text: str, is_test: bool,
    *, runtime: Any, get_binding: Optional[Callable[[str], IntegrationBinding]] = None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> GuardrailEvaluation:
    """One standalone ApplyGuardrail call, strictly audited before it is sent.

    `binding_id` (an integration id) evaluates the version that integration has bound: a
    different `version` is refused, not silently replaced."""
    if direction not in ("INPUT", "OUTPUT"):
        raise GuardrailError(400, "invalid_direction", "direction must be INPUT or OUTPUT")
    if not GUARDRAIL_ID.match(guardrail_id or ""):
        raise GuardrailError(400, "invalid_guardrail_id", "guardrail_id must be a Bedrock guardrail id")
    if not text or len(text) > 20000:
        raise GuardrailError(400, "invalid_text", "text must be 1-20000 characters")
    check_version(version, is_test=is_test)
    revision = None
    if binding_id:
        if get_binding is None:
            raise GuardrailError(503, "registry_not_configured", "the integration registry is not available")
        bound = _binding_for(get_binding(binding_id), guardrail_id)
        if bound is None:
            raise GuardrailError(409, "guardrail_not_bound", "this guardrail is not bound to that integration")
        if version != str(bound.numeric_version):
            raise GuardrailError(409, "version_not_bound",
                                 f"that integration binds version {bound.numeric_version}, not {version}")
        revision = bound.revision

    principal = getattr(actor, "principal", None) or "unknown"
    target = f"{guardrail_id}:{version}"
    run_id = f"greval-{commands.revision_of({'t': now().isoformat(), 'p': principal, 'g': target})[:16]}"
    details = {"direction": direction, "chars": len(text), "binding_id": binding_id or "", "binding_revision": revision}
    try:
        audit.record(audit.REQUESTED, actor=principal, intent_id=run_id, action="guardrail:invoke", target=target,
                     is_test=is_test, details=details)
    except audit.AuditUnavailable as exc:
        raise GuardrailError(503, "audit_unavailable", f"the evaluation could not be audited ({exc.code}); nothing was sent") from None

    try:
        resp = runtime.apply_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=version, source=direction,
                                       content=[{"text": {"text": text}}])
        outcome, policies, transformed, code = normalize(resp)
    except Exception as exc:  # noqa: BLE001 - a failed call is an `error` result, never allowed
        err = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code") or type(exc).__name__
        outcome, policies, transformed, code = "error", [], None, str(err)[:80]

    event = audit.FAILED if outcome == "error" else audit.SUCCEEDED
    try:
        audit.record(event, actor=principal, intent_id=run_id, action="guardrail:invoke", target=target, is_test=is_test,
                     details={**details, "outcome": outcome, "code": code or ""})
        audited = "recorded"
    except audit.AuditUnavailable:
        audited = "incomplete"
    return GuardrailEvaluation(outcome=outcome, guardrail_id=guardrail_id, version=version, direction=direction,
                               is_test=is_test, binding_id=binding_id, binding_revision=revision,
                               transformed_text=transformed, policies=policies, error_code=code,
                               evaluated_at=now(), audit=audited)


# --------------------------------------------------------------------------- binding plan


def published_ready(bedrock: Any, guardrail_id: str, numeric_version: int) -> None:
    """Raise GuardrailError unless Bedrock reports this exact published version READY."""
    try:
        got = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=str(numeric_version))
    except Exception as exc:  # noqa: BLE001
        code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code") or type(exc).__name__
        if code == "ResourceNotFoundException":
            raise GuardrailError(404, "version_not_found", f"guardrail {guardrail_id} has no version {numeric_version}") from None
        raise GuardrailError(503, "bedrock_unavailable", f"the guardrail version could not be read ({code})") from None
    if str(got.get("version")) != str(numeric_version) or got.get("status") != "READY":
        raise GuardrailError(409, "version_not_ready", f"version {numeric_version} is not READY ({got.get('status')})")


def binding_revision(integration_id: str, binding_version: int, guardrail_id: str, numeric_version: int, mode: str,
                     target_revision: int) -> str:
    return commands.revision_of({"op": "bind", "integration_id": integration_id, "binding_version": binding_version,
                                 "guardrail_id": guardrail_id, "numeric_version": numeric_version, "mode": mode,
                                 "target_revision": target_revision})


def plan_guardrail_binding(
    actor: Any, integration_id: str, scope: str, numeric_version: int, mode: str, *,
    guardrail_id: str, idempotency_key: str, binding: IntegrationBinding, bedrock: Any,
) -> Tuple["commands.CommandIntent", Dict[str, Any]]:
    """Server-derived binding intent. Returns (intent, payload); the caller audits `requested`.

    The new binding's revision is one past every revision this integration has used, so a
    rollback to an older version is a NEW revision (new cache partition), never a reuse."""
    if scope != "global":
        raise GuardrailError(422, f"{scope}_scope_unavailable" if scope in ("team", "key") else "invalid_scope",
                             "only global bindings are supported: gateway keys are actor-scoped and no verified "
                             "team or use-case source exists, so a team or key scope would be a client claim")
    if mode not in ("enforce", "observe"):
        raise GuardrailError(400, "invalid_mode", "mode must be enforce or observe")
    if isinstance(numeric_version, bool) or not isinstance(numeric_version, int) or numeric_version < 1:
        raise GuardrailError(400, "invalid_version", "numeric_version must be a published version number (DRAFT is never bound)")
    if not GUARDRAIL_ID.match(guardrail_id or ""):
        raise GuardrailError(400, "invalid_guardrail_id", "guardrail_id must be a Bedrock guardrail id")
    if binding.id != integration_id:
        raise GuardrailError(409, "binding_mismatch", "the loaded integration is not the requested one")
    published_ready(bedrock, guardrail_id, numeric_version)
    target_revision = max([g.revision for g in binding.guardrail_bindings] + [0]) + 1
    new = GuardrailBinding(scope="global", scope_id="*", guardrail_id=guardrail_id, numeric_version=numeric_version,
                           mode=mode, input_enabled=True, output_enabled=True, revision=target_revision)
    payload = {"op": "bind", "integration_id": integration_id, "expected_version": binding.binding_version,
               "binding": new.model_dump()}
    revision = binding_revision(integration_id, binding.binding_version, guardrail_id, numeric_version, mode, target_revision)
    intent = commands.prepare_command(actor, ACT_DEPLOY, integration_id, revision, idempotency_key, payload=payload,
                                      label=f"bind {guardrail_id} v{numeric_version} ({mode}) to {binding.gateway_id}",
                                      justification=f"runtime guardrail binding, revision {target_revision}")
    return intent, payload


def template_parameters(b: GuardrailBinding) -> Dict[str, Any]:
    """The llm-gateway template parameters that make the gateway enforce `b`."""
    return {"attach_guardrail_id": b.guardrail_id, "attach_guardrail_version": str(b.numeric_version),
            "guardrail_binding_revision": b.revision, "guardrail_mode": b.mode, "require_mandatory_guardrail": True}


# --------------------------------------------------------------------------- effective binding


def runtime_guardrail(config: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """The mandatory guardrail the gateway config declares, and what is wrong with it.

    Mirrors the checks of the gateway's own startup validator for the fields this view needs."""
    entries = [g for g in (config.get("guardrails") or []) if isinstance(g, dict)]
    mandatory = [g for g in entries if (g.get("litellm_params") or {}).get("guardrail") == GUARDRAIL_CLASS]
    ls = config.get("litellm_settings") if isinstance(config.get("litellm_settings"), dict) else {}
    issues = []
    if "guardrails" in ls:
        issues.append("legacy_litellm_settings_guardrails")
    if len(mandatory) != 1:
        return None, issues + ["mandatory_guardrail_missing" if not mandatory else "mandatory_guardrail_ambiguous"]
    p = mandatory[0].get("litellm_params") or {}
    if p.get("default_on") is not True:
        issues.append("mandatory_guardrail_not_default_on")
    if not (isinstance(p.get("guardrailVersion"), str) and NUMERIC.match(p["guardrailVersion"])):
        issues.append("mandatory_guardrail_version_not_numeric")
    if sorted(p.get("mode") or []) != ["post_call", "pre_call"]:
        issues.append("mandatory_guardrail_mode_invalid")
    if len(entries) != 1:
        issues.append("unexpected_extra_guardrails")
    if ls.get("allow_dynamic_callback_disabling") is not False:
        issues.append("dynamic_callback_disabling_allowed")
    return {"guardrail_id": p.get("guardrailIdentifier"), "version": str(p.get("guardrailVersion")),
            "revision": p.get("ck_binding_revision"), "mode": p.get("ck_mode")}, issues


def effective_binding(binding: IntegrationBinding, config: Dict[str, Any], config_version: Optional[int]) -> Dict[str, Any]:
    desired = next((g for g in binding.guardrail_bindings if g.scope == "global"), None)
    runtime, issues = runtime_guardrail(config)
    observed = binding.observed_revision
    rollout = "unknown" if config_version is None or observed is None else ("in_sync" if config_version == observed else "pending")
    matches = bool(desired and runtime and runtime["guardrail_id"] == desired.guardrail_id
                   and runtime["version"] == str(desired.numeric_version) and runtime["revision"] == desired.revision
                   and runtime["mode"] == desired.mode)
    if desired is None:
        state = "unbound" if runtime is None else "unmanaged"  # a guardrail the registry did not ask for
    elif issues:
        state = "invalid"
    elif not matches:
        state = "pending"  # registry changed, gateway not yet redeployed with it
    else:
        state = "configured" if rollout == "in_sync" else "rollout_pending"
    return {
        "state": state,
        "desired": desired.model_dump() if desired else None,
        "runtime": runtime,
        "runtime_issues": issues,
        "config_parameter_version": config_version,
        "observed_revision": observed,
        "rollout_state": rollout,
        "mode": desired.mode if desired else None,
        # observe records would_block and does not enforce: never reported as enforced
        "enforcement": "not_enforced" if (desired and desired.mode == "observe") else "unverified",
        "supported_paths": list(SUPPORTED_PATHS) if runtime else [],
        "streaming": "buffered_full_scan" if runtime else "not_applicable",
        "template_parameters": template_parameters(desired) if desired else None,
    }


# --------------------------------------------------------------------------- executor


def _registry():
    from . import registry_gate

    return registry_gate.registry_provider()


def _bedrock(region: str):
    from core import aws_clients

    return aws_clients.client("bedrock", region)


#: Replaceable in tests.
registry_provider: Callable[[], Any] = _registry
bedrock_provider: Callable[[str], Any] = _bedrock


def _revision_deploy(payload: Dict[str, Any]) -> str:
    b = GuardrailBinding(**payload["binding"])
    current = registry_provider().get_binding(payload["integration_id"])
    published_ready(bedrock_provider(current.region), b.guardrail_id, b.numeric_version)
    return binding_revision(current.id, current.binding_version, b.guardrail_id, b.numeric_version, b.mode, b.revision)


def _execute_deploy(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    from . import guardrail_gate
    from .registry import StaleTarget, StoreError, WriteOutcomeUnknown, RegistryError

    p = lease.payload
    b = GuardrailBinding(**p["binding"])

    def work() -> Dict[str, Any]:
        try:
            updated = registry_provider().set_guardrail_bindings(p["integration_id"], [b], expected_version=int(p["expected_version"]))
        except StaleTarget:
            raise commands.DefinitiveFailure("requires_new_approval", {"code": "requires_new_approval", "written": ""}, 409) from None
        except WriteOutcomeUnknown as exc:
            raise guardrail_gate.GuardrailCommandUnknown("write_outcome_unknown", {"cause": exc.cause_code}) from None
        except (StoreError, RegistryError) as exc:
            if isinstance(exc, StoreError) and exc.ambiguous_write:
                raise guardrail_gate.GuardrailCommandUnknown("write_outcome_unknown", {"cause": exc.code}) from None
            raise commands.DefinitiveFailure(exc.code, {"code": exc.code, "written": ""}, 503) from None
        return {"code": "desired_binding_recorded", "integration_id": updated.id, "binding_version": updated.binding_version,
                "guardrail_id": b.guardrail_id, "numeric_version": b.numeric_version, "binding_revision": b.revision,
                "mode": b.mode, "rollout": "pending_redeploy"}

    return guardrail_gate.run(lease, is_test=False, details={"op": "bind", "integration_id": p["integration_id"],
                                                             "guardrail_id": b.guardrail_id,
                                                             "numeric_version": b.numeric_version, "binding_revision": b.revision},
                              work=work)


commands.register_executor(ACT_DEPLOY, _execute_deploy, _revision_deploy)


# --------------------------------------------------------------------------- legacy delete gate


def _service():
    from api.routes import guardrails as route

    return route.get_service()


#: Replaceable in tests.
service_provider: Callable[[], Any] = _service


def bound_integrations(guardrail_id: str) -> List[str]:
    """Integrations that bind `guardrail_id`. Raises GuardrailError(503) when the registry
    cannot be read completely: an unknown answer never counts as "not bound"."""
    from .registry import RegistryError, StoreError

    try:
        return registry_provider().guardrail_bound_anywhere(guardrail_id)
    except (StoreError, RegistryError) as exc:
        raise GuardrailError(503, "registry_unavailable",
                             f"whether this guardrail is bound to a gateway could not be checked ({exc.code})") from None


def delete_revision(template_id: str, guardrail_id: Optional[str], status: str) -> str:
    return commands.revision_of({"op": "delete", "template_id": template_id, "guardrail_id": guardrail_id, "status": status})


def _revision_delete(payload: Dict[str, Any]) -> str:
    t = service_provider().get_template(payload["template_id"])
    if t is None:
        raise commands.NotFound("guardrail template not found")
    return delete_revision(t.template_id, t.guardrail_id, str(getattr(t.status, "value", t.status)))


def _execute_delete(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    from . import guardrail_gate

    p = lease.payload

    def work() -> Dict[str, Any]:
        if p.get("guardrail_id"):
            try:
                bound = bound_integrations(p["guardrail_id"])
            except GuardrailError as e:
                raise commands.DefinitiveFailure(e.code, {"code": e.code, "written": ""}, 503) from None
            if bound:  # bound after approval: deleting it would silently unprotect those gateways
                raise commands.DefinitiveFailure("guardrail_bound", {"code": "guardrail_bound", "written": "",
                                                                     "integrations": ",".join(bound)}, 409)
        t = service_provider().delete_template(p["template_id"])
        status = str(getattr(getattr(t, "status", None), "value", getattr(t, "status", "")))
        if t is None:
            raise commands.DefinitiveFailure("not_found", {"code": "not_found", "written": ""}, 404)
        if status != "deleted":  # a failed Bedrock delete may or may not have removed the resource
            raise guardrail_gate.GuardrailCommandUnknown("delete_outcome_unknown", {"status": status})
        return {"code": "deleted", "template_id": p["template_id"], "status": status}

    return guardrail_gate.run(lease, is_test=False, details={"op": "delete", "template_id": p["template_id"]}, work=work)


commands.register_executor(ACT_DELETE, _execute_delete, _revision_delete)
