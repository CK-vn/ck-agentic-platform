"""What an approver sees before voting on a deploy, a destroy or a guardrail change (F5, N7).

Built on the server from the payload the approval binds, so the text on screen and the
command that runs come from the same stored row. Three rules:

* Allowlist. Known request fields, the parameters and the approved platform facts are shown.
  Anything else in the payload is listed by NAME in `not_shown`; the payload itself is never
  returned.
* No credentials. A value that is secret by its name or by its content is withheld, even if
  it should never have been stored. References to secrets are shown, account numbers cut.
* Say what matters. Direct Bedrock access, lost data, cut values and rows that cannot run are
  warnings.

Only someone who could vote gets it (`visible_to`); the vote routes require ADMIN.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Iterator, List, Mapping, Optional

from core.rbac import Role
from secure import app_factory_gate, commands, deploy_inputs, protected_routes, registry_gate

logger = logging.getLogger(__name__)

_GUARDRAIL = "guardrail:deploy"
ACTIONS = ("application:deploy", "application:delete", _GUARDRAIL, registry_gate.ACTION_QUALIFY)
MAX_ITEMS, MAX_CHARS = 200, 500

_FOUNDRY_OPS = ("foundry", "foundry_git")
_EXISTING_OPS = ("redeploy", "destroy")
_OPERATIONS = {
    "create": "Deploy a template", "foundry": "Deploy a Foundry use case",
    "foundry_git": "Deploy a Foundry use case from Git", "llm_gateway": "Deploy an LLM gateway",
    "frontier": "Deploy a Frontier Agent", "app_factory": "Generate and deploy an App Factory application",
    "redeploy": "Redeploy an existing deployment", "destroy": "Destroy an existing deployment",
}
_FIELDS = frozenset({
    "deployment_name", "template_id", "use_case_name", "agent_id", "framework", "framework_id", "deployment_pattern",
    "iac_type", "aws_region", "target_account_id", "target_role_arn", "scope_use_case_id", "guardrail_id",
    "guardrail_version", "codecommit_repo", "codecommit_branch", "submission_id", "project_name", "environment",
    "litellm_version", "enabled_models", "attach_guardrail_id", "attach_guardrail_version", "langfuse_host",
    "existing_vpc_id", "cognito_user_pool_id", "master_key", "master_key_secret_arn",
})
_GUARDRAIL_OPERATIONS = {"bind": "Record the guardrail a gateway must use",
                         "rollout": "Redeploy a gateway with its guardrail"}
#: What a destroy does to data, by `services.teardown.method`.
_DATA_LOSS = {
    "foundry-stages": "This deletes the deployment's cloud resources and the data in them. Its S3 buckets are emptied "
                      "first, with every version of every object, and its container images are deleted. It cannot be undone.",
    "destroy-script": "This runs the template's destroy.sh, which deletes the deployment's cloud resources and can delete "
                      "the data in them, with every version of every S3 object. It cannot be undone.",
    "terraform": "This deletes every resource in the deployment's Terraform state and the data in them. S3 buckets the "
                 "template allows to be deleted go with every version of every object. It cannot be undone.",
}
#: Approved server facts, and the ones whose content has its own place in the review.
_PLATFORM_FACTS = ("foundation", "dependency_outputs", "references", "security_agent_application")
_PLACED = frozenset({"gateway", "model_access", "codecommit_commit", "platform", "gateway_image", "existing", "teardown"})
_HASH = re.compile(r"(?:sha256:[0-9a-f]{64}|[0-9a-f]{40})")
_ACCOUNT = re.compile(r"(?<!\d)\d{8}(\d{4})(?!\d)")
_WRITE_ONLY = "__write_only__"


#: Every key a review has.
_EMPTY = {"operation": "unknown", "title": "Unreadable request", "revision": "", "source": {"kind": "unknown"},
          "model_access": {"mode": "not-recorded"}, "target": [], "gateway_image": {}, "fields": [], "parameters": [],
          "omitted": 0, "platform": [], "write_only_inputs": [], "not_shown": [], "warnings": []}


def _text(value: Any) -> str:
    """One visible line: control and direction characters are written out, accounts cut."""
    raw = {True: "true", False: "false"}[value] if isinstance(value, bool) else str(value)
    shown = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in raw[:MAX_CHARS + 1])
    return _ACCOUNT.sub(r"********\1", shown)


def _hash(value: Any) -> str:
    """An image digest or commit, whole: `_text` could take digits inside it for an account."""
    return value if isinstance(value, str) and _HASH.fullmatch(value) else _text(value or "")


def _items(path: str, key: str, value: Any) -> Iterator[Dict[str, Any]]:
    """`value` as flat {name, value} rows; a withheld row has a reason and no value."""
    name = deploy_inputs.label(path)
    if value == _WRITE_ONLY:
        yield {"name": name, "withheld": "write-only"}
    elif deploy_inputs.names_a_secret(key, value):
        yield {"name": name, "value": _text(value)}
    elif deploy_inputs.looks_secret(key, "x"):
        yield {"name": name, "withheld": "sensitive"}
    elif isinstance(value, Mapping) and value:
        for k, v in value.items():
            yield from _items(f"{path}.{k}", str(k), v)
    elif isinstance(value, (list, tuple)) and value:
        for i, v in enumerate(value):
            yield from _items(f"{path}[{i}]", key, v)
    elif deploy_inputs.looks_secret(key, value):
        yield {"name": name, "withheld": "sensitive"}
    else:
        text = _text(value)
        yield {"name": name, "value": text[:MAX_CHARS], **({"truncated": True} if len(text) > MAX_CHARS else {})}


def _rows(values: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [row for k in sorted(values, key=str) for row in _items(str(k), str(k), values[k])]


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _model_access(op: str, platform: Mapping[str, Any], warnings: List[str]) -> Dict[str, Any]:
    if op not in _FOUNDRY_OPS:
        return {"mode": "template-defined" if op in ("create", "redeploy", "frontier") else "not-applicable"}
    mode, gateway = platform.get("model_access"), platform.get("gateway")
    if mode == "llm-gateway" and isinstance(gateway, Mapping):
        (endpoint,) = _items("endpoint", "endpoint", str(gateway.get("endpoint") or ""))
        return {"mode": mode, "gateway_deployment_id": _text(gateway.get("deployment_id") or ""),
                "endpoint": endpoint.get("value", "withheld")}
    if mode == "direct-bedrock" and gateway is None:
        warnings.append("This agent will call Bedrock directly. No LLM gateway exists, so the gateway's guardrails, "
                        "budget and audit log do not apply to it.")
        return {"mode": mode}
    warnings.append("This request does not record where model calls go. It cannot run; a new request is needed.")
    return {"mode": "not-recorded"}


def _source(op: str, payload: Mapping[str, Any], request: Mapping[str, Any], server: Mapping[str, Any]) -> Dict[str, Any]:
    if op in _EXISTING_OPS:
        return {"kind": "existing-deployment", "deployment_id": _text(payload.get("deployment_id") or "")}
    if op == "foundry_git":
        return {"kind": "git-commit", "repository": _text(request.get("codecommit_repo") or ""),
                "branch": _text(request.get("codecommit_branch") or ""), "commit": _hash(server.get("codecommit_commit"))}
    # The files are hashed into the approval's revision; a changed file needs a new approval.
    return {"kind": "platform-files"}


def _image(repository: Any, digest: Any, source_tag: Any, warnings: List[str]) -> Dict[str, str]:
    if not (isinstance(digest, str) and digest.startswith("sha256:") and _HASH.fullmatch(digest) and repository):
        warnings.append("This request does not record which gateway image runs. It cannot run; a new request is needed.")
        return {}
    return {"repository": _text(repository), "digest": digest, "source_tag": _text(source_tag or "")}


def _build_guardrail(row: Mapping[str, Any], payload: Mapping[str, Any]) -> Dict[str, Any]:
    """A guardrail binding, or the gateway redeploy that applies it."""
    warnings: List[str] = []
    op = payload.get("op") if payload.get("op") in _GUARDRAIL_OPERATIONS else ""
    binding, deployment_id = _mapping(payload.get("binding")), _text(payload.get("deployment_id") or "")
    known = {"op", "integration_id", "expected_version", "binding", "deployment_id"}
    image: Dict[str, str] = {}
    if op == "rollout":
        known |= {"image_repository", "image_tag", "image_digest"}
        image = _image(payload.get("image_repository"), payload.get("image_digest"), payload.get("image_tag"), warnings)
        warnings.append("This redeploys the gateway. Every agent that uses it is affected, and it keeps the other parameters "
                        "stored on the deployment: open the deployment to review them.")
    elif op == "bind":
        warnings.append("This only records the guardrail. The gateway enforces it after a separate, approved rollout.")
    else:
        warnings.append("This operation is not known to this version of the platform. Do not approve it.")
    if binding.get("mode") == "observe":
        warnings.append("In observe mode the guardrail reports what it finds and blocks nothing.")
    names = ("guardrail_id", "numeric_version", "mode", "scope", "input_enabled", "output_enabled", "revision")
    return {
        **_EMPTY, "operation": f"guardrail_{op}" if op else "unknown", "title": _GUARDRAIL_OPERATIONS.get(op, "Unknown operation"),
        "revision": str(row.get("command_revision") or ""),
        "source": {"kind": "existing-deployment", "deployment_id": deployment_id} if deployment_id else {"kind": "platform-registry"},
        "model_access": {"mode": "not-applicable"}, "gateway_image": image,
        "fields": _rows({"integration_id": payload.get("integration_id") or "", **{n: binding[n] for n in names if n in binding}}),
        "not_shown": sorted(deploy_inputs.label(str(n)) for n in (set(payload) - known) | (set(binding) - set(names) - {"scope_id"})),
        "warnings": warnings,
    }


def _build(row: Mapping[str, Any]) -> Dict[str, Any]:
    payload = commands.payload_of(dict(row))
    if not isinstance(payload, dict):
        raise ValueError("payload is not an object")
    if row.get("command_action") == _GUARDRAIL:
        return _build_guardrail(row, payload)
    if row.get("command_action") == registry_gate.ACTION_QUALIFY:
        qualification = protected_routes.Qualification.model_validate(payload.get("qualification"))
        fields = qualification.model_dump(mode="json", exclude={"image_digest", "config_sha256"})
        return {
            **_EMPTY, "operation": "qualify_protected_route", "title": "Verify a protected coding route",
            "revision": str(row.get("command_revision") or ""), "source": {"kind": "platform-registry"},
            "model_access": {"mode": "not-applicable"},
            "fields": _rows({**fields, "expected_binding_version": payload["expected_version"]})
            + [{"name": "image_digest", "value": qualification.image_digest},
               {"name": "config_sha256", "value": qualification.config_sha256}],
        }
    warnings: List[str] = []
    op = payload.get("op") if isinstance(payload.get("op"), str) else ""
    request, server = _mapping(payload.get("request")), _mapping(payload.get("server"))
    platform = _mapping(server.get("platform"))
    facts = {**server, **platform}

    if op not in _OPERATIONS:
        warnings.append("This operation is not known to this version of the platform. Do not approve it.")
    if op == "app_factory":
        warnings.append(f"{app_factory_gate.REASON} Approving this request runs nothing.")
    existing = _mapping(server.get("existing"))
    if op in _EXISTING_OPS and not existing:
        warnings.append("This request does not record what it acts on. It cannot run; a new request is needed.")
    if op == "destroy" and existing:
        warnings.append(_DATA_LOSS.get(str(server.get("teardown")), "How this is torn down is not recorded. Do not approve it."))
    if op == "redeploy":
        warnings.append("This uses the parameters stored on the deployment. Open the deployment to review them.")
    image = _mapping(server.get("gateway_image"))
    deploys_gateway = op == "llm_gateway" or (
        op in ("create", "redeploy") and "llm-gateway" in (request.get("template_id"), existing.get("template_id")))
    gateway_image = _image(image.get("repository"), image.get("digest"), image.get("source_tag"), warnings) if deploys_gateway else {}
    model_access = _model_access(op, platform, warnings)

    fields = _rows({k: v for k, v in request.items() if k in _FIELDS and v not in (None, "")})
    parameters = _rows(_mapping(request.get("parameters")))
    context = [r for k in _PLATFORM_FACTS for r in (
        _rows(facts[k]) if isinstance(facts.get(k), Mapping) else _rows({k: facts[k]}) if facts.get(k) else [])]
    omitted = sum(max(0, len(rows) - MAX_ITEMS) for rows in (fields, parameters, context))
    if omitted:
        warnings.append(f"{omitted} values are not shown because there are too many.")
    if any(r.get("truncated") for r in fields + parameters + context):
        warnings.append("Some long values are cut; the end of them is not shown.")
    not_shown = (set(request) - _FIELDS - {"parameters"}) | (
        set(payload) - {"op", "request", "server", "write_only_fields", "deployment_id"}) | (
        set(facts) - set(_PLATFORM_FACTS) - _PLACED)
    names = payload.get("write_only_fields")
    return {
        **_EMPTY, "operation": op if op in _OPERATIONS else "unknown", "title": _OPERATIONS.get(op, "Unknown operation"),
        "revision": str(row.get("command_revision") or ""),
        "source": _source(op, payload, request, server), "model_access": model_access,
        "target": _rows(existing), "gateway_image": gateway_image,
        "fields": fields[:MAX_ITEMS], "parameters": parameters[:MAX_ITEMS], "omitted": omitted,
        "platform": context[:MAX_ITEMS],
        "write_only_inputs": [deploy_inputs.label(str(n)) for n in names] if isinstance(names, list) else [],
        "not_shown": sorted(deploy_inputs.label(str(n)) for n in not_shown),
        "warnings": warnings,
    }


def required_role(row: Mapping[str, Any]) -> Role:
    """Who may vote: the row's role, and never less than the vote routes ask for."""
    try:
        return max(Role.ADMIN, Role[str(row.get("required_role") or "ADMIN").upper()])
    except KeyError:
        return Role.ADMIN


def row_for(row: Dict[str, Any], role: Optional[Role]) -> Dict[str, Any]:
    """`commands.public_row` plus, for a deploy, its review or the role that may read it."""
    out = commands.public_row(row)
    if row.get("command_action") not in ACTIONS or not row.get("command_payload"):
        return out
    needed = Role.ADMIN if row.get("command_action") == registry_gate.ACTION_QUALIFY else required_role(row)
    if not isinstance(role, Role) or role < needed:
        out["review_requires_role"] = needed.name
        return out
    try:
        out["review"] = _build(row)
    except Exception as e:  # noqa: BLE001 - one bad row must not hide the queue, nor look normal
        logger.warning("approval review of %s could not be built: %s", row.get("request_id"), type(e).__name__)
        out["review"] = {**_EMPTY, "revision": str(row.get("command_revision") or ""),
                         "warnings": ["The stored request could not be read. Do not approve it."]}
    return out
