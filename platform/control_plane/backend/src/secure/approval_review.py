"""What an approver sees before voting on a deploy (review finding F5).

Built on the server from the payload the approval binds, so the text on screen and the
command that runs come from the same stored row. Three rules:

* Allowlist. Known request fields, the parameters and the approved platform facts are shown.
  Anything else in the payload is listed by NAME in `not_shown`; the payload itself is never
  returned.
* No credentials. A value that is secret by its name or by its content is withheld, even if
  it should never have been stored. References to secrets are shown, account numbers cut.
* Say what matters. Direct Bedrock access, cut values and rows that cannot run are warnings.

Only someone who could vote gets it (`visible_to`); the vote routes require ADMIN.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Iterator, List, Mapping, Optional

from core.rbac import Role
from secure import app_factory_gate, commands, deploy_inputs

logger = logging.getLogger(__name__)

ACTIONS = ("application:deploy", "application:delete")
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
#: Approved server facts, and the ones whose content has its own place in the review.
_PLATFORM_FACTS = ("foundation", "dependency_outputs", "references", "security_agent_application")
_PLACED = frozenset({"gateway", "model_access", "codecommit_commit", "platform"})
_ACCOUNT = re.compile(r"(?<!\d)\d{8}(\d{4})(?!\d)")
_WRITE_ONLY = "__write_only__"


def _text(value: Any) -> str:
    """One visible line: control and direction characters are written out, accounts cut."""
    raw = {True: "true", False: "false"}[value] if isinstance(value, bool) else str(value)
    shown = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in raw[:MAX_CHARS + 1])
    return _ACCOUNT.sub(r"********\1", shown)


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
                "branch": _text(request.get("codecommit_branch") or ""), "commit": _text(server.get("codecommit_commit") or "")}
    # The files are hashed into the approval's revision; a changed file needs a new approval.
    return {"kind": "platform-files"}


def _build(row: Mapping[str, Any]) -> Dict[str, Any]:
    payload = commands.payload_of(dict(row))
    if not isinstance(payload, dict):
        raise ValueError("payload is not an object")
    warnings: List[str] = []
    op = payload.get("op") if isinstance(payload.get("op"), str) else ""
    request, server = _mapping(payload.get("request")), _mapping(payload.get("server"))
    platform = _mapping(server.get("platform"))
    facts = {**server, **platform}

    if op not in _OPERATIONS:
        warnings.append("This operation is not known to this version of the platform. Do not approve it.")
    if op == "app_factory":
        warnings.append(f"{app_factory_gate.REASON} Approving this request runs nothing.")
    if op in _EXISTING_OPS:
        warnings.append("This uses the parameters stored on the deployment. Open the deployment to review them.")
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
        "operation": op if op in _OPERATIONS else "unknown", "title": _OPERATIONS.get(op, "Unknown operation"),
        "revision": str(row.get("command_revision") or ""),
        "source": _source(op, payload, request, server), "model_access": model_access,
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
    needed = required_role(row)
    if not isinstance(role, Role) or role < needed:
        out["review_requires_role"] = needed.name
        return out
    try:
        out["review"] = _build(row)
    except Exception as e:  # noqa: BLE001 - one bad row must not hide the queue, nor look normal
        logger.warning("approval review of %s could not be built: %s", row.get("request_id"), type(e).__name__)
        out["review"] = {"operation": "unknown", "title": "Unreadable request", "revision": str(row.get("command_revision") or ""),
                         "source": {"kind": "unknown"}, "model_access": {"mode": "not-recorded"}, "fields": [], "parameters": [],
                         "omitted": 0, "platform": [], "write_only_inputs": [], "not_shown": [],
                         "warnings": ["The stored request could not be read. Do not approve it."]}
    return out
