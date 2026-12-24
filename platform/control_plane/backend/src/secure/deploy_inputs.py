"""Server-owned input contract for the alternative deploy operations (LLM Gateway, Foundry,
Foundry-from-git, App Factory, Frontier Agents).

Those routes accept free-form `parameters`, and their template ids are dynamic
(`foundry-<use case>`, `frontier-agents-<agent>`), so nothing downstream knows which of
their fields is a secret. This module does, per operation:

* RAW inputs the backend externalizes to Secrets Manager at execution. Only the LLM
  Gateway has one. No Foundry or Frontier IaC takes a secret, so they declare none.
* REFERENCES that name a secret the platform created. They are not secret: they stay in
  the approved request, and must pass `foundry_references` (or, for the gateway,
  `secrets.verify_reference_scope`).
* Any other field that looks like a secret, by name or by value, at any depth, is refused
  before the first write, including the approval row.

Messages carry field names, never values.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Collection, Dict, FrozenSet, Iterator, Mapping, Optional

from core import aws_clients
from secure.secrets import SecretInputError, _partition_for

LANGFUSE_REF = "LANGFUSE_SECRET_NAME"
GATEWAY_KEY_REF = "LLM_GATEWAY_API_KEY_SECRET_ARN"


@dataclass(frozen=True)
class OpInputs:
    raw: FrozenSet[str] = frozenset()
    references: FrozenSet[str] = frozenset()


_FOUNDRY = OpInputs(references=frozenset({f"parameters.{LANGFUSE_REF}", f"parameters.{GATEWAY_KEY_REF}"}))
#: payload["op"] -> its secret inputs, as dotted request fields. An op missing here cannot
#: be submitted at all (`check` refuses it), so a new route must declare itself.
SCHEMAS: Dict[str, OpInputs] = {
    "llm_gateway": OpInputs(raw=frozenset({"master_key"}), references=frozenset({"master_key_secret_arn"})),
    "foundry": _FOUNDRY,
    "foundry_git": _FOUNDRY,
    "app_factory": OpInputs(),
    "frontier": OpInputs(),
}

#: Templates that exist only as an id prefix: no catalog entry, no secret contract.
_DYNAMIC_TEMPLATE = re.compile(r"^(?:foundry|frontier-agents|app-factory)-")

# Matched against the name with every separator removed: apiToken, API-KEY and api.key are one name.
_SENSITIVE_NAME = re.compile(
    r"secret|passw|passphrase|pwd|masterkey|apikey|accesskey|privatekey|signingkey|encryptionkey|"
    r"token|credential|salt|authorization|bearer|cookie|connectionstring"
)
_SECRET_VALUE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bsk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{12,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."
    r"|://[^/\s:@]+:[^/\s@]+@"
)
_PRINTABLE_FIELD = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,120}$")
_NAME_GRAMMAR = re.compile(r"^[A-Za-z0-9/_+=.@-]{1,512}$")
_ARN_GRAMMAR = re.compile(r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[A-Za-z0-9/_+=.@-]+$")
#: Platform outputs that name a secret (`foundation-stack` publishes this one).
_REFERENCE_OUTPUTS = frozenset({"langfuse_secret_name"})


def _label(path: str) -> str:
    return path if _PRINTABLE_FIELD.match(path) and not _SECRET_VALUE.search(path) else "<name withheld>"


def _secret_fields(value: Any, path: str, declared: Collection[str]) -> Iterator[str]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = f"{path}.{key}" if path else str(key)
            if name in declared:
                continue
            if _SECRET_VALUE.search(str(key)):
                yield name
            elif child not in (None, "") and _SENSITIVE_NAME.search(re.sub(r"[^a-z0-9]", "", str(key).lower())):
                yield name
            else:
                yield from _secret_fields(child, name, declared)
    elif isinstance(value, (list, tuple)):
        for i, child in enumerate(value):
            yield from _secret_fields(child, f"{path}[{i}]", declared)
    elif isinstance(value, str):
        if _SECRET_VALUE.search(value):
            yield path
        elif value.lstrip()[:1] in ("{", "["):
            try:
                nested = json.loads(value)
            except (ValueError, RecursionError):
                return
            yield from _secret_fields(nested, path, declared)


def _refuse(fields: Iterator[str], what: str) -> None:
    names = sorted({_label(f) for f in fields})
    if names:
        raise SecretInputError(f"{what}: {', '.join(names)}")


def check(op: str, request: Mapping[str, Any], *, declared_parameters: Optional[Collection[str]] = None) -> None:
    """Refuse a request this op has no contract for. Pure: makes no AWS call.

    `declared_parameters`: when the op's catalog lists its parameters, any other name is
    refused too."""
    schema = SCHEMAS.get(op)
    if schema is None:
        raise SecretInputError("this deploy operation declares no input contract")
    _refuse(_secret_fields(request, "", schema.raw | schema.references),
            "this deployment has no secure input for these secret-looking fields")
    if declared_parameters is not None:
        _refuse(iter(set(request.get("parameters") or {}) - set(declared_parameters)), "unknown parameters")


def approved_request(op: str, payload: Mapping[str, Any], *,
                     declared_parameters: Optional[Collection[str]] = None) -> Dict[str, Any]:
    """The stored request of an op without raw inputs, re-checked against the contract.

    A row written before this contract may list write-only fields; it is not runnable."""
    if payload.get("write_only_fields"):
        raise SecretInputError("this approval predates the input contract; request a new approval")
    request = dict(payload["request"])
    check(op, request, declared_parameters=declared_parameters)
    return request


def refuse_raw_parameters(template_id: str, parameters: Mapping[str, Any]) -> None:
    """Last check inside `DeploymentService`, over the parameters about to be persisted."""
    if not _DYNAMIC_TEMPLATE.match(template_id or ""):
        return
    references = {LANGFUSE_REF: _NAME_GRAMMAR, GATEWAY_KEY_REF: _ARN_GRAMMAR,
                  **{n: _NAME_GRAMMAR for n in _REFERENCE_OUTPUTS}}
    good = {n for n, grammar in references.items() if _is_reference(parameters.get(n), grammar)}
    _refuse(_secret_fields(parameters, "", good), "raw secret parameters cannot be stored")


def _is_reference(value: Any, grammar: "re.Pattern[str]") -> bool:
    return isinstance(value, str) and bool(grammar.match(value)) and not _SECRET_VALUE.search(value)


def reference_outputs(outputs: Mapping[str, Any]) -> Dict[str, str]:
    """The dependency outputs that NAME a platform secret: safe to store, hash and compare."""
    return {n: outputs[n] for n in _REFERENCE_OUTPUTS if _is_reference(outputs.get(n), _NAME_GRAMMAR)}


def safe_outputs(outputs: Mapping[str, Any]) -> Dict[str, Any]:
    """Dependency outputs that may be copied into a deployment row: no secret-looking field."""
    references = reference_outputs(outputs)
    return {k: v for k, v in outputs.items() if k in references or not any(_secret_fields({k: v}, "", ()))}


# --- references: proven against platform records and secret metadata, never a value --------


def _verify_secret(field: str, secret_id: str, *, name: str, tags: Mapping[str, str], region: str, account: str,
                   client: Any) -> str:
    try:
        desc = client.describe_secret(SecretId=secret_id)
    except Exception as exc:  # noqa: BLE001 - missing, denied, throttled: none of them is a yes
        raise SecretInputError(f"{field}: the referenced secret could not be verified ({type(exc).__name__})") from None
    arn = str(desc.get("ARN") or "")
    found = {t.get("Key"): t.get("Value") for t in desc.get("Tags") or []}
    if (
        not arn.startswith(f"arn:{_partition_for(region)}:secretsmanager:{region}:{account}:secret:")
        or (secret_id.startswith("arn:") and arn != secret_id)
        or desc.get("Name") != name
        or desc.get("DeletedDate")
        or any(found.get(k) != v for k, v in tags.items())
    ):
        raise SecretInputError(f"{field}: the referenced secret is not in scope for this deployment")
    return arn


def _same_url(a: Any, b: Any) -> bool:
    return bool(a) and str(a).rstrip("/") == str(b or "").rstrip("/")


def foundry_references(request: Mapping[str, Any], *, foundation: Mapping[str, Any], gateway: Optional[Mapping[str, Any]],
                       gateway_key_id: str, account: Any, client: Any = None) -> Dict[str, str]:
    """Verify the platform references a Foundry request carries; return field -> resolved ARN.

    The result belongs in the approved revision: a secret deleted and re-created under the
    same name resolves to another ARN and needs a new approval.

    * LANGFUSE_SECRET_NAME: the deployed foundation stack's own secret, or the project secret
      the platform provisioned for THIS use case, and only for that stack's Langfuse host.
    * LLM_GATEWAY_API_KEY_SECRET_ARN: the virtual key the platform minted for THIS use case,
      framework and deployment name, and only for the active gateway's endpoint.

    `account` is a callable, so a request without references makes no STS call."""
    from services.llm_gateway_provisioning import KEY_MANAGED_BY, virtual_key_secret_name

    params = request.get("parameters") or {}
    use_case, region = request["use_case_name"], request["aws_region"]
    out: Dict[str, str] = {}
    name, key_arn = params.get(LANGFUSE_REF), params.get(GATEWAY_KEY_REF)
    if not name and not key_arn:
        return out
    scope = {"region": region, "account": account(),
             "client": client or aws_clients.client("secretsmanager", region)}
    if name:
        host = foundation.get("langfuse_host")
        project = {f"langfuse-{use_case}-keys": {"managed_by": "fsi-agent-kit", "use_case": use_case}}
        allowed = {**project, **({foundation["langfuse_secret_name"]: {}} if foundation.get("langfuse_secret_name") else {})}
        if not host or not _same_url(params.get("LANGFUSE_HOST") or host, host) or name not in allowed:
            raise SecretInputError(f"{LANGFUSE_REF}: not this platform's Langfuse integration")
        out[LANGFUSE_REF] = _verify_secret(LANGFUSE_REF, name, name=name, tags=allowed[name], **scope)
    if key_arn:
        framework = request["framework"]
        if not isinstance(key_arn, str) or not _ARN_GRAMMAR.match(key_arn):
            raise SecretInputError(f"{GATEWAY_KEY_REF}: not a Secrets Manager ARN")
        endpoint = (gateway or {}).get("endpoint")
        if not endpoint or not _same_url(params.get("LLM_GATEWAY_BASE_URL") or endpoint, endpoint):
            raise SecretInputError(f"{GATEWAY_KEY_REF}: not this platform's active gateway")
        out[GATEWAY_KEY_REF] = _verify_secret(
            GATEWAY_KEY_REF, key_arn, name=virtual_key_secret_name(use_case, framework, gateway_key_id),
            tags={"managed_by": KEY_MANAGED_BY, "use_case": use_case, "framework": framework,
                  "deployment_id": gateway_key_id}, **scope)
    return out
