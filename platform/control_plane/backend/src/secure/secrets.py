"""Secret references for Secure: raw values go to Secrets Manager, rows keep an ARN.

Rules this module enforces:

* A raw secret typed into the UI is write-only. `store_secret_input` puts it in Secrets
  Manager and returns a `SecretReference`; the value never reaches a DynamoDB business
  row, a deployment archive (tfvars), an API response or a log line.
* Only references this backend created are accepted (`ck-secure-input/` name prefix), so a
  caller cannot point a gateway at some other secret in the account.
* `resolve_secret_reference` is server-side only. Nothing here returns a value to a
  serializer.
* Every AWS call goes through one injectable `client`, so tests use a fake or moto and
  never write a live secret.

Legacy rows that still hold raw values are found by `plan_legacy_secret_migration`, which
is a dry run unless `apply=True` is passed together with explicit writers.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from secrets import token_urlsafe
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional

from core import aws_clients

if TYPE_CHECKING:  # secure.access is imported lazily: this module must not need core.rbac
    from secure.access import AuthorizedActor  # noqa: F401

logger = logging.getLogger(__name__)

#: Secrets Manager name prefix for every secret this module creates. IAM for the
#: control-plane task (CreateSecret/TagResource/GetSecretValue) and for gateway ECS
#: execution roles (GetSecretValue) is scoped to `secret:ck-secure-input/*`.
SECRET_NAME_PREFIX = "ck-secure-input/"

REDACTED = "[REDACTED]"

_SENSITIVE_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|secret|master_key|api_key|secret_key|private_key|token)$",
    re.IGNORECASE,
)
_REFERENCE_ARN = re.compile(
    r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:" + re.escape(SECRET_NAME_PREFIX) + r"[A-Za-z0-9/_+=.@-]+$"
)

#: Templates whose Terraform accepts `<name>_secret_arn` for these write-only inputs, and
#: whether one usable source is required. Other templates are left untouched on purpose:
#: their Terraform takes the raw variable, and renaming it would break a non-Secure deploy.
TEMPLATE_SECRET_INPUTS: Dict[str, Dict[str, bool]] = {
    "llm-gateway": {"master_key": True},
    "foundation-stack": {"langfuse_admin_password": True},
}


#: Inputs the backend may generate itself when none is supplied, so no person ever has
#: to see or type them. `secrets.token_urlsafe` is the stdlib CSPRNG; no custom crypto.
GENERATED_SECRET_INPUTS: Dict[tuple, Callable[[], str]] = {
    ("llm-gateway", "master_key"): lambda: "sk-" + token_urlsafe(32),
}


class SecretInputError(ValueError):
    """Definitive rejection: input missing, ambiguous, unsupported or out of scope.

    From `externalize_secret_parameters` it is always raised before any CreateSecret, so
    the caller may record it as a failure with no side effect (HTTP 400).
    """


class SecretStoreError(RuntimeError):
    """Secrets Manager failed a write or read. Outcome UNKNOWN for writes: an earlier
    secret in the same call may exist. The message never carries a value."""


@dataclass(frozen=True)
class SecretReference:
    secret_arn: str
    json_field: Optional[str] = None


@dataclass
class ExternalizedParameters:
    parameters: Dict[str, Any]
    references: Dict[str, SecretReference] = field(default_factory=dict)
    revision: str = ""


def is_sensitive_name(name: str) -> bool:
    low = name.lower()
    if low.endswith("_secret_arn") or low.endswith("_secret_name"):
        return False
    return bool(_SENSITIVE_NAME.search(name))


def reference_name(name: str) -> str:
    return f"{name}_SECRET_ARN" if name.isupper() else f"{name}_secret_arn"


def validate_reference(arn: str) -> str:
    if not isinstance(arn, str) or not _REFERENCE_ARN.match(arn):
        raise SecretInputError("secret reference must be a backend-created ck-secure-input/ ARN")
    return arn


def _sm(client: Any, region: Optional[str]) -> Any:
    return client if client is not None else aws_clients.client("secretsmanager", region)


def _owner_tag(owner: str) -> str:
    """Owner tag value as WRITTEN: the canonical principal (see secure.access)."""
    from secure.access import canonical_principal

    return (canonical_principal(owner) or "unknown")[:256]


def _owner_matches(tag_value: Optional[str], owner: str) -> bool:
    """Owner COMPARISON. Both sides are canonicalized, so a legacy tag written with a
    mixed-case email still matches its owner without rewriting the tag; distinct opaque
    subjects (case-sensitive) never collapse."""
    from secure.access import canonical_principal

    if not tag_value:
        return False
    return canonical_principal(tag_value)[:256] == _owner_tag(owner)


def _partition_for(region: Optional[str]) -> str:
    r = region or ""
    if r.startswith("cn-"):
        return "aws-cn"
    if r.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def verify_reference_scope(
    arn: str,
    *,
    kind: str,
    owner: str,
    region: Optional[str] = None,
    account: Optional[str] = None,
    client: Any = None,
) -> str:
    """Execution-time authorization of a supplied reference. Raises SecretInputError.

    Grammar alone would let one operator point a deployment at another operator's (or an
    IdP's) staged secret. A reference is accepted only when ALL of these hold:

    * ARN partition/region match the deployment region and, when `account` is given,
      the ARN account is the control-plane account;
    * trusted metadata (DescribeSecret tags written by `_create_secret`, never the value)
      is readable, names the same ARN, and says managed-by=control-plane, the exact input
      kind `deployment/<template>/<field>`, and owner == the verified executing actor.

    Reuse policy: same actor, same input only. There is no admin or shared override; an
    admin who needs to redeploy with another actor's secret supplies a new value.
    Unreadable/missing metadata is a rejection, not an allow.
    """
    validate_reference(arn)
    parts = arn.split(":")
    if parts[1] != _partition_for(region) or (region and parts[3] != region):
        raise SecretInputError("secret reference is in another partition or region")
    if account and parts[4] != account:
        raise SecretInputError("secret reference is in another account")
    try:
        desc = _sm(client, region).describe_secret(SecretId=arn)
    except Exception as exc:
        logger.error("Secret reference scope check failed: %s", type(exc).__name__)
        raise SecretInputError("secret reference could not be verified") from None
    tags = {t.get("Key"): t.get("Value") for t in desc.get("Tags") or []}
    if (
        desc.get("ARN") != arn
        or tags.get("ck-secure:managed-by") != "control-plane"
        or tags.get("ck-secure:kind") != kind
        or not _owner_matches(tags.get("ck-secure:owner"), owner)
    ):
        raise SecretInputError("secret reference is not scoped to this actor and input")
    return arn


def _create_secret(
    kind: str,
    value: str,
    *,
    owner: str,
    json_field: str,
    region: Optional[str] = None,
    client: Any = None,
) -> SecretReference:
    if not isinstance(value, str) or not value:
        raise SecretInputError(f"{kind}: empty secret value")
    name = f"{SECRET_NAME_PREFIX}{kind}/{uuid.uuid4()}"
    try:
        resp = _sm(client, region).create_secret(
            Name=name,
            SecretString=json.dumps({json_field: value}),
            Description=f"CK Secure write-only input ({kind})",
            Tags=[
                {"Key": "ck-secure:kind", "Value": kind},
                {"Key": "ck-secure:owner", "Value": _owner_tag(owner)},
                {"Key": "ck-secure:managed-by", "Value": "control-plane"},
            ],
        )
    except Exception as exc:
        # Type only: botocore messages do not echo SecretString, but keep it that way.
        logger.error("Secret input store failed for kind=%s: %s", kind, type(exc).__name__)
        raise SecretStoreError(f"secret store failed for {kind}") from None
    logger.info("Stored write-only secret input kind=%s name=%s", kind, name)
    return SecretReference(secret_arn=resp["ARN"], json_field=json_field)


def store_secret_input(
    principal: "AuthorizedActor",
    kind: str,
    value: str,
    *,
    json_field: str = "value",
    region: Optional[str] = None,
    client: Any = None,
) -> SecretReference:
    """Write-only: store `value`, return its reference. IdP secrets need ADMIN."""
    from secure.access import authorize_secure_command

    action = "identity.secret.store" if kind.startswith("identity") else "deployment.secret_input.store"
    actor = authorize_secure_command(principal, action)
    return _create_secret(kind, value, owner=actor.principal, json_field=json_field, region=region, client=client)


def resolve_secret_reference(ref: SecretReference, *, region: Optional[str] = None, client: Any = None) -> str:
    """Server-side only. Never pass the result to a response model or a log."""
    try:
        raw = _sm(client, region).get_secret_value(SecretId=ref.secret_arn)["SecretString"]
    except Exception as exc:
        logger.error("Secret reference read failed: %s", type(exc).__name__)
        raise SecretStoreError("secret read failed") from None
    if not ref.json_field:
        return raw
    try:
        return str(json.loads(raw)[ref.json_field])
    except (ValueError, KeyError, TypeError):
        raise SecretStoreError("secret reference field missing") from None


def find_raw_secret_parameters(parameters: Dict[str, Any]) -> List[str]:
    """Names of parameters that look like secrets and carry a non-empty string value."""
    return sorted(
        k for k, v in (parameters or {}).items() if is_sensitive_name(k) and isinstance(v, str) and v
    )


def parameters_revision(parameters: Dict[str, Any]) -> str:
    """Stable fingerprint of reference-only parameters, for binding an approval to them.

    Refuses raw secrets: a hash of a typed password is an offline-guessable copy of it.
    """
    raw = find_raw_secret_parameters(parameters)
    if raw:
        raise SecretInputError(f"raw secret parameters cannot be fingerprinted: {raw}")
    canonical = json.dumps(parameters or {}, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def externalize_secret_parameters(
    template_id: str,
    parameters: Dict[str, Any],
    *,
    owner: str,
    region: Optional[str] = None,
    account: Optional[str] = None,
    client: Any = None,
) -> ExternalizedParameters:
    """Replace declared write-only inputs with backend-created references.

    Runs at EXECUTION time only (inside DeploymentService.create_deployment, after the
    approval/execution claim), so a denied or pending request causes no Secrets Manager
    write. Raw values are write-only execution inputs: an approval binds non-secret
    parameters, explicit reference values and which secret fields are present, never the
    values. A supplied reference is accepted only if `verify_reference_scope` shows it was
    created for this input by this same `owner` (the verified executing actor) in this
    region/account; that check is a DescribeSecret read. Reference-only input therefore
    makes one read per reference and no write. Callers have already authorized the
    deployment (OPERATOR) before reaching here.
    """
    declared = TEMPLATE_SECRET_INPUTS.get(template_id, {})
    out = dict(parameters or {})
    refs: Dict[str, SecretReference] = {}
    if not declared:
        return ExternalizedParameters(parameters=out, references=refs, revision="")

    # Phase 1: validate EVERYTHING with no writes (DescribeSecret reads only). Any
    # SecretInputError raised here is definitive: nothing was created.
    unsupported = [n for n in find_raw_secret_parameters(out) if n not in declared]
    if unsupported:
        raise SecretInputError(f"unsupported secret parameters for {template_id}: {unsupported}")
    writes: List[tuple] = []  # (name, value) to create in phase 2
    for name, required in declared.items():
        ref_key = reference_name(name)
        kind = f"deployment/{template_id}/{name}"
        raw = out.pop(name, None)
        ref = out.get(ref_key)
        if raw not in (None, "") and ref:
            raise SecretInputError(f"{name}: supply either the write-only value or {ref_key}, not both")
        if raw not in (None, ""):
            if not isinstance(raw, str):
                raise SecretInputError(f"{name}: secret value must be a string")
            writes.append((name, raw))
        elif ref:
            arn = verify_reference_scope(ref, kind=kind, owner=owner, region=region, account=account, client=client)
            refs[name] = SecretReference(secret_arn=arn, json_field=name)
        elif (template_id, name) in GENERATED_SECRET_INPUTS:
            writes.append((name, GENERATED_SECRET_INPUTS[(template_id, name)]()))
        elif required:
            raise SecretInputError(f"{name}: a value or {ref_key} is required")

    # Phase 2: writes. A SecretStoreError here is NOT definitive: an earlier secret in
    # this loop may already exist, so callers must treat it as an unknown outcome.
    for name, value in writes:
        refs[name] = _create_secret(
            f"deployment/{template_id}/{name}", value, owner=owner, json_field=name, region=region, client=client
        )
        out[reference_name(name)] = refs[name].secret_arn
    return ExternalizedParameters(parameters=out, references=refs, revision=parameters_revision(out))


def redact_secret_values(obj: Any) -> tuple[Any, bool]:
    """Copy of `obj` with literal secret values replaced. `os.environ/` refs are kept."""
    changed = False

    def walk(node: Any) -> Any:
        nonlocal changed
        if isinstance(node, dict):
            res = {}
            for k, v in node.items():
                if (
                    isinstance(k, str)
                    and is_sensitive_name(k)
                    and isinstance(v, str)
                    and v
                    and not v.startswith("os.environ/")
                ):
                    res[k] = REDACTED
                    changed = True
                else:
                    res[k] = walk(v)
            return res
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(obj), changed


# ---------------------------------------------------------------------------
# Legacy migration (dry run by default; never run live without review)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MigrationStep:
    table: str
    row_key: Dict[str, str]
    attribute: str
    action: str  # "externalize" | "manual_reconcile"
    reason: str = ""


def plan_legacy_secret_migration(
    deployment_rows: Iterable[Dict[str, Any]] = (),
    identity_rows: Iterable[Dict[str, Any]] = (),
    *,
    apply: bool = False,
    store: Optional[Callable[[str, str, str], SecretReference]] = None,
    update_deployment: Optional[Callable[[Dict[str, str], str, str], None]] = None,
    update_identity: Optional[Callable[[Dict[str, str], str], None]] = None,
) -> List[MigrationStep]:
    """List (and only with `apply=True`, perform) raw-secret row migrations.

    Steps carry names and keys only, never values. Raw secrets in templates without a
    reference-aware Terraform input become `manual_reconcile`: moving them would break
    redeploy/destroy of that template, so an operator decides.

    `store(kind, value, json_field)` must create a secret and return its reference;
    `update_deployment(row_key, raw_name, ref_arn)` must atomically set the reference
    and remove the raw attribute; `update_identity(row_key, ref_arn)` likewise for
    `client_secret`.
    """
    if apply and not (store and update_deployment and update_identity):
        raise ValueError("apply=True needs explicit store/update writers")
    steps: List[MigrationStep] = []
    for row in deployment_rows:
        key = {"pk": str(row.get("pk", "")), "sk": str(row.get("sk", ""))}
        template_id = str(row.get("template_id", ""))
        params = row.get("parameters") or {}
        declared = TEMPLATE_SECRET_INPUTS.get(template_id, {})
        for name in find_raw_secret_parameters(params):
            if name in declared:
                steps.append(MigrationStep("deployments", key, f"parameters.{name}", "externalize"))
                if apply:
                    ref = store(f"deployment/{template_id}/{name}", params[name], name)
                    update_deployment(key, name, ref.secret_arn)
            else:
                steps.append(
                    MigrationStep(
                        "deployments", key, f"parameters.{name}", "manual_reconcile",
                        f"template {template_id or '?'} has no reference-aware input",
                    )
                )
    for row in identity_rows:
        if isinstance(row.get("client_secret"), str) and row["client_secret"]:
            key = {"provider_id": str(row.get("provider_id", ""))}
            steps.append(MigrationStep("identity_providers", key, "client_secret", "externalize"))
            if apply:
                ref = store("identity/client_secret", row["client_secret"], "client_secret")
                update_identity(key, ref.secret_arn)
    return steps
