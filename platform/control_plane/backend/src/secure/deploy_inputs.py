"""Server-owned input contract for every deploy operation.

All deploy routes accept free-form `parameters`. This module says, per operation (and per
template for the ordinary `/deployments` route), which of them may carry a secret:

* RAW inputs the backend externalizes to Secrets Manager at execution. For templates these
  are `secure.secrets.TEMPLATE_SECRET_INPUTS`; Foundry and Frontier have none.
* REFERENCES that name a secret the platform created. They are not secret: they stay in
  the approved request, and must pass `foundry_references` (or, for the gateway,
  `secrets.verify_reference_scope`).
* SENSITIVE inputs the IaC or the template metadata itself declares (`sensitive = true`,
  `NoEcho`, `input_type: password`), whatever they are called (`declared_sensitive`).
* A sensitive input that is not a declared raw input, or any other field that looks like a
  secret by name or by value, at any depth, is refused before the first write, including
  the approval row.

Messages carry field names, never values.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, replace
from typing import Any, Callable, Collection, Dict, FrozenSet, Iterable, Iterator, Mapping

from core import aws_clients
from secure.secrets import (
    TEMPLATE_SECRET_INPUTS, SecretInputError, _partition_for, reference_name, verify_reference_scope)

LANGFUSE_REF = "LANGFUSE_SECRET_NAME"
GATEWAY_KEY_REF = "LLM_GATEWAY_API_KEY_SECRET_ARN"


@dataclass(frozen=True)
class OpInputs:
    raw: FrozenSet[str] = frozenset()
    references: FrozenSet[str] = frozenset()
    #: Normalised names (`_normal`) the IaC or metadata declares sensitive.
    sensitive: FrozenSet[str] = frozenset()
    #: Fields the template types as a number or boolean: `password_min_length` is no secret.
    numeric: FrozenSet[str] = frozenset()


#: What the platform decides for a Foundry deploy. Routing is approved as its own fact
#: (`server.platform`), and a key belongs to one deployment, so a request names neither.
_PLATFORM_ROUTING = frozenset({GATEWAY_KEY_REF, "LLM_GATEWAY_BASE_URL"})
_FOUNDRY = OpInputs(references=frozenset({f"parameters.{LANGFUSE_REF}"}))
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
_NUMERIC_VALUE = re.compile(r"^(?:-?\d{1,18}(?:\.\d{1,9})?|true|false)\Z", re.IGNORECASE)
_NUMERIC_TYPES = frozenset({"number", "integer", "bool", "boolean"})
_PRINTABLE_FIELD = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,120}\Z")
_NAME_GRAMMAR = re.compile(r"^[A-Za-z0-9/_+=.@-]{1,512}\Z")
_ARN_GRAMMAR = re.compile(r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[A-Za-z0-9/_+=.@-]+\Z")
_PROJECT_ARN = re.compile(r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:langfuse-([A-Za-z0-9_-]+)-keys-[A-Za-z0-9]{6}\Z")
#: Platform outputs that name a secret (`foundation-stack` publishes this one).
_REFERENCE_OUTPUTS = frozenset({"langfuse_secret_name"})


def _normal(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


# --- what the IaC itself declares sensitive ---------------------------------------------------

_SKIP_DIRS = frozenset({".git", ".terraform", "node_modules", "__pycache__", "cdk.out"})
_TF_VARIABLE = re.compile(r'^[ \t]*variable[ \t]+"?([\w-]+)"?[ \t]*\{', re.MULTILINE)
_TF_BLOCK = re.compile(r"^(?:variable|output|resource|data|module|provider|locals|terraform|moved|import|check)\b", re.MULTILINE)
_TF_SENSITIVE = re.compile(r"\bsensitive\s*=\s*(?!\s|false\b)")


def _tf_sensitive(text: str) -> Iterator[str]:
    """Variables of one .tf file with `sensitive` set to anything but `false`.

    A block is read up to the next top-level block, not to its closing brace, so braces in
    strings and heredocs cannot end it early. Misreading can only mark MORE as sensitive."""
    for m in _TF_VARIABLE.finditer(text):
        following = _TF_BLOCK.search(text, m.end())
        if _TF_SENSITIVE.search(text, m.end(), following.start() if following else len(text)):
            yield m.group(1)


def _cfn_sensitive(text: str) -> Iterator[str]:
    """NoEcho parameters of a CloudFormation template, YAML or JSON (JSON is YAML)."""
    import yaml

    class Loader(yaml.SafeLoader):
        """`!Sub` and friends are irrelevant here: any unknown tag loads as nothing."""

    Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
    for document in yaml.load_all(text, Loader=Loader):  # noqa: S506 - SafeLoader subclass
        parameters = document.get("Parameters") if isinstance(document, dict) else None
        for name, spec in (parameters or {}).items():
            if isinstance(spec, dict) and str(spec.get("NoEcho", "false")).lower() != "false":
                yield str(name)


def declared_sensitive(roots: Iterable[Any]) -> FrozenSet[str]:
    """Normalised names of every input the IaC under `roots` marks sensitive.

    The whole tree counts, nested modules included: a value reaches the archive and the
    deployment row under any name. A file that cannot be read raises; it is not "none"."""
    found = set()
    for root in roots:
        for directory, dirnames, filenames in os.walk(str(root or "")):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in filenames:
                if not name.endswith((".tf", ".tf.json", ".yaml", ".yml", ".json", ".template")):
                    continue
                with open(os.path.join(directory, name), "rb") as fh:
                    raw = fh.read()
                if name.endswith(".tf"):
                    found.update(_tf_sensitive(raw.decode("utf-8")))
                elif name.endswith(".tf.json"):
                    variables = json.loads(raw).get("variable") or {}
                    found.update(n for n, spec in variables.items() if (spec or {}).get("sensitive"))
                elif b"NoEcho" in raw:
                    found.update(_cfn_sensitive(raw.decode("utf-8")))
    return frozenset(_normal(n) for n in found)


#: LLM Gateway inputs naming the Langfuse project keys its tasks read at start.
_GATEWAY_LANGFUSE_REFS = ("langfuse_public_key_secret_arn", "langfuse_secret_key_secret_arn")


def template_inputs(template: Any) -> OpInputs:
    """The contract of one catalog template, from its metadata, its files and
    `TEMPLATE_SECRET_INPUTS`."""
    meta = template.metadata
    raw = TEMPLATE_SECRET_INPUTS.get(meta.id, {})
    references = {reference_name(n) for n in raw} | set(_GATEWAY_LANGFUSE_REFS if meta.id == "llm-gateway" else ())
    declared = list(getattr(meta, "parameters", None) or [])
    password = {_normal(p.name) for p in declared if str(getattr(p, "input_type", "") or "").lower() == "password"}
    return OpInputs(
        raw=frozenset(f"parameters.{n}" for n in raw),
        references=frozenset(f"parameters.{n}" for n in references),
        sensitive=declared_sensitive([getattr(template, "path", "")]) | password,
        numeric=frozenset(f"parameters.{p.name}" for p in declared
                          if str(getattr(p, "type", "") or "").lower() in _NUMERIC_TYPES))


def label(path: str) -> str:
    return path if _PRINTABLE_FIELD.match(path) and not _SECRET_VALUE.search(path) else "<name withheld>"


def _secret_fields(value: Any, path: str, declared: Collection[str], schema: OpInputs = OpInputs()) -> Iterator[str]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            name, normal = f"{path}.{key}" if path else str(key), _normal(key)
            if name in declared or (name in schema.numeric and _NUMERIC_VALUE.match(str(child))):
                continue
            if _SECRET_VALUE.search(str(key)):
                yield name
            elif child not in (None, "") and (normal in schema.sensitive or _SENSITIVE_NAME.search(normal)):
                yield name
            else:
                yield from _secret_fields(child, name, declared, schema)
    elif isinstance(value, (list, tuple)):
        for i, child in enumerate(value):
            yield from _secret_fields(child, f"{path}[{i}]", declared, schema)
    elif isinstance(value, str):
        if _SECRET_VALUE.search(value):
            yield path
        elif value.lstrip()[:1] in ("{", "["):
            try:
                nested = json.loads(value)
            except (ValueError, RecursionError):
                return
            yield from _secret_fields(nested, path, declared, schema)


def _refuse(fields: Iterator[str], what: str) -> None:
    names = sorted({label(f) for f in fields})
    if names:
        raise SecretInputError(f"{what}: {', '.join(names)}")


#: Request values the shared build uses as identifiers: state keys, image tags, resource
#: names, tool options. They have a grammar because no quoting makes `../x` a safe state key.
#: The build checks the same grammar itself (`modules/codebuild/buildspec.yml`). Every other
#: value is free text and travels as data.
_IDENTIFIERS = frozenset({"USE_CASE_ID", "FRAMEWORK", "DEPLOYMENT_PATTERN"})
_IDENTIFIER = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_-]{0,63})?")
_FLAGS = frozenset({"ENABLE_TRACING", "ENABLE_AGENTCORE_OBSERVABILITY", "ENABLE_XRAY_TRANSACTION_SEARCH",
                    "CREATE_FLEET_DASHBOARD"})


def _bad_identifiers(request: Mapping[str, Any]) -> Iterator[str]:
    parameters = request.get("parameters")
    parameters = parameters if isinstance(parameters, Mapping) else {}
    regions = {"aws_region": request.get("aws_region"),
               **{f"parameters.{n}": parameters.get(n) for n in ("aws_region", "AWS_REGION")}}
    for name, value in regions.items():
        if value not in (None, "") and not (isinstance(value, str) and _REGION.match(value)):
            yield name
    for name in _IDENTIFIERS & set(parameters):
        if parameters[name] is not None and not _IDENTIFIER.fullmatch(str(parameters[name])):
            yield f"parameters.{name}"
    for name in _FLAGS & set(parameters):
        if not (parameters[name] is None or isinstance(parameters[name], bool) or parameters[name] in ("true", "false", "")):
            yield f"parameters.{name}"


def bad_build_values(*, deployment_id: str, iac_type: str, region: str, parameters: Mapping[str, Any]) -> list:
    """Names of the values the shared build would refuse (`modules/codebuild/buildspec.yml`,
    first pre_build command). For an operation on a STORED record, which `check_request` never saw."""
    def word(value: Any, limit: int) -> bool:
        return bool(re.fullmatch(r"(?:[A-Za-z0-9_][A-Za-z0-9_-]*)?", str(value))) and len(str(value)) <= limit

    bad = [name for name, value, limit in (
        ("deployment_id", deployment_id, 128), ("iac_type", iac_type, 64),
        *((f"parameters.{n}", parameters.get(n, ""), 64) for n in sorted(_IDENTIFIERS))) if not word(value, limit)]
    if not (isinstance(region, str) and _REGION.match(region)):
        bad.append("aws_region")
    bad += [f"parameters.{n}" for n in sorted(_FLAGS) if str(parameters.get(n, "")) not in ("", "true", "false")]
    return bad


def check_request(schema: OpInputs, request: Mapping[str, Any]) -> None:
    """Refuse a secret `schema` has no place for, and an identifier outside its grammar.
    Pure: makes no AWS call."""
    _refuse(_secret_fields(request, "", schema.raw | schema.references, schema),
            "this deployment has no secure input for these sensitive fields")
    _refuse(_bad_identifiers(request), "not a valid region, identifier or true/false value")


def check(op: str, request: Mapping[str, Any], *, sensitive: FrozenSet[str] = frozenset()) -> None:
    """`check_request` for an op of `SCHEMAS`; `sensitive` comes from `declared_sensitive`."""
    schema = SCHEMAS.get(op)
    if schema is None:
        raise SecretInputError("this deploy operation declares no input contract")
    check_request(replace(schema, sensitive=sensitive), request)


#: Terraform, CDK and CloudFormation all take longer text; no Frontier parameter needs it.
_MAX_TEXT = 1024
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+){1,3}-\d{1,2}\Z")


def check_text_parameters(parameters: Mapping[str, Any], declared: Collection[str]) -> None:
    """Only declared names, each a single line of text. Punctuation is allowed: the build
    passes values as arguments and never evaluates them."""
    _refuse(iter(set(parameters) - set(declared)), "unknown parameters")
    _refuse((n for n, v in parameters.items()
             if not isinstance(v, str) or len(v) > _MAX_TEXT or _CONTROL.search(v)),
            "these parameters must be one line of text")


def check_region(region: Any) -> None:
    if not isinstance(region, str) or not _REGION.match(region):
        raise SecretInputError("aws_region is not an AWS region name")


def approved_request(op: str, payload: Mapping[str, Any], *, sensitive: FrozenSet[str] = frozenset()) -> Dict[str, Any]:
    """The stored request of an op without raw inputs, re-checked against the contract.

    A row written before this contract may list write-only fields; it is not runnable."""
    if payload.get("write_only_fields"):
        raise SecretInputError("this approval predates the input contract; request a new approval")
    request = dict(payload["request"])
    check(op, request, sensitive=sensitive)
    return request


def split_raw(schema: OpInputs, request: Mapping[str, Any], marker: str) -> "tuple[Dict[str, Any], Dict[str, Any]]":
    """(request safe to store, {declared raw field: value}) for a request that passed `check`."""
    body, raw = dict(request), {}
    body["parameters"] = dict(body.get("parameters") or {})
    for field in schema.raw:
        holder, name = (body["parameters"], field.split(".", 1)[1]) if field.startswith("parameters.") else (body, field)
        if holder.get(name) not in (None, ""):
            raw[field], holder[name] = holder[name], marker
    if "parameters" not in request:
        del body["parameters"]
    return body, raw


def stored_secrets(template: Any, parameters: Mapping[str, Any]) -> list:
    """Names of the parameters of an EXISTING deployment that hold a secret raw.

    When the template cannot be read, nothing proves any of them safe: all are named."""
    try:
        schema = template_inputs(template)
    except Exception:  # noqa: BLE001 - unreadable is not "no secrets"
        return sorted(parameters)
    ok = {f"parameters.{n}" for n in _named_references(parameters)} | schema.references
    return sorted(n for n, v in parameters.items() if any(_secret_fields({"parameters": {n: v}}, "", ok, schema)))


def refuse_raw_parameters(template_id: str, parameters: Mapping[str, Any]) -> None:
    """Last check inside `DeploymentService`, over the parameters about to be persisted."""
    if not _DYNAMIC_TEMPLATE.match(template_id or ""):
        return
    _refuse(_secret_fields(parameters, "", _named_references(parameters)), "raw secret parameters cannot be stored")


def _named_references(parameters: Mapping[str, Any]) -> FrozenSet[str]:
    """The parameters the SERVER adds that name a platform secret, when well-formed."""
    references = {LANGFUSE_REF: _NAME_GRAMMAR, GATEWAY_KEY_REF: _ARN_GRAMMAR,
                  **{n: _NAME_GRAMMAR for n in _REFERENCE_OUTPUTS}}
    return frozenset(n for n, grammar in references.items() if _is_reference(parameters.get(n), grammar))


def looks_secret(name: str, value: Any) -> bool:
    """Whether a field would be refused as a raw secret, for code that displays fields."""
    return any(_secret_fields({name: value}, "", ()))


def names_a_secret(name: str, value: Any) -> bool:
    """Whether a field is a reference to a platform secret rather than a secret."""
    return _is_reference(value, _ARN_GRAMMAR) or name in _named_references({name: value})


def _is_reference(value: Any, grammar: "re.Pattern[str]") -> bool:
    return isinstance(value, str) and bool(grammar.match(value)) and not _SECRET_VALUE.search(value)


def safe_outputs(outputs: Mapping[str, Any], schema: OpInputs = OpInputs()) -> Dict[str, Any]:
    """Dependency outputs that may be approved, stored and copied into a deployment row: no
    field that is secret by name, by value or by `schema`. The ones that NAME a platform
    secret stay."""
    named = {n for n in _REFERENCE_OUTPUTS if _is_reference(outputs.get(n), _NAME_GRAMMAR)}
    return {k: v for k, v in outputs.items() if k in named or not any(_secret_fields({k: v}, "", (), schema))}


def snapshot(facts: Mapping[str, Any]) -> Dict[str, Any]:
    """`facts` exactly as the approval row will return them, so a live read can be compared
    with the approved one."""
    return json.loads(json.dumps(facts, default=str))


# --- references: proven against platform records and secret metadata, never a value --------


def staged_references(template_id: str, parameters: Mapping[str, Any], *, owner: str, region: str,
                      account: Callable[[], str]) -> None:
    """Prove the owner and purpose of every `<input>_secret_arn` before the request is stored.
    `externalize_secret_parameters` proves it again at execution."""
    for name in TEMPLATE_SECRET_INPUTS.get(template_id, {}):
        ref = parameters.get(reference_name(name))
        if not ref:
            continue
        if parameters.get(name):
            raise SecretInputError(f"supply {name} or {reference_name(name)}, not both")
        try:
            verify_reference_scope(ref, kind=f"deployment/{template_id}/{name}", owner=owner, region=region,
                                   account=account())
        except SecretInputError as exc:
            raise SecretInputError(f"{reference_name(name)}: {exc}") from None


def gateway_langfuse_references(parameters: Mapping[str, Any], *, region: str, account: Callable[[], str]) -> Dict[str, str]:
    """Verify the Langfuse key references of an LLM Gateway; return field -> ARN.

    The template grants the gateway's role read on them, so each must be a project secret:
    named and tagged for the same use case."""
    out: Dict[str, str] = {}
    for field in _GATEWAY_LANGFUSE_REFS:
        arn = parameters.get(field)
        if not arn:
            continue
        project = _PROJECT_ARN.match(arn) if isinstance(arn, str) else None
        if not project:
            raise SecretInputError(f"{field}: not a Langfuse project secret of this platform")
        out[field] = verify_project_secret(
            field, arn, use_case=project[1], region=region, account=account(),
            client=aws_clients.client("secretsmanager", region))
    return out


def project_secret_name(use_case: str) -> str:
    """The secret that holds the Langfuse project keys of `use_case`."""
    return f"langfuse-{use_case}-keys"


def verify_project_secret(field: str, secret_id: str, *, use_case: str, region: str, account: str,
                          client: Any) -> str:
    """ARN of `secret_id` when it is the project secret of `use_case`, by its metadata."""
    return _verify_secret(field, secret_id, name=project_secret_name(use_case),
                          tags={"managed_by": "fsi-agent-kit", "use_case": use_case},
                          region=region, account=account, client=client)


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


def refuse_routing(parameters: Mapping[str, Any]) -> None:
    """A Foundry request may not choose where model calls go: the approval states it."""
    platform = {_normal(n) for n in _PLATFORM_ROUTING}
    _refuse((f"parameters.{n}" for n, v in parameters.items() if v not in (None, "") and _normal(n) in platform),
            "the platform sets the model endpoint and key of a deployment; remove these fields")


def foundry_references(request: Mapping[str, Any], *, foundation: Mapping[str, Any], account: Any,
                       client: Any = None) -> Dict[str, str]:
    """Verify the platform references a Foundry request carries; return field -> resolved ARN.

    The result belongs in the approved revision: a secret deleted and re-created under the
    same name resolves to another ARN and needs a new approval.

    * LANGFUSE_SECRET_NAME: the project secret of THIS use case, and only for the foundation
      stack's Langfuse host. Never the foundation's own secret.
    * LANGFUSE_HOST: where the foundation stack has a Langfuse, that one.

    `account` is a callable, so a request without references makes no STS call."""
    params = request.get("parameters") or {}
    use_case, region = request["use_case_name"], request["aws_region"]
    out: Dict[str, str] = {}
    host, name = foundation.get("langfuse_host"), params.get(LANGFUSE_REF)
    if host and params.get("LANGFUSE_HOST") and not _same_url(params["LANGFUSE_HOST"], host):
        raise SecretInputError("LANGFUSE_HOST: not this platform's Langfuse integration")
    if not name:
        return out
    if not host or name != project_secret_name(use_case):
        raise SecretInputError(f"{LANGFUSE_REF}: not this platform's Langfuse integration")
    out[LANGFUSE_REF] = verify_project_secret(
        LANGFUSE_REF, name, use_case=use_case, region=region, account=account(),
        client=client or aws_clients.client("secretsmanager", region))
    return out
