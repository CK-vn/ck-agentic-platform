"""Pure helpers for guardrail authoring tools: snapshot, export, import validation, diff.

No AWS calls and no I/O. Everything here works on dicts shaped like the Bedrock API.

THE CANONICAL FORM is the UpdateGuardrail/CreateGuardrail INPUT shape ("update params"):
`GetGuardrail` output with the six policy blocks renamed to their `*Config` members,
`crossRegionDetails` -> `crossRegionConfig`, `kmsKeyArn` -> `kmsKeyId`, and the read-only
members (id, arn, version, status, timestamps) removed. Two reasons it is the canonical form:

  * UpdateGuardrail is a FULL REPLACEMENT. A member that is not resent is deleted, so any
    code that rebuilds a request from a partial model silently weakens the guardrail. The
    only safe update starts from the whole current configuration.
  * It is also exactly what CreateGuardrail accepts, so an exported snapshot can be
    imported without a translation step that could drop something.

`update_params_from_get` REFUSES (ValueError) when GetGuardrail returns a member this code
has not classified, instead of ignoring it. `KNOWN_GET_MEMBERS` is checked against the
installed botocore model in tests, so a new AWS policy block fails a test rather than being
dropped in production.

Validation of imported input is driven by the botocore SERVICE MODEL of CreateGuardrail
(types, required, enums, min/max, pattern), not by rules copied into this repo.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

EXPORT_SCHEMA = "ck.guardrail.export/v1"

# (GetGuardrail output block, UpdateGuardrail/CreateGuardrail input block)
POLICY_BLOCKS: Tuple[Tuple[str, str], ...] = (
    ("topicPolicy", "topicPolicyConfig"),
    ("contentPolicy", "contentPolicyConfig"),
    ("wordPolicy", "wordPolicyConfig"),
    ("sensitiveInformationPolicy", "sensitiveInformationPolicyConfig"),
    ("contextualGroundingPolicy", "contextualGroundingPolicyConfig"),
    ("automatedReasoningPolicy", "automatedReasoningPolicyConfig"),
)
POLICY_CONFIG_KEYS = frozenset(c for _, c in POLICY_BLOCKS)

MEMBER_RENAMES = {
    "topics": "topicsConfig",
    "filters": "filtersConfig",
    "words": "wordsConfig",
    "managedWordLists": "managedWordListsConfig",
    "piiEntities": "piiEntitiesConfig",
    "regexes": "regexesConfig",
    "tier": "tierConfig",
}

#: GetGuardrail members that are state, not configuration: never exported or resent.
READ_ONLY = frozenset({
    "guardrailId", "guardrailArn", "version", "status", "createdAt", "updatedAt",
    "statusReasons", "failureRecommendations",
})
_SCALARS = frozenset({"name", "description", "blockedInputMessaging", "blockedOutputsMessaging"})
KNOWN_GET_MEMBERS = frozenset(
    READ_ONLY | _SCALARS | {b for b, _ in POLICY_BLOCKS} | {"crossRegionDetails", "kmsKeyArn"}
)

#: CreateGuardrail members a CONFIG may carry. `tags` and `clientRequestToken` are the
#: caller's per-request choices, never part of a portable configuration.
_NOT_PORTABLE = frozenset({"tags", "clientRequestToken"})


def update_params_from_get(current: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """GetGuardrail output -> (canonical config, names of the optional blocks carried).

    Raises ValueError when the output cannot be converted without loss.
    """
    unknown = sorted(set(current) - KNOWN_GET_MEMBERS - {"ResponseMetadata", "tags"})
    if unknown:
        raise ValueError(
            f"GetGuardrail returned member(s) this control plane cannot round-trip: {', '.join(unknown)}"
        )
    missing = [k for k in ("name", "blockedInputMessaging", "blockedOutputsMessaging") if not current.get(k)]
    if missing:
        raise ValueError(f"GetGuardrail returned no {', '.join(missing)}, which UpdateGuardrail requires")

    params: Dict[str, Any] = {k: current[k] for k in _SCALARS if current.get(k)}
    carried: List[str] = []
    for out_key, cfg_key in POLICY_BLOCKS:
        block = current.get(out_key)
        if not block:
            continue
        converted = {MEMBER_RENAMES.get(k, k): copy.deepcopy(v) for k, v in block.items() if v is not None}
        if converted:
            params[cfg_key] = converted
            carried.append(cfg_key)
    xr = current.get("crossRegionDetails")
    if xr:
        profile = xr.get("guardrailProfileId") or xr.get("guardrailProfileArn")
        if not profile:
            raise ValueError("crossRegionDetails has no guardrailProfileId to map to crossRegionConfig")
        params["crossRegionConfig"] = {"guardrailProfileIdentifier": profile}
        carried.append("crossRegionConfig")
    if current.get("kmsKeyArn"):
        params["kmsKeyId"] = current["kmsKeyArn"]
        carried.append("kmsKeyId")
    return params, carried


def config_digest(config: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def build_export(config: Dict[str, Any], *, guardrail_id: str, version: str, region: str, exported_at: str) -> Dict[str, Any]:
    """The portable file. `source` says where it came from; `digest` catches a damaged file."""
    return {
        "schema": EXPORT_SCHEMA,
        "source": {"guardrail_id": guardrail_id, "version": version, "region": region, "exported_at": exported_at},
        "config": config,
        "digest": config_digest(config),
    }


# ───────────────────────── diff ─────────────────────────

_ITEM_KEYS = ("name", "type", "text")


def _item_key(item: Any) -> Optional[str]:
    if isinstance(item, dict):
        for k in _ITEM_KEYS:
            if k in item:
                return f"{k}={item[k]}"
    return None


def diff_configs(left: Dict[str, Any], right: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Leaf-level semantic differences. List items are matched by name/type/text, so a
    reordered list is not a change and a changed item is reported at the member."""
    out: List[Dict[str, Any]] = []

    def walk(a: Any, b: Any, path: str) -> None:
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b)):
                p = f"{path}.{k}" if path else k
                if k not in a:
                    out.append({"path": p, "kind": "added", "left": None, "right": b[k]})
                elif k not in b:
                    out.append({"path": p, "kind": "removed", "left": a[k], "right": None})
                else:
                    walk(a[k], b[k], p)
        elif isinstance(a, list) and isinstance(b, list):
            keyed = all(_item_key(i) for i in a + b)
            if keyed:
                la, lb = {_item_key(i): i for i in a}, {_item_key(i): i for i in b}
                for k in sorted(set(la) | set(lb)):
                    p = f"{path}[{k}]"
                    if k not in la:
                        out.append({"path": p, "kind": "added", "left": None, "right": lb[k]})
                    elif k not in lb:
                        out.append({"path": p, "kind": "removed", "left": la[k], "right": None})
                    else:
                        walk(la[k], lb[k], p)
            elif sorted(map(repr, a)) != sorted(map(repr, b)):
                out.append({"path": path, "kind": "changed", "left": a, "right": b})
        elif a != b:
            out.append({"path": path, "kind": "changed", "left": a, "right": b})

    walk(left, right, "")
    return out


# ───────────────────────── validation against the AWS service model ─────────────────────────


def _service_model():
    import boto3

    # No credentials are needed to read a service model; a client is just the loader.
    return boto3.client(
        "bedrock", region_name="us-east-1", aws_access_key_id="model-only", aws_secret_access_key="model-only"
    ).meta.service_model


def create_input_shape():
    return _service_model().operation_model("CreateGuardrail").input_shape


def _check(shape, value: Any, path: str, errors: List[str]) -> None:
    t = shape.type_name
    md = shape.metadata
    if t == "structure":
        if not isinstance(value, dict):
            errors.append(f"{path}: expected an object")
            return
        for k in value:
            if k not in shape.members:
                errors.append(f"{path}.{k}: unknown member" if path else f"{k}: unknown member")
        for k in shape.required_members:
            if k not in value:
                errors.append(f"{path}.{k}: required" if path else f"{k}: required")
        for k, v in value.items():
            if k in shape.members:
                _check(shape.members[k], v, f"{path}.{k}" if path else k, errors)
    elif t == "list":
        if not isinstance(value, list):
            errors.append(f"{path}: expected a list")
            return
        if "min" in md and len(value) < md["min"]:
            errors.append(f"{path}: needs at least {md['min']} item(s)")
        if "max" in md and len(value) > md["max"]:
            errors.append(f"{path}: at most {md['max']} item(s)")
        for i, v in enumerate(value):
            _check(shape.member, v, f"{path}[{i}]", errors)
    elif t == "string":
        if not isinstance(value, str):
            errors.append(f"{path}: expected a string")
            return
        if shape.enum and value not in shape.enum:
            errors.append(f"{path}: {value!r} is not one of {sorted(shape.enum)}")
        if "min" in md and len(value) < md["min"]:
            errors.append(f"{path}: shorter than {md['min']}")
        if "max" in md and len(value) > md["max"]:
            errors.append(f"{path}: longer than {md['max']}")
        pat = md.get("pattern")
        if pat:
            try:
                ok = re.fullmatch(pat, value) is not None
            except re.error:
                ok = True  # a pattern Python cannot compile is left to AWS; never a false reject
            if not ok:
                errors.append(f"{path}: does not match the required pattern")
    elif t in ("integer", "long", "float", "double"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{path}: expected a number")
            return
        if "min" in md and value < md["min"]:
            errors.append(f"{path}: below {md['min']}")
        if "max" in md and value > md["max"]:
            errors.append(f"{path}: above {md['max']}")
    elif t == "boolean":
        if not isinstance(value, bool):
            errors.append(f"{path}: expected true or false")


def validate_config(config: Any) -> List[str]:
    """Errors for `config` against the CreateGuardrail input model ([] when acceptable)."""
    if not isinstance(config, dict):
        return ["config: expected an object"]
    errors: List[str] = []
    shape = create_input_shape()
    bad = sorted(k for k in config if k in _NOT_PORTABLE)
    errors += [f"{k}: not part of a portable configuration" for k in bad]
    # Only members the shape knows are checked below; unknown ones are reported there.
    _check(shape, {k: v for k, v in config.items() if k not in _NOT_PORTABLE}, "", errors)
    if not (set(config) & POLICY_CONFIG_KEYS):
        errors.append("config: a guardrail needs at least one policy block")
    return errors


@dataclass
class ImportReport:
    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    config: Optional[Dict[str, Any]] = None
    digest: Optional[str] = None
    preserved: List[str] = field(default_factory=list)


_ARN_REGION = re.compile(r"^arn:[^:]+:[^:]+:([a-z0-9-]*):(\d{12}|):")


def validate_import(envelope: Any, *, mode: str, name: Optional[str] = None, region: Optional[str] = None) -> ImportReport:
    """Validate an export file for `mode` ('create' or 'replace'). Never touches AWS."""
    errors: List[str] = []
    warnings: List[str] = []
    if mode not in ("create", "replace"):
        return ImportReport(False, ["mode: must be 'create' or 'replace'"])
    if not isinstance(envelope, dict):
        return ImportReport(False, ["envelope: expected an object"])
    if envelope.get("schema") != EXPORT_SCHEMA:
        errors.append(f"schema: expected {EXPORT_SCHEMA!r}")
    config = envelope.get("config")
    if not isinstance(config, dict):
        return ImportReport(False, errors + ["config: missing"])
    config = copy.deepcopy(config)
    if name is not None:
        config["name"] = name
    digest = envelope.get("digest")
    if digest is None:
        warnings.append("digest: the file carries no integrity digest (hand-authored?)")
    elif envelope.get("config") is not None and digest != config_digest(envelope["config"]):
        errors.append("digest: the configuration does not match its digest; the file was changed or damaged after export")
    errors += validate_config(config)

    kms = config.get("kmsKeyId")
    refs = [("kmsKeyId", kms)] if kms else []
    refs += [(f"automatedReasoningPolicyConfig.policies[{i}]", p)
             for i, p in enumerate((config.get("automatedReasoningPolicyConfig") or {}).get("policies") or [])]
    for where, ref in refs:
        m = _ARN_REGION.match(ref) if isinstance(ref, str) else None
        if m and region and m.group(1) and m.group(1) != region:
            errors.append(f"{where}: refers to {m.group(1)} but this guardrail is in {region}")
    if kms:
        warnings.append("kmsKeyId is carried over; the key must exist in the target account and allow Bedrock to use it")
    if config.get("crossRegionConfig"):
        warnings.append("crossRegionConfig is carried over; the guardrail profile must exist in the target account")
    preserved = [k for k in ("kmsKeyId", "crossRegionConfig", "automatedReasoningPolicyConfig") if config.get(k)]
    ok = not errors
    return ImportReport(ok, errors, warnings, config if ok else None, config_digest(config) if ok else None, preserved)


# ───────────────────────── merge a template over the current configuration ─────────────────────────

#: Per list member: (identity key, members the TEMPLATE MODEL controls). Every other member
#: of an existing item (inputAction, outputEnabled, modalities, ...) belongs to AWS and is
#: carried over, because UpdateGuardrail deletes whatever it is not resent.
_CONTROLLED: Dict[Tuple[str, str], Tuple[str, frozenset]] = {
    ("topicPolicyConfig", "topicsConfig"): ("name", frozenset({"name", "definition", "examples", "type"})),
    ("contentPolicyConfig", "filtersConfig"): ("type", frozenset({"type", "inputStrength", "outputStrength"})),
    ("wordPolicyConfig", "wordsConfig"): ("text", frozenset({"text"})),
    ("wordPolicyConfig", "managedWordListsConfig"): ("type", frozenset({"type"})),
    ("sensitiveInformationPolicyConfig", "piiEntitiesConfig"): ("type", frozenset({"type", "action"})),
    ("sensitiveInformationPolicyConfig", "regexesConfig"): ("name", frozenset({"name", "pattern", "description", "action"})),
    ("contextualGroundingPolicyConfig", "filtersConfig"): ("type", frozenset({"type", "threshold"})),
}
#: Template model blocks: the template decides whether these exist at all.
_TEMPLATE_BLOCKS = frozenset({
    "topicPolicyConfig", "contentPolicyConfig", "wordPolicyConfig",
    "sensitiveInformationPolicyConfig", "contextualGroundingPolicyConfig",
})
_REPRESENTABLE = {
    ("contentPolicyConfig", "filtersConfig", "type"): {"HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT", "PROMPT_ATTACK"},
    ("topicPolicyConfig", "topicsConfig", "type"): {"DENY"},
    ("wordPolicyConfig", "managedWordListsConfig", "type"): {"PROFANITY"},
    ("contextualGroundingPolicyConfig", "filtersConfig", "type"): {"GROUNDING", "RELEVANCE"},
}


def unrepresentable(current: Dict[str, Any]) -> List[str]:
    """Items of the current guardrail the template model cannot hold. Updating from the
    template would delete them, so the caller refuses instead."""
    from models.guardrail import PiiEntityType

    pii_ok = {e.value for e in PiiEntityType}
    out: List[str] = []
    for (block, member, key), allowed in _REPRESENTABLE.items():
        for item in (current.get(block) or {}).get(member) or []:
            if item.get(key) not in allowed:
                out.append(f"{block}.{member}[{key}={item.get(key)}]")
    for item in (current.get("sensitiveInformationPolicyConfig") or {}).get("piiEntitiesConfig") or []:
        if item.get("type") not in pii_ok:
            out.append(f"sensitiveInformationPolicyConfig.piiEntitiesConfig[type={item.get('type')}]")
    return out


def merge_over_current(template: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """The full replacement to send: the template's intent, plus everything the template
    model cannot express, taken from the current DRAFT."""
    out = copy.deepcopy(template)
    # The template has no field for the blocked messages, so its builder writes a generic
    # one. An operator's own wording in AWS is not the template's to overwrite.
    for k in ("blockedInputMessaging", "blockedOutputsMessaging"):
        if current.get(k):
            out[k] = current[k]
    for k, v in current.items():
        if k not in _TEMPLATE_BLOCKS and k not in out and k not in _SCALARS:
            out[k] = copy.deepcopy(v)  # kmsKeyId, crossRegionConfig, automatedReasoningPolicyConfig, ...
    for block in _TEMPLATE_BLOCKS & set(out) & set(current):
        mine, theirs = out[block], current[block]
        for member, v in theirs.items():
            spec = _CONTROLLED.get((block, member))
            if spec is None:
                if member not in mine:
                    mine[member] = copy.deepcopy(v)  # tierConfig and any block-level setting
                continue
            key, controlled = spec
            existing = {i.get(key): i for i in v}
            for item in mine.get(member, []):
                old = existing.get(item.get(key))
                if old:
                    for m, val in old.items():
                        if m not in controlled and m not in item:
                            item[m] = copy.deepcopy(val)
    return out
