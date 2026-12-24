"""Scoped virtual-key references for gateway inference jobs (Secure T09).

A gateway inference job needs the actor's OWN scoped virtual key at run time, in a worker, long after the
request that created the job. The key therefore cannot ride in a queue message, an approval row, a job row,
an S3 payload or a log. It lives where Secure already keeps write-only inputs: one Secrets Manager secret under
`ck-secure-input/` (`secure.secrets`), tagged with the owner and the kind, and a job carries only that secret's
ARN. Nothing in this module returns a key to a serializer; the plaintext exists only inside a function frame.

What is verified, and where:

* ADMISSION and approval-claim time (the API, which already holds the gateway admin credentials for key
  lifecycle): the reference is scoped to this actor and kind (`verify_reference_scope`); the key's hash is read
  from LiteLLM (`/key/info`, the authoritative record, never the client's claims) and must be an ACTIVE key CK
  issued (`ck_managed`), for THIS integration (`ck_integration_id`), owned by THIS actor (`ck_owner`), with an
  explicit non-empty model allowlist that contains the requested model, a positive budget with headroom, and
  request and token limits. Wildcard allowlists (`all-proxy-models`, `*`) and unbounded keys are refused.
* RUN time (the worker, which has NO gateway admin credential and never reads a master key): the reference scope is
  re-checked and the key is used only against its own integration's endpoint. A key revoked, expired, over budget or
  not allowed for the model is refused by the gateway itself (401/403/budget) and the run stops (`key_rejected`).

Cleanup: every reference is ledgered (`KEYREF` rows). A reference that never became part of a job (approval denied,
expired or never given) is deleted after `keyref_stage_ttl_s`; one attached to a job is deleted when the job is final.
Deletion is `DeleteSecret` with a recovery window, retried by the scheduled sweep and bounded per pass.
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timedelta
from typing import Any, Dict, Mapping, Optional

from . import validation as val
from .access import same_principal
from .gateway import CK_INTEGRATION, CK_MANAGED, CK_OWNER, key_state, metadata_of, remaining_seconds

logger = logging.getLogger(__name__)

KEYREF_PK = "KEYREF"
MAX_SWEEP = 25
RECOVERY_DAYS = 7
_WILDCARD_MODELS = frozenset({"*", "all-proxy-models", "all-team-models", "all-org-models"})
_KEY_PLAINTEXT = re.compile(r"^\S{8,512}$")


class KeyRefusal(Exception):
    """The key is not acceptable for this run. `code` is machine readable; nothing here carries key material."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def key_id_of(plaintext: str) -> str:
    """LiteLLM's key identity (`token`): the SHA-256 of the key. Not a secret and not reversible."""
    return hashlib.sha256(plaintext.encode()).hexdigest()


def _ref_sk(arn: str) -> str:
    return "REF#" + hashlib.sha256(arn.encode()).hexdigest()[:40]


# --------------------------------------------------------------------------- staging


def stage(d: Any, principal_obj: Any, virtual_key: str, *, region: str) -> Dict[str, Any]:
    """Store `virtual_key` as a write-only input and ledger the reference. Returns the reference, never the key.

    `principal_obj` is a verified `secure.access.AuthorizedActor` (the route resolves it from the token)."""
    from . import secrets as sec

    if not isinstance(virtual_key, str) or not _KEY_PLAINTEXT.match(virtual_key):
        raise KeyRefusal(400, "virtual_key_invalid", "a virtual key is required")
    try:
        ref = sec.store_secret_input(principal_obj, val.GATEWAY_KEY_KIND, virtual_key, json_field="value", region=region)
    except sec.SecretInputError as exc:
        raise KeyRefusal(400, "virtual_key_invalid", str(exc)) from None
    except sec.SecretStoreError:
        raise KeyRefusal(503, "key_store_unavailable", "the key could not be stored; nothing was created") from None
    actor = principal_obj
    row = {"arn": ref.secret_arn, "owner": actor.principal, "state": "staged", "staged_at": d.now().isoformat(), "job_id": None}
    try:
        d.store.put(KEYREF_PK, _ref_sk(ref.secret_arn), row)
    except Exception:  # noqa: BLE001 - an unledgered secret could never be cleaned up: delete it now rather than orphan it
        _delete_now(d, ref.secret_arn, region)
        raise KeyRefusal(503, "ops_store_unavailable", "the key reference could not be recorded; nothing was kept") from None
    return {"key_reference": ref.secret_arn, "expires_in_s": d.config.keyref_stage_ttl_s,
            "note": "Use this reference in a validation run within the stated time or it is deleted."}


def _delete_now(d: Any, arn: str, region: str) -> bool:
    try:
        d.delete_secret(arn, region)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("could not delete a staged key reference: %s", type(exc).__name__)
        return False


# --------------------------------------------------------------------------- verification


def read_key(d: Any, arn: str, owner: str, region: str) -> str:
    """Plaintext of a scoped reference, for use inside ONE function frame. Scope is verified first."""
    return d.read_key(arn, owner, region)


def verify_for_run(d: Any, binding: Any, *, principal: str, key_ref: str, model: str, region: str) -> Dict[str, Any]:
    """Authoritative check of the actor's key for one integration and model. Returns non-secret facts.

    Raises KeyRefusal. The returned dict is safe to put in an approval payload and a job row: the key's hash
    (an identifier, not a secret), alias, model allowlist, budget bounds and expiry. Never the key."""
    try:
        plaintext = read_key(d, key_ref, principal, region)
    except Exception as exc:  # noqa: BLE001 - scope failures, missing secret and store errors all mean "not usable"
        code = getattr(exc, "code", None) or "key_reference_unusable"
        raise KeyRefusal(403 if "scope" in str(exc).lower() else 503, code, "the key reference could not be used by this actor") from None
    key_id = key_id_of(plaintext)
    del plaintext
    return verify_known(d, binding, principal=principal, key_id=key_id, model=model)


def verify_known(d: Any, binding: Any, *, principal: str, key_id: str, model: str) -> Dict[str, Any]:
    from .clients import VendorFailure

    try:
        info = d.gateway_admin(binding).key_info(key_id)
    except VendorFailure as exc:
        raise KeyRefusal(503, f"key_state_unavailable:{exc.code}", "the gateway could not confirm this key; nothing was done") from None
    if info is None:
        raise KeyRefusal(404, "key_not_found", "the gateway does not know this key")
    md = metadata_of(info)
    if md.get(CK_MANAGED) is not True or md.get(CK_INTEGRATION) != binding.id:
        raise KeyRefusal(403, "key_not_for_this_integration", "this key was not issued by CK for this integration")
    owner = md.get(CK_OWNER)
    if not (isinstance(owner, str) and same_principal(owner, principal)):
        raise KeyRefusal(403, "key_not_owned", "this key belongs to another user")
    now = d.now()
    if key_state(info, now) != "active":
        raise KeyRefusal(409, "key_not_active", "this key is expired, blocked or revoked")
    models = [m for m in (info.get("models") or []) if isinstance(m, str)]
    if not models or any(m in _WILDCARD_MODELS or "*" in m for m in models):
        raise KeyRefusal(409, "key_allowlist_not_explicit", "the key needs an explicit model allowlist, not a wildcard or an empty list")
    if model not in models:
        raise KeyRefusal(409, "model_not_allowed", "the key does not allow this model")
    budget, spend = info.get("max_budget"), info.get("spend") or 0
    if not isinstance(budget, (int, float)) or isinstance(budget, bool) or budget <= 0 or float(spend) >= float(budget):
        raise KeyRefusal(409, "key_budget_unavailable", "the key has no budget headroom")
    if not info.get("rpm_limit") or not info.get("tpm_limit"):
        raise KeyRefusal(409, "key_limits_missing", "the key has no request and token limits")
    remaining = remaining_seconds(info, now)
    return {"key_id": key_id, "alias": str(info.get("key_alias") or "")[:64], "models": sorted(models),
            "max_budget": float(budget), "budget_duration": info.get("budget_duration"), "rpm_limit": int(info["rpm_limit"]),
            "tpm_limit": int(info["tpm_limit"]), "expires": str(info.get("expires") or ""), "lifetime_s": remaining}


def revision_facts(d: Any, binding: Any, *, principal: str, key_id: str, model: str) -> Dict[str, Any]:
    """The stable part of the key's facts, for the approval revision. A change (revoked, narrowed, re-budgeted)
    changes the revision, so an approval for the old key cannot be claimed."""
    f = verify_known(d, binding, principal=principal, key_id=key_id, model=model)
    return {k: f[k] for k in ("key_id", "models", "max_budget", "budget_duration", "rpm_limit", "tpm_limit", "expires")}


# --------------------------------------------------------------------------- ledger


def attach(d: Any, arn: str, job_id: str) -> None:
    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x.get("state") != "staged" and x.get("job_id") == job_id:
            return None
        x.update(state="attached", job_id=job_id)
        return x

    d.store.cas(KEYREF_PK, _ref_sk(arn), m)


def release_for_job(d: Any, arn: Optional[str]) -> None:
    """A job is final: its key reference is due for deletion. Marked here, deleted by the next sweep (or now)."""
    if not arn:
        return

    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x.get("state") in ("due", "deleted"):
            return None
        x["state"] = "due"
        return x

    d.store.cas(KEYREF_PK, _ref_sk(arn), m)


def sweep(d: Any, *, region: str, job_state: Any) -> Dict[str, int]:
    """Delete references that are due. Bounded per pass. A delete that fails stays in the ledger for the next pass.

    * staged and older than the stage window: never used, delete;
    * attached to a job that is final (or gone): delete;
    * due: delete."""
    out = {"examined": 0, "deleted": 0, "failed": 0}
    now = d.now()
    for row in d.store.query(KEYREF_PK, "REF#", limit=MAX_SWEEP * 4):
        if out["examined"] >= MAX_SWEEP:
            break
        state = row.get("state")
        if state == "deleted":
            d.store.delete(KEYREF_PK, row["sk"])
            continue
        due = state == "due"
        if state == "staged":
            staged = datetime.fromisoformat(row["staged_at"])
            due = now - staged >= timedelta(seconds=d.config.keyref_stage_ttl_s)
        elif state == "attached":
            due = job_state(row.get("job_id")) in (None, "final")
        if not due:
            continue
        out["examined"] += 1
        if _delete_now(d, row["arn"], region):
            def done(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                x["state"] = "deleted"
                return x

            d.store.cas(KEYREF_PK, row["sk"], done)
            out["deleted"] += 1
        else:
            out["failed"] += 1
    return out
