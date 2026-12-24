"""Deployment admission: no deployment side effect without a claimed approval lease (F1).

Every route that deploys (`/deployments`, LLM Gateway, Foundry, Foundry-from-git, App
Factory, Frontier Agents) runs its side effects inside ONE executor registered here for
`application:deploy` (and `application:delete` for destroy). `secure.commands.dispatch`
calls that executor only after `claim_execution` won the single-use lease. The executor
is wrapped by `_admitted`, which re-reads the DURABLE approval row and requires it to be
`approved`, `execution_state == claimed` and carrying this exact `lease_id`/action before
it opens an admission context for the current call.

Side-effect points (`DeploymentService.create_deployment`, Foundry gateway-key and
Langfuse provisioning, redeploy/destroy repackaging) call `require()`. It refuses when no
admission context is open and re-checks the durable claim at that moment, so a direct
call, a boolean, a forged context object or a stale lease cannot reach Secrets Manager,
S3, DynamoDB, LiteLLM or Step Functions. The context lives in a ContextVar owned by this
module; even code that sets it directly still needs a real claimed lease row to pass the
durable check.

`_admitted` also tracks whether any side effect started: an HTTPException from the
executor BEFORE the first `require()` is a definitive no-write failure (recorded
`failed`); after it, the exception propagates and `dispatch` records `unknown`
(reconcile, never re-run).
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

from fastapi import HTTPException

from . import commands

ACTION_DEPLOY = "application:deploy"
ACTION_DELETE = "application:delete"
DEPLOYMENT_ACTIONS = (ACTION_DEPLOY, ACTION_DELETE)
#: The guardrail rollout redeploys the gateway's EXISTING deployment (secure.guardrails,
#: `guardrail:deploy` op=rollout). It is admitted only for that one deployment, never as a
#: general deploy permission: see `rollout()`.
ACTION_GUARDRAIL_DEPLOY = "guardrail:deploy"
ROLLOUT_OP = "rollout"
#: Who may repackage an existing deployment and start its pipeline (`redeploy_now`).
REDEPLOY_ACTIONS = (ACTION_DEPLOY, ACTION_GUARDRAIL_DEPLOY)


class NotAdmitted(RuntimeError):
    """A deployment side effect was attempted without a claimed approval lease."""


@dataclass
class _Admission:
    intent_id: str
    lease_id: str
    action: str
    effects: bool = False
    #: When set, the claimed command names exactly this existing deployment and no other
    #: deployment may be touched under it (redeploy, destroy, guardrail rollout).
    deployment_id: Optional[str] = None
    revision: str = ""


_current: ContextVar[Optional[_Admission]] = ContextVar("ck_deployment_admission", default=None)


def _verify(intent_id: str, lease_id: str, action: str, *, deployment_id: Optional[str] = None,
            revision: str = "") -> dict:
    try:
        row = commands.get_intent(intent_id).row
    except commands.CommandError as exc:
        raise NotAdmitted(f"approval lease could not be verified ({exc.code})") from None
    if (
        row.get("status") != commands.APPROVED
        or row.get("execution_state") != commands.EXEC_CLAIMED
        or not lease_id
        or row.get("lease_id") != lease_id
        or row.get("command_action") != action
        or (revision and row.get("command_revision") != revision)
    ):
        raise NotAdmitted("no claimed approval lease covers this deployment side effect")
    if deployment_id is not None and commands.payload_of(row).get("deployment_id") != deployment_id:
        raise NotAdmitted("the claimed approval lease is for a different deployment")
    return row


def require(actions: Tuple[str, ...] = DEPLOYMENT_ACTIONS, *, deployment_id: Optional[str] = None) -> None:
    """Raise NotAdmitted unless the current call runs under a claimed lease for `actions`.

    `deployment_id`: the existing deployment this side effect touches. When the admitted
    command is bound to one deployment (redeploy, destroy, guardrail rollout), any other
    deployment is refused."""
    adm = _current.get()
    if adm is None or adm.action not in actions:
        raise NotAdmitted("deployment side effects require a claimed approval lease")
    if deployment_id is not None and deployment_id != adm.deployment_id:
        # Touching an EXISTING deployment needs a command bound to exactly that one: a
        # create (unbound) or another deployment's lease is not enough.
        raise NotAdmitted("the claimed approval lease is not for this deployment")
    _verify(adm.intent_id, adm.lease_id, adm.action, deployment_id=adm.deployment_id, revision=adm.revision)
    adm.effects = True


Executor = Callable[["commands.ExecutionLease"], Dict[str, Any]]


def _admitted(execute: Executor) -> Executor:
    def run(lease: "commands.ExecutionLease") -> Dict[str, Any]:
        try:
            _verify(lease.intent_id, lease.lease_id, lease.action)
        except NotAdmitted as exc:
            raise commands.DefinitiveFailure(str(exc), status_code=409) from None
        bound = (lease.payload or {}).get("deployment_id")
        adm = _Admission(lease.intent_id, lease.lease_id, lease.action,
                         deployment_id=str(bound) if bound else None, revision=lease.revision)
        token = _current.set(adm)
        try:
            return execute(lease)
        except HTTPException as exc:
            if not adm.effects:  # refused before the first side effect: nothing was written
                raise commands.DefinitiveFailure(str(exc.detail), status_code=exc.status_code) from None
            raise
        except NotAdmitted as exc:
            if not adm.effects:
                raise commands.DefinitiveFailure(str(exc), status_code=409) from None
            # A LATER re-check failed after an earlier write: the outcome is unknown (dispatch
            # records `unknown`; reconcile, never re-run). Never reported as "nothing written".
            raise
        finally:
            _current.reset(token)

    return run


@contextmanager
def rollout(lease: "commands.ExecutionLease", deployment_id: str):
    """Admit ONE guardrail rollout redeploy of `deployment_id` (secure.guardrails).

    Narrow by construction: the durable row must be a claimed `guardrail:deploy` with
    `payload.op == "rollout"`, the same lease and revision, target == the payload's
    integration id, and `payload.deployment_id == deployment_id`. Inside, only
    `redeploy_now` for that deployment passes `require`; creating a deployment, keys or
    any other deployment is refused. NotAdmitted before the first effect becomes a
    definitive no-write failure; after it, it propagates (unknown)."""
    if lease.action != ACTION_GUARDRAIL_DEPLOY or (lease.payload or {}).get("op") != ROLLOUT_OP:
        raise commands.DefinitiveFailure("not a guardrail rollout lease", status_code=409)
    try:
        row = _verify(lease.intent_id, lease.lease_id, ACTION_GUARDRAIL_DEPLOY, deployment_id=deployment_id,
                      revision=lease.revision)
        payload = commands.payload_of(row)
        if payload.get("op") != ROLLOUT_OP or row.get("resource_id") != payload.get("integration_id"):
            raise NotAdmitted("the claimed lease does not describe this rollout")
    except NotAdmitted as exc:
        raise commands.DefinitiveFailure(str(exc), status_code=409) from None
    adm = _Admission(lease.intent_id, lease.lease_id, ACTION_GUARDRAIL_DEPLOY, deployment_id=deployment_id,
                     revision=lease.revision)
    token = _current.set(adm)
    try:
        yield adm
    except NotAdmitted as exc:
        if not adm.effects:
            raise commands.DefinitiveFailure(str(exc), status_code=409) from None
        raise
    finally:
        _current.reset(token)


RevisionFn = Callable[[Dict[str, Any]], str]
_OPS: Dict[str, Tuple[Executor, RevisionFn]] = {}


def register_op(op: str, execute: Executor, revision: RevisionFn) -> None:
    """Declare one way to deploy (`payload["op"] == op`) under `application:deploy`."""
    _OPS[op] = (execute, revision)


def op_revision(payload: Dict[str, Any]) -> str:
    return _OPS[payload["op"]][1](payload)


def _execute_deploy(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    """Run the op, after re-reading everything its approval binds.

    `dispatch` compared the revision before it won the claim. Foundation outputs, the active
    gateway, a referenced secret or the Security Agent singleton can change in between, so
    the comparison is repeated here, where nothing has been written yet and nothing else can
    claim this approval. Changed or unreadable is a definitive no-effect failure."""
    execute, revision = _OPS[lease.payload["op"]]
    try:
        unchanged = revision(lease.payload) == lease.revision
    except commands.CommandError as exc:  # a reason written for the user, e.g. the gateway is not ready
        raise commands.DefinitiveFailure(
            f"requires_new_approval: {exc.message} Nothing was written; request a new approval",
            status_code=409) from None
    except Exception as exc:  # noqa: BLE001 - cannot prove the target is unchanged: do not run
        raise commands.DefinitiveFailure(
            f"requires_new_approval: the approved target could not be confirmed ({type(exc).__name__}); "
            "nothing was written, request a new approval", status_code=409) from None
    if not unchanged:
        raise commands.DefinitiveFailure(
            "requires_new_approval: the target changed after approval; nothing was written, "
            "request a new approval", status_code=409)
    return execute(lease)


def register_delete(execute: Executor, revision: RevisionFn) -> None:
    commands.register_executor(ACTION_DELETE, _admitted(execute), revision)


commands.register_executor(ACTION_DEPLOY, _admitted(_execute_deploy), op_revision)
