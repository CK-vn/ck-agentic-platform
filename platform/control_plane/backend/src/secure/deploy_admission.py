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

from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

from fastapi import HTTPException

from . import commands

ACTION_DEPLOY = "application:deploy"
ACTION_DELETE = "application:delete"
DEPLOYMENT_ACTIONS = (ACTION_DEPLOY, ACTION_DELETE)


class NotAdmitted(RuntimeError):
    """A deployment side effect was attempted without a claimed approval lease."""


@dataclass
class _Admission:
    intent_id: str
    lease_id: str
    action: str
    effects: bool = False


_current: ContextVar[Optional[_Admission]] = ContextVar("ck_deployment_admission", default=None)


def _verify(intent_id: str, lease_id: str, action: str) -> None:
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
    ):
        raise NotAdmitted("no claimed approval lease covers this deployment side effect")


def require(actions: Tuple[str, ...] = DEPLOYMENT_ACTIONS) -> None:
    """Raise NotAdmitted unless the current call runs under a claimed lease for `actions`."""
    adm = _current.get()
    if adm is None or adm.action not in actions:
        raise NotAdmitted("deployment side effects require a claimed approval lease")
    _verify(adm.intent_id, adm.lease_id, adm.action)
    adm.effects = True


Executor = Callable[["commands.ExecutionLease"], Dict[str, Any]]


def _admitted(execute: Executor) -> Executor:
    def run(lease: "commands.ExecutionLease") -> Dict[str, Any]:
        try:
            _verify(lease.intent_id, lease.lease_id, lease.action)
        except NotAdmitted as exc:
            raise commands.DefinitiveFailure(str(exc), status_code=409) from None
        adm = _Admission(lease.intent_id, lease.lease_id, lease.action)
        token = _current.set(adm)
        try:
            return execute(lease)
        except HTTPException as exc:
            if not adm.effects:  # refused before the first side effect: nothing was written
                raise commands.DefinitiveFailure(str(exc.detail), status_code=exc.status_code) from None
            raise
        except NotAdmitted as exc:
            raise commands.DefinitiveFailure(str(exc), status_code=409) from None
        finally:
            _current.reset(token)

    return run


RevisionFn = Callable[[Dict[str, Any]], str]
_OPS: Dict[str, Tuple[Executor, RevisionFn]] = {}


def register_op(op: str, execute: Executor, revision: RevisionFn) -> None:
    """Declare one way to deploy (`payload["op"] == op`) under `application:deploy`."""
    _OPS[op] = (execute, revision)


def op_revision(payload: Dict[str, Any]) -> str:
    return _OPS[payload["op"]][1](payload)


def _execute_deploy(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    return _OPS[lease.payload["op"]][0](lease)


def register_delete(execute: Executor, revision: RevisionFn) -> None:
    commands.register_executor(ACTION_DELETE, _admitted(execute), revision)


commands.register_executor(ACTION_DEPLOY, _admitted(_execute_deploy), op_revision)
