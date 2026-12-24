"""One pipeline execution at a time for each Terraform state or set of fixed resource names.

A lease is a row in the deployments table (`STATE#<key>` / `LOCK`), claimed with one conditional
write before an execution starts and released by the state machine when the build is over. It has
no expiry: when nobody can tell whether work is still running it stays held, and an operator
releases it after looking (`python -m cli.state_locks`, docs/secure-teardown-runbook.md).

The record of the deployment being worked on carries the same token (`lifecycle_token`). Every
write of the state machine is conditional on it, so a late or repeated completion cannot
overwrite, confirm or release anything that a newer run owns.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from botocore.exceptions import ClientError

from models.deployment import Deployment, DeploymentStatus
from services import teardown

logger = logging.getLogger(__name__)

SK = "LOCK"

#: Fixed resource names: one deployment of the template at a time in the whole account.
_FIXED = frozenset({"agent-safety", "case-management", "market-surveillance", "kyc-governance-insights"})
#: Everything these create is named after the deployment id.
_PER_DEPLOYMENT = frozenset({"agentcore-in-a-box", "sales-recommend", "foundation-stack", "llm-gateway"})

#: Another record in one of these states owns the resources under its key.
_OWNS = frozenset({
    DeploymentStatus.VALIDATING.value, DeploymentStatus.PACKAGING.value, DeploymentStatus.DEPLOYING.value,
    DeploymentStatus.VERIFYING.value, DeploymentStatus.DEPLOYED.value, DeploymentStatus.DESTROYING.value,
})

#: StartExecution rejections that mean no execution exists, when no earlier attempt was made.
_NEVER_STARTED = frozenset({
    "AccessDeniedException", "InvalidArn", "InvalidExecutionInput", "InvalidName", "KmsAccessDeniedException",
    "StateMachineDeleting", "StateMachineDoesNotExist", "ValidationException",
})

_HOLDER = ("holder_token", "holder_deployment_id", "holder_action", "holder_execution_name",
           "holder_state_machine_arn", "holder_execution_arn", "holder_build_id", "acquired_at")


class StateLockRefused(Exception):
    """Nothing was started. `detail` is the machine-readable refusal."""

    def __init__(self, detail: Dict[str, Any]):
        super().__init__(detail["message"])
        self.detail = detail


@dataclass(frozen=True)
class Lease:
    key: str
    token: str
    deployment_id: str
    table: Any

    @contextmanager
    def unless_started(self):
        """Release if the block raises. Only for work that comes before the start."""
        try:
            yield
        except Exception:
            release(self.table, self.key, self.token)
            raise


def _slug(value: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "-", value.lower())).strip("-")


def lock_key(template_id: str, deployment_id: str, deployment_name: str, parameters: Dict[str, Any],
             region: str) -> Tuple[str, bool]:
    """(key, owned). `owned`: a live record holds the resources under this key, so no second one
    may be deployed. Otherwise the key only stops two runs from overlapping.

    The names mirror what each template's scripts derive; a test lists every shipped template."""
    parameters = parameters or {}
    project = str(parameters.get("project_name") or "")
    if template_id.startswith((teardown.FOUNDRY, "app-factory-")):
        use_case, framework = parameters.get("USE_CASE_ID"), parameters.get("FRAMEWORK")
        if use_case and framework:
            return f"foundry/{use_case}/{framework}", True
    if template_id in _FIXED:
        return template_id, True
    if template_id in _PER_DEPLOYMENT:
        return deployment_key(deployment_id), True
    if template_id == "merchant-onboarding":
        return f"{template_id}/{(project or template_id).lower()}", True
    if template_id == "ai-eval-platform":
        return f"{template_id}/{_slug(project or deployment_name or 'ai-eval-fsi')}", True
    if template_id == "shopping-concierge-agent":
        amplify = re.sub(r"[^a-z0-9]", "", (project or "shopping").lower())[:14]
        return f"{template_id}/{amplify}", True
    if template_id == "secure-agentcore-app":
        # Stacks are per deployment, but a teardown empties staging buckets all of them share.
        return f"{template_id}/{region}", False
    return f"template/{template_id}", True


def _key_of(d: Deployment) -> Tuple[str, bool]:
    return lock_key(str(d.template_id), d.deployment_id, d.deployment_name or "", d.parameters or {},
                    d.aws_region or "")


def _row_key(key: str) -> Dict[str, str]:
    return {"pk": f"STATE#{key}", "sk": SK}


def _busy(key: str, row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "code": "state_busy",
        "message": "Another run that works on the same resources has not finished, or its outcome is unknown. "
                   "Nothing was started. Wait for it, or reconcile it (docs/secure-teardown-runbook.md).",
        "state": key, "held_by": row.get("holder_deployment_id"), "action": row.get("holder_action"),
    }


def _owners(svc: Any, key: str, deployment_id: str, action: str) -> List[str]:
    """Other records whose resources a run of `deployment_id` would take over or remove."""
    found = []
    for r in teardown.all_records(svc):
        if r.deployment_id == deployment_id or _key_of(r)[0] != key:
            continue
        status = teardown.status_of(r)
        if action == "destroy":
            if status not in teardown._NOT_LIVE:
                found.append(r.deployment_id)
        # A deploy adopts the state, so whatever a build may have made for another record is its
        # own until that record is destroyed, however the record's last run ended.
        elif status != DeploymentStatus.DESTROYED.value and (status in _OWNS or r.build_id):
            found.append(r.deployment_id)
    return sorted(found)


def _in_use(key: str, sharing: List[str]) -> Dict[str, Any]:
    return {
        "code": "state_in_use",
        "message": "Another deployment owns the resources this run would create or remove, so nothing was started. "
                   "Destroy it first, or see docs/secure-teardown-runbook.md.",
        "state": key, "sharing": sharing,
    }


def check(svc: Any, *, template_id: str, deployment_id: str, deployment_name: str, parameters: Dict[str, Any],
          region: str, action: str) -> Optional[Dict[str, Any]]:
    """Read-only: what `admit` would refuse now. For preflights; `admit` is what enforces it."""
    key, owned = lock_key(template_id, deployment_id, deployment_name, parameters, region)
    row = svc.table.get_item(Key=_row_key(key), ConsistentRead=True).get("Item") or {}
    if row.get("holder_token"):
        return _busy(key, row)
    sharing = _owners(svc, key, deployment_id, action) if owned else []
    return _in_use(key, sharing) if sharing else None


def check_record(svc: Any, deployment: Deployment, action: str) -> Optional[Dict[str, Any]]:
    return check(svc, template_id=str(deployment.template_id), deployment_id=deployment.deployment_id,
                 deployment_name=deployment.deployment_name or "", parameters=deployment.parameters or {},
                 region=deployment.aws_region or "", action=action)


def deployment_key(deployment_id: str) -> str:
    """The lease of a deployment whose state is its own (foundation-stack, llm-gateway). It names
    the deployment, not a Terraform state key, so moving a state file does not change it."""
    return f"deployment/{deployment_id}"


def claim(table: Any, key: str, *, deployment_id: str, action: str) -> str:
    """Take the lease with one conditional write and return its token, or raise `StateLockRefused`.

    An offline procedure that touches a state (a migration) holds it through this, with an
    `action` other than `deploy` / `destroy`: the pipeline is then refused, and `cli.state_locks`
    never releases it. Release with `release(table, key, token)` once the work is verified."""
    token = uuid.uuid4().hex
    try:
        table.update_item(
            Key=_row_key(key),
            UpdateExpression="SET holder_token = :t, holder_deployment_id = :d, holder_action = :a, acquired_at = :now",
            ConditionExpression="attribute_not_exists(holder_token)",
            ExpressionAttributeValues={":t": token, ":d": deployment_id, ":a": action,
                                       ":now": datetime.utcnow().isoformat()})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        row = table.get_item(Key=_row_key(key), ConsistentRead=True).get("Item") or {}
        raise StateLockRefused(_busy(key, row)) from None
    return token


def admit(svc: Any, deployment: Deployment, *, action: str) -> Lease:
    """Claim the lease for one run of `deployment`, or raise `StateLockRefused`."""
    key, owned = _key_of(deployment)
    token = claim(svc.table, key, deployment_id=deployment.deployment_id, action=action)
    lease = Lease(key, token, deployment.deployment_id, svc.table)
    try:
        # Under the lease: no other run can become an owner between this read and the start.
        sharing = _owners(svc, key, deployment.deployment_id, action) if owned else []
        if sharing:
            raise StateLockRefused(_in_use(key, sharing))
        svc.table.update_item(
            Key={"pk": f"DEPLOY#{deployment.deployment_id}", "sk": "META"},
            UpdateExpression="SET lifecycle_token = :t REMOVE destroy_confirmed_at",
            ExpressionAttributeValues={":t": token})
    except Exception:
        release(svc.table, key, token)
        raise
    # The caller saves this object again after the start; it must not put the old values back.
    deployment.lifecycle_token, deployment.destroy_confirmed_at = token, None
    return lease


def release(table: Any, key: str, token: str) -> bool:
    """Release the lease if `token` still holds it."""
    try:
        table.update_item(Key=_row_key(key), UpdateExpression="REMOVE " + ", ".join(_HOLDER),
                          ConditionExpression="holder_token = :t", ExpressionAttributeValues={":t": token})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        return False
    return True


def _never_started(exc: BaseException) -> bool:
    """Only a rejection of the first attempt proves that no execution exists. A timeout, a server
    error, a retried call or an existing name may each have a running execution behind it."""
    if not isinstance(exc, ClientError):
        return False
    retried = (exc.response.get("ResponseMetadata") or {}).get("RetryAttempts")
    return not retried and exc.response["Error"]["Code"] in _NEVER_STARTED


def start(sfn_client: Any, svc: Any, deployment: Deployment, *, action: str, state_machine_arn: str, name: str,
          sf_input: Dict[str, Any], lease: Optional[Lease] = None) -> Dict[str, Any]:
    """The only way to start the deployment pipeline. `lease`: one `admit` already returned."""
    lease = lease or admit(svc, deployment, action=action)
    try:
        payload = json.dumps({**sf_input, "state_lock_key": lease.key, "state_lock_token": lease.token})
        lease.table.update_item(
            Key=_row_key(lease.key),
            UpdateExpression="SET holder_execution_name = :n, holder_state_machine_arn = :m",
            ConditionExpression="holder_token = :t",
            ExpressionAttributeValues={":n": name, ":m": state_machine_arn, ":t": lease.token})
    except Exception:
        release(lease.table, lease.key, lease.token)
        raise
    try:
        return sfn_client.start_execution(stateMachineArn=state_machine_arn, name=name, input=payload)
    except Exception as exc:
        if _never_started(exc):
            release(lease.table, lease.key, lease.token)
        else:
            logger.warning("Start of %s is unknown; the lease on %s stays held", name, lease.key)
        raise
