"""Which of a build's outputs the backend may act on with its own rights.

The build writes `outputs`, so a value is used only if it belongs to the record: the right shape,
in the record's account and region, and named by no other deployment. Records that share a state
lease (`services.state_lock`) share their resources. A claim is given up only by a confirmed
destroy, so two records that name one resource are both refused.

`infrastructure/modules/deployment_success_hook` holds a copy of the runtime rule: it cannot
import the backend.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Optional, Tuple

from core import aws_clients
from core.config import settings
from core.deployment_outputs import RUNTIME_ARN_OUTPUT_KEYS
from models.deployment import DeploymentStatus
from services import state_lock, teardown

LOG_ROOT = "/aws/vendedlogs/bedrock-agentcore/"
UNKNOWN_ACCOUNT = "unknown"
_RUNTIME_ID = r"[A-Za-z][A-Za-z0-9_-]*"
_RUNTIME_ARN = re.compile(rf"arn:aws[a-z-]*:bedrock-agentcore:([a-z0-9-]*):(\d{{12}}):runtime/({_RUNTIME_ID})")
#: `applications/fsi_foundry/foundations/iac/shared/s3.tf`; only a Foundry build creates one.
_FOUNDRY_DATA_BUCKET = re.compile(r"ava-[a-z0-9-]+-data-[a-z0-9-]+-[0-9a-f]{8}")
_FOUNDRY_TEMPLATES = (teardown.FOUNDRY, "app-factory-")


class NotOwned(Exception):
    def __init__(self, what: str):
        message = f"The {what} this build reported does not belong to this deployment, so nothing was done with it."
        super().__init__(message)
        self.detail = {"code": "output_not_owned", "message": message}


def _current_account() -> str:
    return aws_clients.client("sts", None).get_caller_identity()["Account"]


def _reserved(name: str) -> bool:
    """Named like the control plane's own resources: no deployment's, recorded or not. The build
    boundary keeps every build off these names (`modules/build_authority`)."""
    approval = str(getattr(settings, "SERVICE_APPROVAL_AGENT_RUNTIME_ARN", "") or "")
    if approval and name == approval.rsplit("/", 1)[-1]:
        return True
    table = settings.DEPLOYMENTS_TABLE_NAME
    prefix = table.removesuffix("-deployments")
    return prefix != table and name.startswith((prefix, prefix.replace("-", "_")))


def _lineage(record: Any) -> str:
    """Records with the same answer create and destroy the same resources."""
    key, owned = state_lock._key_of(record)
    return key if owned else record.deployment_id


def _gone(record: Any) -> bool:
    return (teardown.status_of(record) == DeploymentStatus.DESTROYED.value
            and bool(getattr(record, "destroy_confirmed_at", None)))


class Ownership:
    """The outputs of one record, checked against every other record (`records`, read when needed).

    Each method returns "" when the build named nothing and raises `NotOwned` when what it named
    is not this deployment's."""

    def __init__(self, record: Any, records: Callable[[], Iterable[Any]]):
        self.record = record
        self.outputs = record.outputs or {}
        self._read, self._records = records, None

    def _account(self, *, target: bool = True) -> str:
        named = (self.record.target_account_id if target else None) or self.record.aws_account
        return named if named and named != UNKNOWN_ACCOUNT else _current_account()

    def _claimed_elsewhere(self, names: Callable[[str], bool]) -> bool:
        if self._records is None:
            self._records = list(self._read())
        mine = _lineage(self.record)
        return any(
            other.deployment_id != self.record.deployment_id and not _gone(other) and _lineage(other) != mine
            and any(isinstance(v, str) and names(v) for v in (other.outputs or {}).values())
            for other in self._records)

    def _not_mine(self, runtime_id: str) -> bool:
        return _reserved(runtime_id) or self._claimed_elsewhere(
            lambda v: v == runtime_id or v.endswith(f"/{runtime_id}") or f":runtime/{runtime_id}/" in v)

    def runtime_arn(self, value: Optional[str]) -> str:
        if not value:
            return ""
        found = _RUNTIME_ARN.fullmatch(str(value))
        if not found:
            raise NotOwned("runtime ARN")
        region, account, runtime_id = found.groups()
        if (region not in ("", self.record.aws_region or settings.AWS_REGION) or account != self._account()
                or self._not_mine(runtime_id)):
            raise NotOwned("runtime ARN")
        return str(value)

    def runtime_id(self) -> str:
        """The one runtime the outputs name, by id or by ARN. They must agree."""
        ids = {self.runtime_arn(self.outputs.get(k)).rsplit("/", 1)[-1]
               for k in RUNTIME_ARN_OUTPUT_KEYS if self.outputs.get(k)}
        named = str(self.outputs.get("agentcore_runtime_id") or "")
        if named:
            if not re.fullmatch(_RUNTIME_ID, named) or self._not_mine(named):
                raise NotOwned("runtime")
            ids.add(named)
        if len(ids) > 1:
            raise NotOwned("runtime")
        return ids.pop() if ids else ""

    def log_group(self) -> str:
        value = str(self.outputs.get("agentcore_log_group_name") or "").strip()
        if not value:
            return ""
        runtime_id = self.runtime_id()
        if not runtime_id or value not in (f"{LOG_ROOT}runtimes/{runtime_id}", f"{LOG_ROOT}{runtime_id}"):
            raise NotOwned("log group")
        return value

    def data_bucket(self) -> Tuple[str, str]:
        """(bucket, account that must own it) for test data."""
        own = self.record.s3_bucket if self.record.s3_bucket != UNKNOWN_ACCOUNT else ""
        named = str(self.outputs.get("s3_data_bucket") or self.outputs.get("s3_bucket") or "")
        if not named or named == own:
            # The bucket the platform created for this deployment, in the platform's account.
            return (own, self._account(target=False)) if own else ("", "")
        if (not str(self.record.template_id).startswith(_FOUNDRY_TEMPLATES)
                or not _FOUNDRY_DATA_BUCKET.fullmatch(named) or _reserved(named)
                or self._claimed_elsewhere(lambda v: v == named)):
            raise NotOwned("data bucket")
        return named, self._account()

    def source_zip(self) -> Tuple[str, str]:
        key = str(self.outputs.get("source_zip_key") or "")
        if not key:
            return "", ""
        bucket = str(self.outputs.get("source_zip_bucket") or self.record.s3_bucket or "")
        prefix = re.escape(f"deployments/{self.record.deployment_id}/")
        if bucket != self.record.s3_bucket or not re.fullmatch(prefix + r"[A-Za-z0-9_-][A-Za-z0-9._-]*", key):
            raise NotOwned("source archive")
        return bucket, key


def of(svc: Any, record: Any) -> Ownership:
    return Ownership(record, lambda: teardown.all_records(svc))
