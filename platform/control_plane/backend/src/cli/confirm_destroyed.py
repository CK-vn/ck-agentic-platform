"""Confirm that a deployment's resources are gone, and stop its record blocking them.

    python -m cli.confirm_destroyed <deployment> --lock-table <table>          # from backend/src: report only
    python -m cli.confirm_destroyed <deployment> --lock-table <table> \\
        --reason "<why>" --checked-no-resources                              # mark it destroyed

For a record no build can finish: a first build that created nothing, a teardown whose last
write failed, resources removed by hand. Under the state lease it reads every place the build
could have kept Terraform state. Each must be empty or never written. Anything it cannot
read, does not recognise, or does not know the location of refuses, and nothing is changed.
Resources made outside Terraform are what `--checked-no-resources` is your statement about.
See docs/secure-teardown-runbook.md.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import logging
import re
import sys
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from botocore.exceptions import BotoCoreError, ClientError

from core import aws_clients, region_config
from core.config import settings
from models.govern_audit import AuditCategory, AuditSeverity
from secure import audit, build_boundary
from services import state_lock, teardown
from services.deployment_service import DeploymentService

logger = logging.getLogger(__name__)

#: The lease's action while this runs. `cli.state_locks` releases it only for an operator.
ACTION = "recovery"
SURVEILLANCE_BUCKET, SURVEILLANCE_LOCKS = "market-surveillance-tf-state-new", "market-surveillance-tf-lock"
_STAGES = ("infra", "runtime", "ui")
_OUTPUTS = frozenset({"outputs.ddb.json", "outputs.json"})
_SCRIPTS = frozenset({"deploy.sh", "destroy.sh"})
_UNKNOWN = "the platform does not know where this build keeps state; a person has to settle its record"


class Refused(Exception):
    """Nothing was changed."""


@dataclass(frozen=True)
class Location:
    bucket: str
    lock_table: Any
    prefixes: Tuple[str, ...]
    expected: Tuple[str, ...]
    #: A build that creates its own bucket has no state if the bucket was never made.
    may_be_absent: bool = False


def _code(exc: ClientError) -> str:
    return str(exc.response["Error"].get("Code"))


def _values(node: Any, name: str) -> Iterator[str]:
    """Every literal value a state machine definition gives the environment variable `name`."""
    if isinstance(node, dict):
        if node.get("Name") == name and isinstance(node.get("Value"), str):
            yield node["Value"]
        node = list(node.values())
    if isinstance(node, list):
        for child in node:
            yield from _values(child, name)


class Recovery:
    def __init__(self, deployment_id: str, lock_table: str):
        region = settings.AWS_REGION
        self.id = deployment_id
        self.s3 = aws_clients.client("s3", region)
        self.sfn = aws_clients.client("stepfunctions", region)
        self.codebuild = aws_clients.client("codebuild", region_config.control_region())
        self.sts = aws_clients.client("sts", region)
        self.records = DeploymentService(settings.DEPLOYMENTS_TABLE_NAME, region)
        self.locks = aws_clients.resource("dynamodb", region).Table(lock_table)

    def record(self) -> Dict[str, Any]:
        row = self.records.table.get_item(Key={"pk": f"DEPLOY#{self.id}", "sk": "META"}, ConsistentRead=True).get("Item")
        if not row:
            raise Refused(f"there is no deployment record {self.id}")
        return row

    # --- where the build kept its state ----------------------------------------------

    def _platform_bucket(self) -> str:
        definition = self.sfn.describe_state_machine(stateMachineArn=settings.STATE_MACHINE_ARN)["definition"]
        found = set(_values(json.loads(definition), "STATE_BUCKET"))
        if len(found) != 1:
            raise Refused("the state bucket the pipeline builds into cannot be determined")
        return found.pop()

    def _source_names(self, row: Dict[str, Any]) -> Set[str]:
        """The top-level names of what was built: the pinned bundle, or the approved commit."""
        try:
            if row.get("s3_key"):
                data = self.s3.get_object(Bucket=row["s3_bucket"], Key=row["s3_key"])["Body"].read()
                if row.get("s3_sha256") and hashlib.sha256(data).hexdigest() != row["s3_sha256"]:
                    raise ValueError("not the bundle that was built")
                with zipfile.ZipFile(io.BytesIO(data)) as bundle:
                    return {name.split("/", 1)[0] for name in bundle.namelist()}
            built = json.loads(self.sfn.describe_execution(executionArn=row["execution_arn"])["input"])
            codecommit = aws_clients.client("codecommit", settings.AWS_REGION)
            tree = codecommit.get_folder(repositoryName=built["codecommit_repo"],
                                         commitSpecifier=built["codecommit_commit"], folderPath="/")
            return {entry["relativePath"] for entry in tree.get("files", []) + tree.get("subFolders", [])}
        except Exception as exc:  # noqa: BLE001 - unreadable for any reason is unknown, never empty
            logger.warning("source of %s not read: %s", self.id, type(exc).__name__)
            raise Refused("the source of this build cannot be read, so where it kept state is unknown") from None

    def locations(self, row: Dict[str, Any]) -> List[Location]:
        template = str(row.get("template_id") or "")
        if (row.get("iac_type") or "terraform") != "terraform":
            raise Refused(_UNKNOWN)

        def platform(*prefixes: str, expected: Tuple[str, ...]) -> List[Location]:
            return [Location(self._platform_bucket(), self.locks, prefixes, expected)]

        own = f"deployments/{self.id}/"
        if template.startswith(teardown.FOUNDRY):
            if self._source_names(row) & _SCRIPTS:
                raise Refused("this build ran its own script, so where it keeps state is unknown")
            params = row.get("parameters") or {}
            if not (params.get("USE_CASE_ID") and params.get("FRAMEWORK")):
                raise Refused(_UNKNOWN)
            shared = f"foundry/{params['USE_CASE_ID']}/{params['FRAMEWORK']}/"
            return platform(shared, own, expected=tuple(f"{shared}{s}/terraform.tfstate" for s in _STAGES)
                            + (f"{own}terraform.tfstate",))
        # The reference applications and the isolated builds run the platform's own code.
        root = build_boundary.state_root(template) or ("sales-recommend" if template == "sales-recommend" else None)
        if root:
            moved = f"{root}/{self.id}/"
            return platform(moved, own, expected=(f"{moved}terraform.tfstate", f"{own}terraform.tfstate"))
        if template == "market-surveillance":
            account = self.sts.get_caller_identity()["Account"]
            locks = aws_clients.resource("dynamodb", row.get("aws_region") or settings.AWS_REGION).Table(SURVEILLANCE_LOCKS)
            return [Location(f"{SURVEILLANCE_BUCKET}-{account}", locks, ("",),
                             ("foundations/terraform.tfstate", "app-infra/terraform.tfstate"), may_be_absent=True)]
        raise Refused(_UNKNOWN)

    # --- what is in them -------------------------------------------------------------

    def _latest(self, location: Location) -> Optional[Dict[str, bool]]:
        """{key: is a delete marker} for the newest version of every object; None: no bucket."""
        out: Dict[str, bool] = {}
        try:
            for prefix in location.prefixes:
                for page in self.s3.get_paginator("list_object_versions").paginate(Bucket=location.bucket, Prefix=prefix):
                    for kind in ("Versions", "DeleteMarkers"):
                        out.update({v["Key"]: kind == "DeleteMarkers" for v in page.get(kind, []) if v["IsLatest"]})
        except ClientError as exc:
            if location.may_be_absent and _code(exc) == "NoSuchBucket":
                return None
            raise Refused(f"the state in s3://{location.bucket} could not be read ({_code(exc)})") from None
        return out

    @staticmethod
    def _lock_row(location: Location, key: str, suffix: str = "") -> Optional[Dict[str, Any]]:
        try:
            return location.lock_table.get_item(Key={"LockID": f"{location.bucket}/{key}{suffix}"},
                                                ConsistentRead=True).get("Item")
        except ClientError as exc:
            if location.may_be_absent and _code(exc) == "ResourceNotFoundException":
                return None  # its own lock table was never made, so it holds nothing
            raise Refused(f"Terraform's lock table could not be read ({_code(exc)})") from None

    def _last_nonempty(self, bucket: str, key: str) -> Optional[Dict[str, Any]]:
        """The newest version of this state that held resources, if any did. An empty state can
        be written over such a one, so the operator sees it before confirming."""
        for page in self.s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
            for version in page.get("Versions", []):  # S3 lists a key's versions newest first
                if version["Key"] != key:
                    continue
                body = self.s3.get_object(Bucket=bucket, Key=key, VersionId=version["VersionId"])["Body"].read()
                try:
                    held = [str(r["type"]) for r in json.loads(body).get("resources", []) if r.get("mode") == "managed"]
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue  # not a state: look further back
                if held:
                    return {"version_id": version["VersionId"], "last_modified": str(version["LastModified"]),
                            "resources": len(held), "types": sorted(set(held))}
        return None

    def _scan(self, location: Location) -> Tuple[List[Dict[str, Any]], List[str]]:
        latest = self._latest(location)
        if latest is None:
            return [], []
        states, refusals = [], []
        for key in sorted(set(location.expected) | set(latest)):
            name, where = key.rsplit("/", 1)[-1], f"s3://{location.bucket}/{key}"
            data, resources = None, 0
            if key in latest and not name.endswith(".tfstate"):
                if name not in _OUTPUTS and not latest[key]:
                    refusals.append(f"{where} is not part of a Terraform state")
                continue
            if key in latest:
                if latest[key]:
                    refusals.append(f"{where} was deleted; its earlier versions have to be looked at")
                    states.append({"bucket": location.bucket, "key": key, "present": False, "resources": 0,
                                   "last_nonempty": self._last_nonempty(location.bucket, key)})
                    continue
                data = self.s3.get_object(Bucket=location.bucket, Key=key)["Body"].read()
                try:
                    state = json.loads(data)
                    str(state["lineage"]), int(state["serial"])
                    resources = sum(1 for r in state.get("resources", []) if r.get("mode") == "managed")
                except (ValueError, KeyError, TypeError, AttributeError):
                    refusals.append(f"{where} is not a readable Terraform state")
                    continue
                if resources:
                    refusals.append(f"{where} still holds {resources} resource(s)")
            if self._lock_row(location, key):
                refusals.append(f"Terraform's lock is held for {where}")
            digest = self._lock_row(location, key, "-md5")
            if digest and (data is None or digest.get("Digest") != hashlib.md5(data).hexdigest()):  # noqa: S324
                refusals.append(f"the lock table's checksum for {where} does not match the stored state")
            states.append({"bucket": location.bucket, "key": key, "present": data is not None, "resources": resources,
                           "last_nonempty": self._last_nonempty(location.bucket, key)
                           if data is not None and not resources else None})
        return states, refusals

    def _running(self, row: Dict[str, Any]) -> List[str]:
        found = []
        mine = re.compile(rf"[a-z]+-{re.escape(self.id)}(-\d+)?")
        pages = self.sfn.get_paginator("list_executions").paginate(stateMachineArn=settings.STATE_MACHINE_ARN,
                                                                  statusFilter="RUNNING")
        if any(mine.fullmatch(e["name"]) for page in pages for e in page["executions"]):
            found.append("an execution of the pipeline is running for this deployment")
        if row.get("build_id"):
            builds = self.codebuild.batch_get_builds(ids=[row["build_id"]]).get("builds") or []
            if any(b["buildStatus"] == "IN_PROGRESS" for b in builds):
                found.append("its build is running")
        return found

    def inspect(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Read-only. What was found, and why the record may not be marked destroyed."""
        states: List[Dict[str, Any]] = []
        refusals: List[str] = []
        try:
            if row.get("status") == "destroyed" and row.get("destroy_confirmed_at"):
                raise Refused("its destroy is already confirmed; there is nothing to do")
            if row.get("target_account_id") or row.get("target_role_arn"):
                raise Refused("it was deployed into another account, which this command cannot read")
            locations = self.locations(row)
            refusals += self._running(row)
            for location in locations:
                found, problems = self._scan(location)
                states += found
                refusals += problems
            deployed = row.get("status") == "deployed" or any(
                e.get("status") == "deployed" for e in row.get("status_history") or [])
            if deployed and not any(s["present"] for s in states):
                refusals.append("it was deployed and no state was found, so nothing shows its resources are gone")
        except Refused as exc:
            refusals.append(str(exc))
        except ClientError as exc:
            refusals.append(f"a check could not be made ({exc.operation_name}: {_code(exc)})")
        except BotoCoreError as exc:
            refusals.append(f"a check could not be made ({type(exc).__name__})")
        return {"deployment_id": self.id, "template_id": row.get("template_id"), "status": row.get("status"),
                "states": states, "refusals": refusals, "confirmed": False}

    # --- confirming ------------------------------------------------------------------

    def _audit(self, outcome: str, details: Dict[str, Any]) -> None:
        actor = self.sts.get_caller_identity()["Arn"]
        audit.append_strict(audit.command_event(
            f"secure.deployment.destroy_confirmed.{outcome}", source="ck-confirm-destroyed",
            category=AuditCategory.DEPLOYMENT, actor=actor, intent_id=f"deployment:{self.id}",
            action="deployment:confirm_destroyed", target=self.id, severity=AuditSeverity.HIGH, details=details),
            created_by=actor)

    def _mark(self, row: Dict[str, Any], token: str, reason: str) -> None:
        """One conditional write: only over the record as it was when its state was read."""
        now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        conditions, values = ["#s = :old"], {":old": row.get("status")}
        for field, name in (("updated_at", ":u"), ("lifecycle_token", ":lt")):
            if row.get(field):
                conditions.append(f"{field} = {name}")
                values[name] = row[field]
        values.update({":s": "destroyed", ":at": f"{now}Z", ":t": token, ":now": now, ":none": [], ":entry": [
            {"status": "destroyed", "timestamp": now, "message": f"Destroy confirmed by an operator: {reason}"}]})
        try:
            self.records.table.update_item(
                Key={"pk": f"DEPLOY#{self.id}", "sk": "META"},
                UpdateExpression="SET #s = :s, destroy_confirmed_at = :at, lifecycle_token = :t, updated_at = :now, "
                                 "status_history = list_append(if_not_exists(status_history, :none), :entry)",
                ConditionExpression=" AND ".join(conditions), ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues=values)
        except ClientError as exc:
            if _code(exc) != "ConditionalCheckFailedException":
                raise
            raise Refused("the record changed while its state was being read; look again") from None

    def confirm(self, reason: str) -> Dict[str, Any]:
        """Lease, read, record. The lease keeps every run off these resources meanwhile."""
        row = self.record()
        key = state_lock._key_of(self.records._from_item(row))[0]
        report = {"deployment_id": self.id, "status": row.get("status"), "states": [], "refusals": [], "confirmed": False}
        try:
            token = state_lock.claim(self.records.table, key, deployment_id=self.id, action=ACTION)
        except state_lock.StateLockRefused as exc:
            return {**report, "refusals": [str(exc)]}
        try:
            row = self.record()
            report = self.inspect(row)
            if report["refusals"]:
                return report
            details = {"reason": reason, "previous_status": row.get("status"),
                       "states": [s["key"] for s in report["states"] if s["present"]],
                       "emptied": [f"{s['key']}@{s['last_nonempty']['version_id']}"
                                   for s in report["states"] if s["last_nonempty"]]}
            self._audit("requested", details)
            self._mark(row, token, reason)
            report["confirmed"] = True
            try:
                self._audit("succeeded", details)
            except audit.AuditUnavailable:
                report["warning"] = "the record was marked; only the closing audit event could not be written"
        except audit.AuditUnavailable:
            report["refusals"].append("the audit record could not be written, so nothing was changed")
        except Refused as exc:
            report["refusals"].append(str(exc))
        finally:
            state_lock.release(self.records.table, key, token)
        return report


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m cli.confirm_destroyed", description=__doc__.splitlines()[0])
    parser.add_argument("deployment_id")
    parser.add_argument("--lock-table", required=True, help="Terraform's lock table of the platform")
    parser.add_argument("--reason", help="why the resources are gone; recorded on the deployment and in the audit log")
    parser.add_argument("--checked-no-resources", action="store_true",
                        help="you looked, and nothing this deployment created is left, in or outside Terraform")
    args = parser.parse_args(argv)
    if bool(args.reason and args.reason.strip()) != args.checked_no_resources:
        parser.error("--reason and --checked-no-resources are used together")
    try:
        recovery = Recovery(args.deployment_id, args.lock_table)
        report = recovery.confirm(args.reason.strip()) if args.checked_no_resources else recovery.inspect(recovery.record())
    except Refused as exc:
        report = {"deployment_id": args.deployment_id, "states": [], "refusals": [str(exc)], "confirmed": False}
    print(json.dumps(report, indent=2, default=str))
    return 2 if report["refusals"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
