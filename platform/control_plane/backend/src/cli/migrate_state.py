"""Moves the Terraform state of one gateway or foundation deployment to its own build's prefix (N8).

Run by an administrator from backend/src, with the backend's environment and with rights on the
state bucket, the lock table and the deployments table. Never by the backend or a build.

    python -m cli.migrate_state plan  <deployment_id> --state-bucket B --lock-table T --plan move.json
    python -m cli.migrate_state apply move.json       # copies, verifies, then switches the record over
    python -m cli.migrate_state purge move.json       # later: deletes the old copies, for good

`plan` only reads. `apply` and `purge` do what the reviewed plan file says and refuse if anything
changed since. Both hold the deployment's state lease (the row the pipeline takes before a build)
for the whole run, so no build can start in between, and both refuse if somebody holds it.

An error before the first change releases the lease. After that any error KEEPS it: the
state may be half moved, nothing may build on it, and a person has to look. There is no force and
no expiry. `<plan>.evidence.json` then says what was done and what to check. It holds versions,
checksums and counts, never state content. docs/secure-build-boundary.md has the procedure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from botocore.exceptions import BotoCoreError, ClientError

from core import aws_clients
from core.config import settings
from secure import build_boundary

ACTION = "migration"
SETTLED = ("deployed", "failed")
LEASE_FIELDS = ("holder_token", "holder_deployment_id", "holder_action", "holder_execution_name",
                "holder_state_machine_arn", "holder_execution_arn", "holder_build_id", "acquired_at")


class Refused(Exception):
    """Nothing was written."""


class Incomplete(Exception):
    """Something was written, or may have been. The lease is kept."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Migration:
    def __init__(self, deployment_id: str, state_bucket: str, lock_table: str):
        self.id, self.bucket, self.lock_table = deployment_id, state_bucket, lock_table
        self.s3 = aws_clients.client("s3", settings.AWS_REGION)
        self.sfn = aws_clients.client("stepfunctions", settings.AWS_REGION)
        ddb = aws_clients.resource("dynamodb", settings.AWS_REGION)
        self.records, self.locks = ddb.Table(settings.DEPLOYMENTS_TABLE_NAME), ddb.Table(lock_table)
        self.old_key = f"deployments/{deployment_id}/terraform.tfstate"
        self.lease_key = {"pk": f"STATE#deployment/{deployment_id}", "sk": "LOCK"}

    # --- reading ---------------------------------------------------------------------

    def record(self) -> Dict[str, Any]:
        row = self.records.get_item(Key={"pk": f"DEPLOY#{self.id}", "sk": "META"}, ConsistentRead=True).get("Item")
        if not row:
            raise Refused(f"no deployment record {self.id}")
        return row

    def versions(self, prefix: str) -> List[Dict[str, Any]]:
        """Every version and delete marker under a prefix, newest first per key."""
        out: List[Dict[str, Any]] = []
        for page in self.s3.get_paginator("list_object_versions").paginate(Bucket=self.bucket, Prefix=prefix):
            for kind in ("Versions", "DeleteMarkers"):
                out += [{"key": v["Key"], "version_id": v["VersionId"], "latest": bool(v["IsLatest"]), "size": v.get("Size", 0),
                         "etag": v.get("ETag", "").strip('"'), "delete_marker": kind == "DeleteMarkers"} for v in page.get(kind, [])]
        return sorted(out, key=lambda v: (v["key"], not v["latest"], v["version_id"]))

    def body(self, key: str, version_id: str) -> bytes:
        return self.s3.get_object(Bucket=self.bucket, Key=key, VersionId=version_id)["Body"].read()

    def lock_row(self, key: str, suffix: str = "") -> Optional[Dict[str, Any]]:
        return self.locks.get_item(Key={"LockID": f"{self.bucket}/{key}{suffix}"}, ConsistentRead=True).get("Item")

    def _digest_matches(self, key: str, data: bytes) -> bool:
        """Terraform's own checksum row. Without one Terraform does not check, so neither do we."""
        row = self.lock_row(key, "-md5")
        return row is None or row.get("Digest") == hashlib.md5(data).hexdigest()

    @staticmethod
    def describe(data: bytes) -> Dict[str, Any]:
        """What identifies a state. No attribute value leaves this function."""
        try:
            state = json.loads(data)
            return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "lineage": str(state["lineage"]),
                    "serial": int(state["serial"]),
                    "managed_resources": sum(1 for r in state.get("resources", []) if r.get("mode") == "managed")}
        except (ValueError, KeyError, TypeError):
            raise Refused("the object at the old location is not a Terraform state") from None

    def _refuse_if_running(self) -> None:
        """A build started before the pipeline took leases holds none."""
        for key in (self.old_key, self.new_key):
            if self.lock_row(key):
                raise Refused("Terraform's own lock is held for this state")
        pages = self.sfn.get_paginator("list_executions").paginate(stateMachineArn=settings.STATE_MACHINE_ARN, statusFilter="RUNNING")
        if any(f"-{self.id}-" in e["name"] for page in pages for e in page["executions"]):
            raise Refused("an execution of the pipeline is running for this deployment")

    def plan(self) -> Dict[str, Any]:
        """Reads everything the move depends on. Raises Refused when it cannot be moved by this tool."""
        row = self.record()
        root = build_boundary.state_root(row.get("template_id"))
        if not root:
            raise Refused(f"template '{row.get('template_id')}' has no build of its own; there is nothing to move")
        if row.get("state_root"):
            raise Refused("this deployment's state is already recorded as moved")
        if row.get("status") not in SETTLED:
            raise Refused(f"the deployment is '{row.get('status')}'; it must be deployed or failed")
        self.new_key = f"{root}/{self.id}/terraform.tfstate"
        self._refuse_if_running()
        if self.versions(f"{root}/{self.id}/"):
            raise Refused("there is already something at the new location")
        old = self.versions(f"deployments/{self.id}/")
        if any(v["key"] != self.old_key for v in old):
            raise Refused("there are other objects next to the state; this tool moves a single state file")
        if self.s3.get_bucket_versioning(Bucket=self.bucket).get("Status") != "Enabled":
            raise Refused("the state bucket is not versioned")
        plan = {"deployment_id": self.id, "template_id": row["template_id"], "status": row["status"], "state_root": root,
                "state_bucket": self.bucket, "lock_table": self.lock_table, "source_key": self.old_key,
                "destination_key": self.new_key, "source_versions": old,
                "old_outputs_versions": self.versions(f"{self.id}/outputs.json")}
        latest = next((v for v in old if v["latest"] and not v["delete_marker"]), None)
        if latest:
            data = self.body(self.old_key, latest["version_id"])
            if not self._digest_matches(self.old_key, data):
                raise Refused("the state does not match Terraform's checksum row in the lock table")
            return {**plan, "source": {"version_id": latest["version_id"], **self.describe(data)}}
        history = {h.get("status") for h in row.get("status_history") or []} | {row["status"]}
        if old or "deployed" in history:
            raise Refused("there is no current state at the old location, but there was a deployment; find its state first")
        return {**plan, "source": None}

    # --- the lease (the schema of the pipeline's state lock) ----------------------------

    def _conditional(self, token: str, wanted: Optional[str], **update: Any) -> bool:
        """A conditional write of the lease row. A refused condition can be our own retry after a lost
        answer, so the row decides."""
        try:
            self.records.update_item(Key=self.lease_key, **update)
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        holder = (self.records.get_item(Key=self.lease_key, ConsistentRead=True).get("Item") or {}).get("holder_token")
        return holder == wanted if wanted else holder != token

    def claim(self, token: str) -> None:
        if not self._conditional(
                token, token, ConditionExpression="attribute_not_exists(holder_token)",
                UpdateExpression="SET holder_token=:t, holder_deployment_id=:d, holder_action=:a, acquired_at=:n",
                ExpressionAttributeValues={":t": token, ":d": self.id, ":a": ACTION, ":n": _now()}):
            raise Refused("a build or another migration holds this deployment's state")

    def release(self, token: str) -> None:
        self._conditional(token, None, ConditionExpression="holder_token=:t", ExpressionAttributeValues={":t": token},
                          UpdateExpression="REMOVE " + ", ".join(LEASE_FIELDS))

    # --- writing ------------------------------------------------------------------------

    def move(self, plan: Dict[str, Any], note) -> None:
        source = plan["source"]
        if source:
            data = self.body(self.old_key, source["version_id"])
            if hashlib.sha256(data).hexdigest() != source["sha256"]:
                raise Refused("the state changed since it was planned")
            note(writing="the new copy")
            version = self.s3.put_object(Bucket=self.bucket, Key=self.new_key, Body=data, ContentType="application/json",
                                         IfNoneMatch="*")["VersionId"]
            note(destination={"key": self.new_key, "version_id": version})
            if self.describe(self.body(self.new_key, version)) != {k: v for k, v in source.items() if k != "version_id"}:
                raise Incomplete("the copy at the new location is not the state that was read")
            self.locks.put_item(Item={"LockID": f"{self.bucket}/{self.new_key}-md5", "Digest": hashlib.md5(data).hexdigest()},
                                ConditionExpression="attribute_not_exists(LockID)")
            note(copy_verified=True)
            # A delete marker: the old state is out of every build's way and still recoverable.
            marker = self.s3.delete_object(Bucket=self.bucket, Key=self.old_key)
            note(old_state_marker=marker.get("VersionId"))
            if self.versions(f"deployments/{self.id}/") != sorted(
                    [{**v, "latest": False} for v in plan["source_versions"]]
                    + [{"key": self.old_key, "version_id": marker.get("VersionId"), "latest": True, "size": 0, "etag": "", "delete_marker": True}],
                    key=lambda v: (v["key"], not v["latest"], v["version_id"])):
                raise Incomplete("the old location changed during the move")
        note(writing="the deployment record")
        self.records.update_item(
            Key={"pk": f"DEPLOY#{self.id}", "sk": "META"}, UpdateExpression="SET state_root=:r",
            ConditionExpression="attribute_not_exists(state_root) AND template_id=:i AND #s=:s",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":r": plan["state_root"], ":i": plan["template_id"], ":s": plan["status"]})
        note(record_switched=True)

    def check_purge(self, plan: Dict[str, Any], evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The versions to delete: exactly those the plan and the move named, still unchanged."""
        if not plan["source"] or not evidence.get("record_switched"):
            raise Refused("the evidence does not show a finished move with this plan")
        if self.record().get("state_root") != plan["state_root"]:
            raise Refused("the deployment record does not say its state was moved")
        self._refuse_if_running()
        current = next((v for v in self.versions(self.new_key) if v["key"] == self.new_key and v["latest"] and not v["delete_marker"]), None)
        now = self.describe(self.body(self.new_key, current["version_id"])) if current else {}
        if now.get("lineage") != plan["source"]["lineage"] or now["serial"] < plan["source"]["serial"]:
            raise Refused("the state at the new location does not continue the one that was moved")
        old = self.versions(f"deployments/{self.id}/") + self.versions(f"{self.id}/outputs.json")
        known = {v["version_id"] for v in plan["source_versions"] + plan["old_outputs_versions"]} | {evidence["old_state_marker"]}
        if any(v["version_id"] not in known or (v["latest"] and v["key"] == self.old_key and not v["delete_marker"]) for v in old):
            raise Refused("there are versions at the old location the plan does not name")
        return old

    def purge(self, plan: Dict[str, Any], doomed: List[Dict[str, Any]], note) -> None:
        note(writing="permanent deletion of the old copies")
        # Data first, the marker last: an interrupted purge never brings the old state back.
        for v in sorted(doomed, key=lambda v: v["delete_marker"]):
            self.s3.delete_object(Bucket=self.bucket, Key=v["key"], VersionId=v["version_id"])
        if self.versions(f"deployments/{self.id}/") + self.versions(f"{self.id}/outputs.json"):
            raise Incomplete("some old versions are still there")
        self.locks.delete_item(Key={"LockID": f"{self.bucket}/{self.old_key}-md5"})
        note(purged=len(doomed))


GUIDANCE = """The lease on this deployment's state is KEPT: no build of it can start, and nothing expires it.
Look before changing anything (docs/secure-build-boundary.md, "When a move stops halfway"):
  1. compare the versions and checksums in the evidence file with the bucket, both locations
  2. finish or undo the remaining step by hand; until the record says so, builds refuse this deployment
  3. only then remove the lease: row {pk} / LOCK, on the condition holder_token = the token in the evidence file"""


def run(command: str, plan_file: Path) -> Dict[str, Any]:
    """`apply` or `purge` of a reviewed plan. Returns the evidence."""
    plan = json.loads(plan_file.read_text())
    evidence_file = plan_file.with_name(plan_file.name + ".evidence.json")
    evidence: Dict[str, Any] = json.loads(evidence_file.read_text()) if evidence_file.exists() else {}
    m = Migration(plan["deployment_id"], plan["state_bucket"], plan["lock_table"])
    m.new_key = f"{plan['state_root']}/{m.id}/terraform.tfstate"

    def note(**facts: Any) -> None:
        evidence.update(facts, at=_now())
        _write(evidence_file, evidence)

    if evidence.get("lease_token"):
        raise Refused(f"an earlier run did not finish and may still hold the lease; see {evidence_file}")
    token = secrets.token_hex(16)
    # On record before the claim, so that a claim whose answer is lost can be recognised as ours.
    note(command=command, deployment_id=m.id, lease_row=m.lease_key, lease_token=token, writing="the lease")
    try:
        m.claim(token)
        note(writing=None)
        if command == "apply":
            if m.plan() != plan:
                raise Refused("something changed since the plan was made; make and review a new one")
            m.move(plan, note)
        else:
            m.purge(plan, m.check_purge(plan, evidence), note)
    except BaseException as e:
        if evidence["writing"] == "the lease" and isinstance(e, Refused):       # somebody else holds it
            note(lease_token=None, writing=None)
            raise
        if evidence["writing"]:
            note(stopped=_safe(e))
            raise Incomplete(f"while writing {evidence['writing']}: {_safe(e)}\n{GUIDANCE.format(**m.lease_key)}\n"
                             f"Evidence: {evidence_file}") from e
        _finish(m, token, note)
        if isinstance(e, Refused):
            raise
        raise Refused(f"a check could not be made ({_safe(e)})") from e
    _finish(m, token, note)
    return evidence


def _finish(m: Migration, token: str, note) -> None:
    try:
        m.release(token)
    except Exception as e:  # noqa: BLE001 - the work is done; only the lease is left
        raise Incomplete(f"the lease was not released ({type(e).__name__}).\n{GUIDANCE.format(**m.lease_key)}") from e
    note(lease_token=None, writing=None)


def _safe(e: BaseException) -> str:
    """An AWS error's code, or our own text. Never a response body."""
    if isinstance(e, ClientError):
        return f"{e.operation_name}: {e.response['Error'].get('Code')}"
    return str(e) if isinstance(e, (Refused, Incomplete)) else type(e).__name__


def _write(path: Path, content: Dict[str, Any]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(content, f, indent=2, sort_keys=True)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m cli.migrate_state", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("plan")
    p.add_argument("deployment_id")
    p.add_argument("--state-bucket", required=True)
    p.add_argument("--lock-table", required=True)
    p.add_argument("--plan", required=True, type=Path)
    for name in ("apply", "purge"):
        commands.add_parser(name).add_argument("plan", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            if args.plan.exists():
                raise Refused(f"{args.plan} already exists")
            try:
                plan = Migration(args.deployment_id, args.state_bucket, args.lock_table).plan()
            except (BotoCoreError, ClientError) as e:
                raise Refused(f"a check could not be made ({_safe(e)})") from e
            _write(args.plan, plan)
            print(json.dumps(plan, indent=2, sort_keys=True))
            print("Nothing was changed. Review the plan, then run apply.", file=sys.stderr)
        else:
            print(json.dumps(run(args.command, args.plan), indent=2, sort_keys=True))
    except Refused as e:
        print(f"REFUSED, nothing was changed: {e}", file=sys.stderr)
        return 2
    except Incomplete as e:
        print(f"STOPPED: {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
