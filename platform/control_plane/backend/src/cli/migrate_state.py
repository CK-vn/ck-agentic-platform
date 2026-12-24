"""Moves the Terraform state of one gateway or foundation deployment to its own build's prefix (N8).

Run by an administrator from backend/src, with the backend's environment and with rights on the
state bucket, the lock table and the deployments table. Never by the backend or a build.

    python -m cli.migrate_state list                  # the ids for build_isolated_deployment_ids
    python -m cli.migrate_state inspect <deployment_id> --state-bucket B --lock-table T
    python -m cli.migrate_state plan  <deployment_id> --state-bucket B --lock-table T --plan move.json \\
        --protected-since <time> --version-id <version>
    python -m cli.migrate_state apply move.json --reviewed <digest>    # copies, verifies, switches the record
    python -m cli.migrate_state purge move.json --reviewed <digest>    # later: deletes the old copies, for good

The old location was open to every template the shared build ran, so its state is not trusted.
`list` comes first: those ids are closed to all builds before anything is moved. `inspect` shows
every version with its time. `plan` moves only a version somebody names, and only if the reviewed
template declares everything in it (template_state.py) and nothing was written since the location was
closed. That does not show whose the objects in the state are: a forged id under a declared address
passes. The plan lists each of them for a person to compare with the account, and `apply` wants the
digest of exactly the plan that was reviewed.

`list`, `inspect` and `plan` only read. `apply` and `purge` do what the reviewed plan file says and
refuse if anything changed since. Both hold the deployment's state lease (the row the pipeline takes
before a build) for the whole run, so no build can start in between, and both refuse if somebody holds it.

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
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from boto3.dynamodb.conditions import Attr
from botocore.exceptions import BotoCoreError, ClientError

from cli.template_state import Mismatch, Template, contents, shown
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


def _digest(plan: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def _moment(text: str) -> datetime:
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise Refused(f"{shown(text)} is not an ISO 8601 time") from None
    if moment.tzinfo is None:
        raise Refused("the time needs a zone, such as 2026-12-24T09:00:00Z")
    if moment > datetime.now(timezone.utc):
        raise Refused("--protected-since is in the future")
    return moment.replace(microsecond=0)                                     # S3 keeps whole seconds


def _own_name(deployment_id: str, project: Any) -> "re.Pattern[str]":
    """Finds a name the two templates give this deployment: `<project>-litellm-<suffix>`, `<project>-langfuse`,
    `<project>-sg` or `/<project>/`, or its id. Only whole parts of a value count: project `gw` is not named
    by `other-gw-litellm-ffff` or `gw-2-litellm-ffff`. A hint for the reader, never proof of ownership."""
    names = [re.escape(deployment_id)]
    if project:
        p = re.escape(str(project))
        names += [f"{p}-litellm-[0-9a-f]{{4}}", f"{p}-langfuse", f"{p}-sg", f"(?<=/){p}(?=/)"]
    return re.compile(rf"(?:^|(?<=[:/]))(?:{'|'.join(names)})(?![A-Za-z0-9_])")


def unmoved() -> List[Dict[str, Any]]:
    """Every gateway and foundation whose state is still where all builds could write."""
    table = aws_clients.resource("dynamodb", settings.AWS_REGION).Table(settings.DEPLOYMENTS_TABLE_NAME)
    query: Dict[str, Any] = {"FilterExpression": Attr("sk").eq("META"), "ConsistentRead": True}
    rows: List[Dict[str, Any]] = []
    while True:
        page = table.scan(**query)
        rows += page["Items"]
        if not page.get("LastEvaluatedKey"):
            break
        query["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    return sorted(({"deployment_id": r["deployment_id"], "template_id": r["template_id"], "status": r.get("status"),
                    "created_at": r.get("created_at")} for r in rows
                   if build_boundary.state_root(r.get("template_id")) and not r.get("state_root") and r.get("status") != "destroyed"),
                  key=lambda r: r["deployment_id"])


class Migration:
    def __init__(self, deployment_id: str, state_bucket: str, lock_table: str, template_dir: Optional[str] = None):
        self.id, self.bucket, self.lock_table = deployment_id, state_bucket, lock_table
        self.s3 = aws_clients.client("s3", settings.AWS_REGION)
        self.sfn = aws_clients.client("stepfunctions", settings.AWS_REGION)
        ddb = aws_clients.resource("dynamodb", settings.AWS_REGION)
        self.records, self.locks = ddb.Table(settings.DEPLOYMENTS_TABLE_NAME), ddb.Table(lock_table)
        self.old_key = f"deployments/{deployment_id}/terraform.tfstate"
        self.template_dir = template_dir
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
                         "etag": v.get("ETag", "").strip('"'), "last_modified": v["LastModified"].astimezone(timezone.utc).isoformat(),
                         "delete_marker": kind == "DeleteMarkers"} for v in page.get(kind, [])]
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
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Refused("the object at the old location is not a Terraform state") from None

    def _refuse_if_running(self) -> None:
        """A build started before the pipeline took leases holds none."""
        for key in (self.old_key, self.new_key):
            if self.lock_row(key):
                raise Refused("Terraform's own lock is held for this state")
        pages = self.sfn.get_paginator("list_executions").paginate(stateMachineArn=settings.STATE_MACHINE_ARN, statusFilter="RUNNING")
        if any(f"-{self.id}-" in e["name"] for page in pages for e in page["executions"]):
            raise Refused("an execution of the pipeline is running for this deployment")

    def template(self, template_id: str) -> Template:
        """The reviewed template this deployment was made from: this release's, or the directory given."""
        root = Path(self.template_dir or Path(settings.TEMPLATES_DIR) / template_id / "iac" / "terraform")
        try:
            return Template(root)
        except (Mismatch, OSError, UnicodeDecodeError) as e:
            raise Refused(f"the template at {root} cannot be read: {e}") from None

    def review(self, data: bytes, template: Template, row: Dict[str, Any]) -> Dict[str, Any]:
        """What is in a state, and the claims it makes, after checking it against the template."""
        summary = self.describe(data)
        state = json.loads(data)
        parts = str(settings.STATE_MACHINE_ARN).split(":")
        account = str(row.get("target_account_id") or (parts[4] if len(parts) > 4 else ""))
        if not account:
            raise Refused("the account of this deployment is not known; set STATE_MACHINE_ARN")
        try:
            claims = template.check(state, account)
        except Mismatch as e:
            raise Refused(f"the state is not one this template makes: {e}") from None
        own = _own_name(self.id, (row.get("parameters") or {}).get("project_name"))
        for claim in claims:
            values = [v for k, v in claim.items() if k != "address" and isinstance(v, str)]
            control = next((name for name in self.control_names() if any(name in v for v in values)), None)
            if control:
                raise Refused(f"{shown(claim['address'])} points at the control plane's {shown(control)}")
            claim["names_this_deployment"] = any(own.search(v) for v in values)
        return {**summary, **contents(state), "account": account, "claims": claims}

    def control_names(self) -> List[str]:
        """Names no template's state may claim."""
        names = {self.bucket, self.lock_table, "ck-edge-signing/", "ck-secure-input/"}
        names |= {str(v) for k, v in settings.model_dump().items() if k.endswith(("_TABLE_NAME", "_BUCKET", "S3_BUCKET_NAME"))}
        names |= {str(v).rpartition(":")[2] for v in (settings.STATE_MACHINE_ARN, settings.FRONTIER_AGENTS_STATE_MACHINE_ARN)}
        return sorted(n for n in names if len(n) > 5)

    def inspect(self) -> Dict[str, Any]:
        """Every version at the old location, for choosing one. Changes nothing and refuses nothing."""
        row = self.record()
        template = self.template(row["template_id"])
        old, versions = self.versions(f"deployments/{self.id}/"), []
        for v in (v for v in old if v["key"] == self.old_key):
            entry = dict(v)
            if not v["delete_marker"]:
                data = self.body(self.old_key, v["version_id"])
                entry["sha256"] = hashlib.sha256(data).hexdigest()
                try:
                    self.describe(data)
                    entry.update(contents(json.loads(data)))                 # also of a state that is refused
                    found = self.review(data, template, row)
                    claims = found.pop("claims")
                    entry.update(found, claims=len(claims), claims_not_naming_this_deployment=sum(not c["names_this_deployment"] for c in claims))
                    entry["refused"] = None
                except Refused as e:
                    entry["refused"] = str(e)
            versions.append(entry)
        return {"deployment_id": self.id, "template_id": row["template_id"], "status": row.get("status"),
                "created_at": row.get("created_at"),
                "status_history": [{k: h.get(k) for k in ("status", "timestamp")} for h in row.get("status_history") or []],
                "template": {"directory": str(template.root), "digest": template.digest},
                "versions": sorted(versions, key=lambda v: v["last_modified"], reverse=True),
                "other_objects": [v for v in old if v["key"] != self.old_key], "old_outputs_versions": self.versions(f"{self.id}/")}

    def plan(self, version_id: Optional[str], protected_since: str) -> Dict[str, Any]:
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
        closed = _moment(protected_since)
        self._refuse_if_running()
        if self.versions(f"{root}/{self.id}/"):
            raise Refused("there is already something at the new location")
        old, outputs = self.versions(f"deployments/{self.id}/"), self.versions(f"{self.id}/outputs.json")
        late = [v for v in old + outputs if datetime.fromisoformat(v["last_modified"]) >= closed]
        if late:
            raise Refused(f"{shown(late[0]['key'])} was written at {late[0]['last_modified']}, after the old location was said to be closed")
        others = sorted({v["key"] for v in old if v["key"] != self.old_key})
        if others:
            raise Refused(f"there are other objects next to the state: {shown(others)}. No template of this kind writes "
                          "them. Look at them and remove them by hand")
        if self.s3.get_bucket_versioning(Bucket=self.bucket).get("Status") != "Enabled":
            raise Refused("the state bucket is not versioned")
        plan = {"deployment_id": self.id, "template_id": row["template_id"], "status": row["status"], "state_root": root,
                "state_bucket": self.bucket, "lock_table": self.lock_table, "source_key": self.old_key,
                "destination_key": self.new_key, "source_versions": old, "old_outputs_versions": outputs,
                "protected_since": protected_since, "source": None}
        if not old:
            history = {h.get("status") for h in row.get("status_history") or []} | {row["status"]}
            if "deployed" in history:
                raise Refused("there is no state at the old location, but there was a deployment; find its state first")
            if version_id:
                raise Refused("there is no version to choose at the old location")
            return plan
        if not version_id:
            raise Refused("choose the version to move with --version-id; `inspect` lists them with their times")
        chosen = next((v for v in old if v["version_id"] == version_id and not v["delete_marker"]), None)
        if not chosen:
            raise Refused("the chosen version is not a state at the old location")
        data = self.body(self.old_key, version_id)
        if chosen["latest"] and not self._digest_matches(self.old_key, data):
            raise Refused("the newest state does not match Terraform's checksum row in the lock table: one of the two was "
                          "not written by Terraform")
        template = self.template(row["template_id"])
        source = {"version_id": version_id, "last_modified": chosen["last_modified"], "is_newest": chosen["latest"],
                  **self.review(data, template, row)}
        earlier = [v for v in old if not v["delete_marker"] and v["last_modified"] <= chosen["last_modified"]]
        self._first_seen(source["claims"], sorted(earlier, key=lambda v: v["last_modified"]))
        # The ones a person has to look up come first.
        source["claims"].sort(key=lambda c: (c["names_this_deployment"], c["address"]))
        return {**plan, "source": source, "ownership_proven": False, "allowed": template.allowed(),
                "template": {"directory": str(template.root), "digest": template.digest},
                "template_dir": self.template_dir}

    def _first_seen(self, claims: List[Dict[str, Any]], versions: List[Dict[str, Any]]) -> None:
        """Since which version the state names each object: one that came late or changed stands out."""
        first: Dict[Any, str] = {}
        for v in versions:
            try:
                state = json.loads(self.body(self.old_key, v["version_id"]))
                pairs = [(r.get("module"), r["type"], r["name"], i.get("index_key"), (i.get("attributes") or {}).get("id"))
                         for r in state["resources"] for i in r["instances"]]
            except (ValueError, KeyError, TypeError, AttributeError):
                continue                                                     # not a state: it proves nothing
            for module, *rest, index, identity in pairs:
                address = ".".join([module, *rest] if module else rest) + ("" if index is None else f"[{json.dumps(index)}]")
                first.setdefault((address, identity), v["last_modified"])
        for claim in claims:
            claim["first_seen"] = first.get((claim["address"], claim.get("id")))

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
            if self.body(self.new_key, version) != data:
                raise Incomplete("the copy at the new location is not the state that was read")
            self.locks.put_item(Item={"LockID": f"{self.bucket}/{self.new_key}-md5", "Digest": hashlib.md5(data).hexdigest()},
                                ConditionExpression="attribute_not_exists(LockID)")
            note(copy_verified=True)
            # A delete marker: the old state is out of every build's way and still recoverable.
            marker = self.s3.delete_object(Bucket=self.bucket, Key=self.old_key)
            note(old_state_marker=marker.get("VersionId"))
            now = self.versions(f"deployments/{self.id}/")
            before = {v["version_id"]: {**v, "latest": False} for v in plan["source_versions"]}
            if ({v["version_id"]: v for v in now if v["version_id"] != marker.get("VersionId")} != before
                    or [(v["key"], v["latest"], v["delete_marker"]) for v in now if v["version_id"] == marker.get("VersionId")]
                    != [(self.old_key, True, True)]):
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


REVIEW = """Nothing was changed. Before `apply`, a second person checks this plan:
  - the version: from before untrusted templates ran, or as new as the deployment's own last build
  - each of the {count} claims: that the object belongs to this deployment. The tool does NOT know that. Start with
    those that do not name the deployment, and with a first_seen later than the deployment's own builds
Then: apply <plan> --reviewed {digest}"""


def run(command: str, plan_file: Path, reviewed: str) -> Dict[str, Any]:
    """`apply` or `purge` of a reviewed plan. Returns the evidence."""
    plan = json.loads(plan_file.read_text())
    if reviewed != _digest(plan):
        raise Refused("--reviewed is not the digest of this plan; it is not the plan that was reviewed")
    evidence_file = plan_file.with_name(plan_file.name + ".evidence.json")
    evidence: Dict[str, Any] = json.loads(evidence_file.read_text()) if evidence_file.exists() else {}
    m = Migration(plan["deployment_id"], plan["state_bucket"], plan["lock_table"], plan.get("template_dir"))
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
            if m.plan((plan["source"] or {}).get("version_id"), plan["protected_since"]) != plan:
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
    commands.add_parser("list")
    for name in ("inspect", "plan"):
        p = commands.add_parser(name)
        p.add_argument("deployment_id")
        p.add_argument("--state-bucket", required=True)
        p.add_argument("--lock-table", required=True)
        p.add_argument("--template-dir", help="the reviewed Terraform directory of the release that made this state, if not this one's")
        if name == "plan":
            p.add_argument("--plan", required=True, type=Path)
            p.add_argument("--protected-since", required=True, help="when guard-old-state with this id was applied to every build")
            p.add_argument("--version-id", help="the version to move; there is no default")
    for name in ("apply", "purge"):
        p = commands.add_parser(name)
        p.add_argument("plan", type=Path)
        p.add_argument("--reviewed", required=True, help="the digest `plan` printed")
    args = parser.parse_args(argv)
    try:
        if args.command in ("apply", "purge"):
            print(json.dumps(run(args.command, args.plan, args.reviewed), indent=2, sort_keys=True))
            return 0
        if args.command == "plan" and args.plan.exists():
            raise Refused(f"{args.plan} already exists")
        try:
            if args.command == "list":
                found: Any = unmoved()
            else:
                m = Migration(args.deployment_id, args.state_bucket, args.lock_table, args.template_dir)
                found = m.inspect() if args.command == "inspect" else m.plan(args.version_id, args.protected_since)
        except (BotoCoreError, ClientError) as e:
            raise Refused(f"a check could not be made ({_safe(e)})") from e
        print(json.dumps(found, indent=2, sort_keys=True))
        if args.command == "list":
            print("build_isolated_deployment_ids = " + json.dumps([d["deployment_id"] for d in found]), file=sys.stderr)
        if args.command == "plan":
            _write(args.plan, found)
            print(REVIEW.format(count=len((found["source"] or {}).get("claims", [])), digest=_digest(found)), file=sys.stderr)
    except Refused as e:
        print(f"REFUSED, nothing was changed: {e}", file=sys.stderr)
        return 2
    except Incomplete as e:
        print(f"STOPPED: {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
