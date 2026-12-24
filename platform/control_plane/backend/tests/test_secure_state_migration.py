"""N8: moving a gateway's or foundation's Terraform state to its own prefix, against moto.

Every stop is checked for the three things that matter: what was written, who holds the lease
afterwards, and that no state content is printed or stored outside the bucket.
"""

from __future__ import annotations

import hashlib
import json

import boto3
import pytest
from botocore.exceptions import ClientError, ConnectTimeoutError

from cli import migrate_state
from secure_alt_deploy_world import REGION
from test_secure_destroy_teardown import destroy, seed_record, world  # noqa: F401

ID, BUCKET, LOCKS = "gw-old", "cp-tf-state", "cp-tf-lock"
OLD, NEW = f"deployments/{ID}/terraform.tfstate", f"gateway/{ID}/terraform.tfstate"
SECRET = "sk-master-value-in-the-state"
LEASE = {"pk": f"STATE#deployment/{ID}", "sk": "LOCK"}


def tfstate(serial=3, lineage="l-1", resources=2):
    return json.dumps({"version": 4, "serial": serial, "lineage": lineage, "outputs": {"master_key": {"value": SECRET, "sensitive": True}},
                       "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": f"r{i}"} for i in range(resources)]
                       + [{"mode": "data", "type": "aws_region", "name": "d"}]}).encode()


class Bench:
    def __init__(self, world, tmp_path, monkeypatch):  # noqa: F811
        self.world, self.plan_file, self.running = world, tmp_path / "move.json", []
        self.evidence_file = tmp_path / "move.json.evidence.json"
        self.s3 = boto3.client("s3", region_name=REGION)
        self.s3.create_bucket(Bucket=BUCKET)
        self.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        self.locks = boto3.resource("dynamodb", region_name=REGION).create_table(
            TableName=LOCKS, BillingMode="PAY_PER_REQUEST", KeySchema=[{"AttributeName": "LockID", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "LockID", "AttributeType": "S"}])
        bench = self

        class Pages:
            def paginate(self, **kw):
                assert kw["statusFilter"] == "RUNNING"
                return [{"executions": [{"name": n} for n in bench.running]}]

        monkeypatch.setattr(world.sfn, "get_paginator", lambda op: Pages(), raising=False)
        seed_record(world, ID, "llm-gateway", {"project_name": "gw"})
        self.put(OLD, tfstate(1))
        self.put(OLD, tfstate(3))
        self.put(f"{ID}/outputs.json", b'{"old": "outputs"}')

    def put(self, key, data, digest=True):
        self.s3.put_object(Bucket=BUCKET, Key=key, Body=data)
        if digest and key.endswith(".tfstate"):
            self.locks.put_item(Item={"LockID": f"{BUCKET}/{key}-md5", "Digest": hashlib.md5(data).hexdigest()})

    def cli(self, *args):
        return migrate_state.main([str(a) for a in args])

    def plan(self):
        return self.cli("plan", ID, "--state-bucket", BUCKET, "--lock-table", LOCKS, "--plan", self.plan_file)

    def record(self):
        return self.world.deployments.get_item(Key={"pk": f"DEPLOY#{ID}", "sk": "META"})["Item"]

    def lease(self):
        return self.world.deployments.get_item(Key=LEASE).get("Item", {})

    def hold(self, **row):
        self.world.deployments.put_item(Item={**LEASE, "holder_token": "theirs", "holder_action": "deploy", **row})

    def versions(self, prefix=""):
        page = self.s3.list_object_versions(Bucket=BUCKET, Prefix=prefix)
        return sorted((v["Key"], v["VersionId"]) for k in ("Versions", "DeleteMarkers") for v in page.get(k, []))

    def current(self, key):
        try:
            return self.s3.get_object(Bucket=BUCKET, Key=key)["Body"].read()
        except ClientError:
            return None

    def evidence(self):
        return json.loads(self.evidence_file.read_text())

    def snapshot(self):
        return self.versions(), self.record(), self.lease().get("holder_token"), sorted(map(str, self.locks.scan()["Items"]))


@pytest.fixture
def bench(world, tmp_path, monkeypatch):  # noqa: F811
    return Bench(world, tmp_path, monkeypatch)


def fail(monkeypatch, client_attr, method, error, after=False, times=1):
    """Make one AWS method of every new Migration fail, before or after it took effect."""
    original = migrate_state.Migration.__init__
    left = [times]

    def init(self, *a, **k):
        original(self, *a, **k)
        target = getattr(self, client_attr)
        real = getattr(target, method)

        def broken(**kw):
            if left[0]:
                left[0] -= 1
                if after:
                    real(**kw)
                raise error
            return real(**kw)

        setattr(target, method, broken)

    monkeypatch.setattr(migrate_state.Migration, "__init__", init)


TIMEOUT = ConnectTimeoutError(endpoint_url="https://aws.example")


# --- the whole procedure ---------------------------------------------------------------------


def test_a_state_is_planned_moved_and_only_then_the_old_copies_are_deleted(bench, capsys):
    before = bench.snapshot()
    assert bench.plan() == 0
    assert bench.snapshot() == before                                       # planning reads
    plan = json.loads(bench.plan_file.read_text())
    assert plan["source"]["serial"] == 3 and plan["source"]["managed_resources"] == 2 and len(plan["source_versions"]) == 2

    assert bench.cli("apply", bench.plan_file) == 0
    assert bench.current(NEW) == tfstate(3) and bench.current(OLD) is None
    assert bench.record()["state_root"] == "gateway"
    assert bench.locks.get_item(Key={"LockID": f"{BUCKET}/{NEW}-md5"})["Item"]["Digest"] == hashlib.md5(tfstate(3)).hexdigest()
    assert set(v for v in before[0] if v[0] == OLD) <= set(bench.versions(OLD))   # still recoverable
    assert "holder_token" not in bench.lease()
    evidence = bench.evidence()
    assert evidence["destination"]["key"] == NEW and evidence["copy_verified"] is True and evidence["lease_token"] is None

    assert bench.cli("purge", bench.plan_file) == 0
    assert bench.versions(f"deployments/{ID}/") == [] and bench.versions(f"{ID}/") == []
    assert bench.current(NEW) == tfstate(3) and "holder_token" not in bench.lease()
    out = capsys.readouterr()
    everything = out.out + out.err + bench.plan_file.read_text() + bench.evidence_file.read_text()
    assert SECRET not in everything
    assert bench.evidence_file.stat().st_mode & 0o077 == 0 and bench.plan_file.stat().st_mode & 0o077 == 0


def test_the_api_accepts_the_deployment_after_the_move_and_not_before(bench, released_gateway_image):
    r = destroy(bench.world, ID)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "state_migration_required"
    assert bench.plan() == 0 and bench.cli("apply", bench.plan_file) == 0
    assert destroy(bench.world, ID).status_code == 202


def test_the_lease_row_has_the_agreed_fields_and_no_execution(bench, monkeypatch):
    assert bench.plan() == 0
    seen = {}
    monkeypatch.setattr(migrate_state.Migration, "move", lambda self, plan, note: seen.update(bench.lease()))
    assert bench.cli("apply", bench.plan_file) == 0
    assert set(seen) == {"pk", "sk", "holder_token", "holder_deployment_id", "holder_action", "acquired_at"}
    assert seen["holder_action"] == "migration" and seen["holder_deployment_id"] == ID


def test_a_failed_deployment_that_never_had_a_state_only_needs_its_record_switched(bench):
    for key, version in bench.versions():
        bench.s3.delete_object(Bucket=BUCKET, Key=key, VersionId=version)
    seed_record(bench.world, ID, "llm-gateway", {"project_name": "gw"}, status="failed")
    assert bench.plan() == 0 and json.loads(bench.plan_file.read_text())["source"] is None
    assert bench.cli("apply", bench.plan_file) == 0
    assert bench.record()["state_root"] == "gateway" and bench.versions() == []
    assert bench.cli("purge", bench.plan_file) == 2


# --- refused, nothing changed -------------------------------------------------------------------


def _other(bench):
    bench.put(f"deployments/{ID}/infra/terraform.tfstate", tfstate())


def _there(bench):
    bench.put(NEW, tfstate())


def _was_there(bench):
    bench.put(NEW, tfstate())
    bench.s3.delete_object(Bucket=BUCKET, Key=NEW)


REFUSALS = {
    "another object at the new location": _there,
    "a deleted object at the new location": _was_there,
    "an unknown object at the old location": _other,
    "a running execution": lambda b: b.running.append(f"deploy-{ID}-1700000000"),
    "terraform's own lock": lambda b: b.locks.put_item(Item={"LockID": f"{BUCKET}/{OLD}", "Info": "x"}),
    "a checksum that does not match": lambda b: b.put(OLD, tfstate(4), digest=False),
    "not a state": lambda b: b.put(OLD, b"<html>"),
    "a deleted state": lambda b: b.s3.delete_object(Bucket=BUCKET, Key=OLD),
    "a deployment in progress": lambda b: seed_record(b.world, ID, "llm-gateway", status="deploying"),
    "a destroyed deployment": lambda b: seed_record(b.world, ID, "llm-gateway", status="destroyed"),
    "already moved": lambda b: seed_record(b.world, ID, "llm-gateway", state_root="gateway"),
    "a template of the shared build": lambda b: seed_record(b.world, ID, "sales-recommend"),
    "no versioning": lambda b: b.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Suspended"}),
}


@pytest.mark.parametrize("why", sorted(REFUSALS))
def test_it_is_refused_when_planned_and_when_it_appears_after_the_review(bench, why):
    assert bench.plan() == 0
    REFUSALS[why](bench)
    before = bench.snapshot()
    assert bench.cli("apply", bench.plan_file) == 2                          # appeared after the review
    assert bench.snapshot() == before and bench.evidence()["lease_token"] is None
    bench.plan_file.unlink()
    assert bench.plan() == 2                                                 # there from the start
    assert bench.snapshot() == before and not bench.plan_file.exists()


def test_a_newer_state_than_the_reviewed_one_is_refused(bench):
    assert bench.plan() == 0
    bench.put(OLD, tfstate(4))
    before = bench.snapshot()
    assert bench.cli("apply", bench.plan_file) == 2
    assert bench.snapshot() == before


@pytest.mark.parametrize("action", ["deploy", "destroy", "migration"])
@pytest.mark.parametrize("command", ["apply", "purge"])
def test_a_lease_somebody_holds_is_respected_whatever_its_age(bench, action, command):
    assert bench.plan() == 0
    if command == "purge":
        assert bench.cli("apply", bench.plan_file) == 0
    bench.hold(holder_action=action, acquired_at="2020-01-01T00:00:00Z")
    before = bench.snapshot()
    assert bench.cli(command, bench.plan_file) == 2
    assert bench.snapshot() == before and bench.lease()["holder_token"] == "theirs"


def test_two_runs_at_once_move_it_once(bench, monkeypatch):
    assert bench.plan() == 0
    move = migrate_state.Migration.move
    inner = []

    def during(self, plan, note):
        second = bench.plan_file.with_name("second.json")
        second.write_text(bench.plan_file.read_text())
        inner.append(bench.cli("apply", second))
        move(self, plan, note)

    monkeypatch.setattr(migrate_state.Migration, "move", during)
    assert bench.cli("apply", bench.plan_file) == 0
    assert inner == [2] and len(bench.versions(NEW)) == 1


# --- stopped halfway: the lease stays ------------------------------------------------------------


@pytest.mark.parametrize("attr, method, after", [
    ("s3", "put_object", False), ("s3", "put_object", True), ("locks", "put_item", False), ("locks", "put_item", True),
    ("s3", "delete_object", False), ("s3", "delete_object", True),
])
def test_an_unknown_outcome_keeps_the_lease_and_the_old_state(bench, monkeypatch, capsys, attr, method, after):
    assert bench.plan() == 0
    old = set(bench.versions(OLD))
    with monkeypatch.context() as m:
        fail(m, attr, method, TIMEOUT, after)
        assert bench.cli("apply", bench.plan_file) == 3
    evidence = bench.evidence()
    assert bench.lease()["holder_token"] == evidence["lease_token"] and bench.lease()["holder_action"] == "migration"
    assert "state_root" not in bench.record() and old <= set(bench.versions(OLD))
    err = capsys.readouterr().err
    assert "KEPT" in err and "holder_token" in err and SECRET not in err
    # Nothing gets past it: not the same plan again, not a build.
    before = bench.snapshot()
    assert bench.cli("apply", bench.plan_file) == 2 and bench.cli("purge", bench.plan_file) == 2
    assert bench.snapshot() == before
    assert destroy(bench.world, ID).status_code == 409


def test_a_copy_that_is_not_the_state_that_was_read_stops_the_move(bench, monkeypatch):
    assert bench.plan() == 0
    body = migrate_state.Migration.body
    monkeypatch.setattr(migrate_state.Migration, "body", lambda self, key, v: tfstate(3, resources=1) if key == NEW else body(self, key, v))
    assert bench.cli("apply", bench.plan_file) == 3
    assert bench.current(OLD) == tfstate(3) and "state_root" not in bench.record() and bench.lease()["holder_token"]


def test_a_record_that_changed_during_the_move_is_not_switched(bench, monkeypatch):
    assert bench.plan() == 0
    delete = migrate_state.Migration.versions
    calls = []

    def versions(self, prefix):
        calls.append(prefix)
        out = delete(self, prefix)
        if len(calls) == 4:                                                  # the check after the old state was marked
            seed_record(bench.world, ID, "llm-gateway", status="destroying")
        return out

    monkeypatch.setattr(migrate_state.Migration, "versions", versions)
    assert bench.cli("apply", bench.plan_file) == 3
    assert bench.evidence()["stopped"] == "UpdateItem: ConditionalCheckFailedException"
    assert "state_root" not in bench.record() and bench.lease()["holder_token"]


def test_an_interrupted_purge_never_brings_the_old_state_back(bench, monkeypatch):
    assert bench.plan() == 0 and bench.cli("apply", bench.plan_file) == 0
    with monkeypatch.context() as m:
        fail(m, "s3", "delete_object", TIMEOUT)
        assert bench.cli("purge", bench.plan_file) == 3
    assert bench.current(OLD) is None and bench.current(NEW) == tfstate(3) and bench.lease()["holder_token"]


def test_a_check_that_cannot_be_made_is_a_refusal(bench, monkeypatch):
    assert bench.plan() == 0
    before = bench.snapshot()
    monkeypatch.setattr(bench.world.sfn, "get_paginator", lambda op: (_ for _ in ()).throw(TIMEOUT))
    assert bench.cli("apply", bench.plan_file) == 2
    assert bench.snapshot() == before


# --- the lease and lost answers -------------------------------------------------------------------

LOST = ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")


def test_a_claim_whose_answer_was_lost_is_recognised_as_ours(bench, monkeypatch):
    """botocore retries a timed-out call; the retry then fails on the row the first one wrote."""
    assert bench.plan() == 0
    fail(monkeypatch, "records", "update_item", LOST, after=True)
    assert bench.cli("apply", bench.plan_file) == 0
    assert bench.record()["state_root"] == "gateway" and "holder_token" not in bench.lease()


def test_a_claim_with_an_unknown_outcome_is_not_followed_by_a_write(bench, monkeypatch):
    assert bench.plan() == 0
    old = bench.versions()
    fail(monkeypatch, "records", "update_item", TIMEOUT, after=True)
    assert bench.cli("apply", bench.plan_file) == 3
    assert bench.versions() == old and bench.evidence()["lease_token"] == bench.lease()["holder_token"]


def test_the_old_copies_are_kept_while_the_new_state_does_not_continue_them(bench):
    assert bench.plan() == 0 and bench.cli("apply", bench.plan_file) == 0
    bench.put(NEW, tfstate(9, lineage="another"))
    before = bench.snapshot()
    assert bench.cli("purge", bench.plan_file) == 2
    assert bench.snapshot() == before


def test_a_state_written_to_the_old_location_after_the_move_is_not_deleted(bench):
    assert bench.plan() == 0 and bench.cli("apply", bench.plan_file) == 0
    bench.put(OLD, tfstate(5))
    before = bench.snapshot()
    assert bench.cli("purge", bench.plan_file) == 2
    assert bench.snapshot() == before


def test_the_backend_does_not_import_the_tool():
    """It runs with an administrator's rights, by hand."""
    import ast
    from pathlib import Path

    src = Path(migrate_state.__file__).resolve().parents[1]
    assert [p for p in src.rglob("*.py") for n in ast.walk(ast.parse(p.read_text()))
            if isinstance(n, (ast.Import, ast.ImportFrom)) and "migrate_state" in ast.dump(n)] == []
