"""N8: moving a gateway's or foundation's Terraform state to its own prefix, against moto.

Every stop is checked for the three things that matter: what was written, who holds the lease
afterwards, and that no state content is printed or stored outside the bucket.

The old location was open to templates nobody trusts. So a state there is input: the forged ones
below are what such a template could have left, checked against the real gateway template.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError, ConnectTimeoutError

from cli import migrate_state, template_state
from secure_alt_deploy_world import ACCOUNT, REGION
from test_secure_destroy_teardown import destroy, seed_record, world  # noqa: F401

ID, BUCKET, LOCKS = "gw-old", "cp-tf-state", "cp-tf-lock"
OLD, NEW = f"deployments/{ID}/terraform.tfstate", f"gateway/{ID}/terraform.tfstate"
SECRET = "sk-master-value-in-the-state"
LEASE = {"pk": f"STATE#deployment/{ID}", "sk": "LOCK"}


AWS = 'provider["registry.terraform.io/hashicorp/aws"]'
RANDOM = 'provider["registry.terraform.io/hashicorp/random"]'


def resource(kind, label, /, provider=AWS, module="module.litellm", mode="managed", **attributes):
    entry = {"mode": mode, "type": kind, "name": label, "provider": provider,
             "instances": [{"schema_version": 0, "attributes": attributes, "sensitive_attributes": []}]}
    return {"module": module, **entry} if module else entry


#: Resources of the llm-gateway template, as Terraform writes them.
GATEWAY = [
    resource("aws_ecr_repository", "litellm", id="gw-litellm-ab12", arn=f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/gw-litellm-ab12", name="gw-litellm-ab12"),
    resource("aws_secretsmanager_secret", "litellm", id=f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:gw-litellm-ab12-x", name="gw-litellm-ab12"),
    resource("random_password", "postgres_password", RANDOM, id="none", result=SECRET),
]


def tfstate(serial=3, lineage="l-1", resources=None):
    return json.dumps({"version": 4, "terraform_version": "1.13.4", "serial": serial, "lineage": lineage,
                       "outputs": {"master_key": {"value": SECRET, "sensitive": True}},
                       "resources": (GATEWAY if resources is None else resources) + [resource("aws_region", "current", mode="data", id="us-east-1", name="us-east-1")],
                       "check_results": None}).encode()


def digest_of(plan_file):
    return migrate_state._digest(json.loads(plan_file.read_text())) if plan_file.exists() else "none"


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
        self.put(OLD, tfstate(1), days=9)
        self.put(OLD, tfstate(3), days=3)
        self.put(f"{ID}/outputs.json", b'{"old": "outputs"}')

    def aged(self, key, version_id, **age):
        """moto keeps the time a version was written; put it in the past."""
        from moto.s3.models import s3_backends

        for v in s3_backends[ACCOUNT]["global"].buckets[BUCKET].keys.getlist(key):
            if v.version_id == version_id:
                v.last_modified = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(**age)

    def put(self, key, data, digest=True, **age):
        """An object from before the old location was closed, unless its age is given."""
        version = self.s3.put_object(Bucket=BUCKET, Key=key, Body=data)["VersionId"]
        self.aged(key, version, **(age or {"hours": 2}))
        if digest and key.endswith(".tfstate"):
            self.locks.put_item(Item={"LockID": f"{BUCKET}/{key}-md5", "Digest": hashlib.md5(data).hexdigest()})
        return version

    def cli(self, command, *args):
        if command in ("apply", "purge"):
            args = (*args, "--reviewed", digest_of(args[0]))
        return migrate_state.main([command, *map(str, args)])

    def newest(self):
        return next((v["VersionId"] for v in self.s3.list_object_versions(Bucket=BUCKET, Prefix=OLD).get("Versions", []) if v["IsLatest"]), None)

    def plan(self, version=None, since=timedelta(hours=1), *more):
        version = version or self.newest()
        return self.cli("plan", ID, "--state-bucket", BUCKET, "--lock-table", LOCKS, "--plan", self.plan_file,
                        "--protected-since", (datetime.now(timezone.utc) - since).isoformat(), *(["--version-id", version] if version else []), *more)

    def inspect(self, capsys, *more):
        capsys.readouterr()
        assert self.cli("inspect", ID, "--state-bucket", BUCKET, "--lock-table", LOCKS, *more) == 0
        return json.loads(capsys.readouterr().out)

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
    assert plan["source"]["serial"] == 3 and plan["source"]["managed_resources"] == 3 and len(plan["source_versions"]) == 2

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
    "an object written after it was closed": lambda b: b.put(OLD, tfstate(4), minutes=1),
    "outputs written after it was closed": lambda b: b.put(f"{ID}/outputs.json", b"{}", minutes=1),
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


# --- a state is input: what a template of the shared build could have left there ---------------------

FOREIGN = 'provider["registry.terraform.io/attacker/evil"]'


def _instances(entry, **change):
    entry = json.loads(json.dumps(entry))
    entry["instances"][0].update(change)
    return entry


#: {what was forged: (the resource added to a real state, what the refusal must name)}
FORGED = {
    "a type and provider of its own": (resource("evil_thing", "x", FOREIGN), "evil_thing"),
    "a declared resource with a foreign provider": ({**GATEWAY[0], "provider": FOREIGN}, "attacker/evil"),
    "a declared data source with a foreign provider": (resource("aws_caller_identity", "current", FOREIGN, mode="data"), "attacker/evil"),
    "another registry": ({**GATEWAY[0], "provider": 'provider["evil.example/hashicorp/aws"]'}, "evil.example"),
    "a provider alias": ({**GATEWAY[0], "provider": AWS + ".other"}, ".other"),
    "a provider of a module": ({**GATEWAY[0], "provider": "module.litellm." + AWS}, "module.litellm.provider"),
    "a module of its own": (resource("aws_ecr_repository", "litellm", module="module.evil"), "module.evil"),
    "a module inside a real one": (resource("aws_ecr_repository", "litellm", module="module.litellm.module.evil"), "module.evil"),
    "an instance of a real module": (resource("aws_ecr_repository", "litellm", module="module.litellm[0]"), "module.litellm[0]"),
    "a real type under another name": (resource("aws_ecr_repository", "other"), "aws_ecr_repository.other"),
    "a real resource in the wrong place": (resource("aws_ecr_repository", "litellm", module=None), "aws_ecr_repository.litellm"),
    "a type only a data source has": (resource("aws_caller_identity", "current"), "aws_caller_identity.current"),
    "an extra instance": (_instances(GATEWAY[0], index_key=1), "aws_ecr_repository.litellm[1]"),
    "a named instance of a counted resource": (_instances(resource("aws_vpc", "main", module=None, id="vpc-1"), index_key="x"), "aws_vpc.main"),
    "a negative instance": (_instances(resource("aws_vpc", "main", module=None, id="vpc-1"), index_key=-1), "aws_vpc.main"),
    "a deposed object": (_instances(GATEWAY[0], deposed="abcd1234"), "deposed"),
    "the same resource twice": (GATEWAY[0], "twice"),
    "an unknown field": ({**GATEWAY[0], "provider_config": {}}, "provider_config"),
    "an object of another account": (resource("aws_iam_role", "ecs_task_role", arn="arn:aws:iam::999988887777:role/x"), "999988887777"),
    "the state bucket": (resource("aws_iam_role", "ecs_task_role", id=BUCKET), BUCKET),
    "the deployments table": (resource("aws_iam_role", "ecs_task_role", id="deployments"), "deployments"),
    "not a resource": ("evil", "not a Terraform state"),
}


@pytest.mark.parametrize("what", sorted(FORGED))
def test_a_forged_state_is_refused_and_named(bench, capsys, what):
    entry, named = FORGED[what]
    replaces = isinstance(entry, dict) and what != "the same resource twice" and (entry["type"], entry["name"]) == ("aws_ecr_repository", "litellm")
    version = bench.put(OLD, tfstate(4, resources=(GATEWAY[1:] if replaces else GATEWAY) + [entry]))
    before = bench.snapshot()
    assert bench.plan() == 2
    err = capsys.readouterr().err
    assert named in err and SECRET not in err
    assert bench.snapshot() == before and not bench.plan_file.exists()
    seen = next(v for v in bench.inspect(capsys)["versions"] if v["version_id"] == version)
    assert named in seen["refused"]


def test_the_reviewers_forged_state_is_refused(bench, capsys):
    """The repro of finding B1 (secure-n1n10-review-8e6faa6), unchanged but for the call."""
    bench.put(OLD, json.dumps({"version": 4, "serial": 4, "lineage": "l-1", "outputs": {}, "resources": [
        {"mode": "managed", "type": "aws_s3_bucket", "name": "r0", "provider": AWS, "instances": []},
        {"mode": "managed", "type": "evil_thing", "name": "r1", "provider": FOREIGN, "instances": []}]}).encode())
    assert bench.plan() == 2
    assert "state_root" not in bench.record() and bench.versions(NEW) == []
    newest = bench.inspect(capsys)["versions"][0]
    assert newest["providers"] == [FOREIGN, AWS] and newest["resource_types"] == {"aws_s3_bucket": 0, "evil_thing": 0}


def test_a_forged_claim_under_a_declared_address_is_shown_not_accepted_as_owned(bench, capsys):
    """The one thing no check of names can refuse: a declared resource that points at somebody else's object."""
    theirs = "arn:aws:rds:us-east-1:%s:cluster:somebody-elses" % ACCOUNT
    bench.put(OLD, tfstate(4, resources=GATEWAY + [resource("aws_rds_cluster", "postgres", id="somebody-elses", arn=theirs, master_password=SECRET)]), hours=2)
    assert bench.plan() == 0
    out, err = capsys.readouterr()
    plan = json.loads(out)
    first, *others = plan["source"]["claims"]
    assert first["address"] == "module.litellm.aws_rds_cluster.postgres" and first["arn"] == theirs
    assert first["names_this_deployment"] is False and all(c["names_this_deployment"] for c in others)
    written = {v["version_id"]: v["last_modified"] for v in plan["source_versions"]}
    assert first["first_seen"] == plan["source"]["last_modified"] and others[0]["first_seen"] == min(written.values())
    assert plan["ownership_proven"] is False and "does NOT know" in err and SECRET not in out + err


def test_a_plan_shows_providers_types_times_and_the_template_it_was_checked_against(bench, capsys):
    assert bench.plan() == 0
    plan = json.loads(capsys.readouterr().out)
    source = plan["source"]
    assert source["providers"] == [AWS, RANDOM] and source["modules"] == ["module.litellm"]
    assert source["resource_types"] == {"aws_ecr_repository": 1, "aws_secretsmanager_secret": 1, "random_password": 1}
    assert set(source["providers"]) < set(plan["allowed"]["providers"]) and "aws_rds_cluster" in plan["allowed"]["resource_types"]
    assert all(v["last_modified"] for v in plan["source_versions"]) and len(plan["template"]["digest"]) == 64
    assert "random_password" not in json.dumps(source["claims"])             # its id can be the secret


def test_the_version_is_chosen_by_a_person_and_an_older_one_can_be(bench, capsys):
    good = bench.newest()
    forged = bench.put(OLD, tfstate(4, resources=[FORGED["a type and provider of its own"][0]]), digest=False)
    bench.s3.delete_object(Bucket=BUCKET, Key=OLD)
    marker = next(v for v in bench.s3.list_object_versions(Bucket=BUCKET, Prefix=OLD)["DeleteMarkers"])["VersionId"]
    bench.aged(OLD, marker, hours=2)
    seen = bench.inspect(capsys)
    assert [v["last_modified"] for v in seen["versions"]] == sorted((v["last_modified"] for v in seen["versions"]), reverse=True)
    assert {v["version_id"]: v.get("refused") for v in seen["versions"]}[good] is None
    assert bench.plan() == 2 and "--version-id" in capsys.readouterr().err     # never picked by the tool
    for wrong in (forged, marker, "no-such-version"):
        assert bench.plan(wrong) == 2
    assert bench.plan(good) == 0 and json.loads(bench.plan_file.read_text())["source"]["is_newest"] is False
    assert bench.cli("apply", bench.plan_file) == 0
    assert bench.current(NEW) == tfstate(3) and bench.current(OLD) is None
    assert bench.cli("purge", bench.plan_file) == 0 and bench.versions(f"deployments/{ID}/") == []


@pytest.mark.parametrize("since, why", [("2999-01-01T00:00:00Z", "future"), ("2026-01-01T00:00:00", "zone"), ("yesterday", "ISO 8601")])
def test_the_time_the_location_was_closed_must_be_a_past_moment(bench, capsys, since, why):
    assert bench.cli("plan", ID, "--state-bucket", BUCKET, "--lock-table", LOCKS, "--plan", bench.plan_file,
                     "--version-id", bench.newest(), "--protected-since", since) == 2
    assert why in capsys.readouterr().err


def test_only_the_reviewed_plan_is_applied(bench, capsys):
    assert bench.plan() == 0
    assert f"--reviewed {digest_of(bench.plan_file)}" in capsys.readouterr().err
    plan, reviewed, before = json.loads(bench.plan_file.read_text()), digest_of(bench.plan_file), bench.snapshot()
    plan["source"]["version_id"] = plan["source_versions"][-1]["version_id"]
    bench.plan_file.write_text(json.dumps(plan))
    assert migrate_state.main(["apply", str(bench.plan_file), "--reviewed", reviewed]) == 2
    assert bench.snapshot() == before and not bench.evidence_file.exists()


def test_a_template_that_changed_after_the_review_stops_the_move(bench, tmp_path):
    import shutil

    copy = tmp_path / "terraform"
    shutil.copytree(Path(template_state.__file__).resolve().parents[3] / "templates/llm-gateway/iac/terraform", copy, ignore=shutil.ignore_patterns(".terraform"))
    assert bench.plan(None, timedelta(hours=1), "--template-dir", copy) == 0
    (copy / "extra.tf").write_text('resource "null_resource" "extra" {}\n')
    before = bench.snapshot()
    assert bench.cli("apply", bench.plan_file) == 2 and bench.snapshot() == before


def test_the_list_names_what_must_be_closed_before_anything_is_moved(bench, capsys):
    seed_record(bench.world, "fnd-old", "foundation-stack")
    seed_record(bench.world, "gw-moved", "llm-gateway", state_root="gateway")
    seed_record(bench.world, "gw-gone", "llm-gateway", status="destroyed")
    seed_record(bench.world, "sales", "sales-recommend")
    before = bench.snapshot()
    assert bench.cli("list") == 0
    out, err = capsys.readouterr()
    assert [d["deployment_id"] for d in json.loads(out)] == ["fnd-old", ID]
    assert f'build_isolated_deployment_ids = ["fnd-old", "{ID}"]' in err and bench.snapshot() == before


# --- reading the template --------------------------------------------------------------------------


def test_the_reader_knows_the_syntax_it_accepts(tmp_path):
    (tmp_path / "inner").mkdir()
    (tmp_path / "main.tf").write_text("""
# resource "evil_a" "x" {}
/* resource "evil_b" "x" {} */
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5" }
    own = { source = "example.com/team/own" }
  }
}
provider "aws" { alias = "west" }
resource "aws_vpc" "a" {
  provider = aws.west
  for_each = { for k in ["}", "${"{"}"] : k => k }
  policy   = <<-EOT
    resource "evil_c" "x" {
  EOT
}
resource "own_thing" "b" { count = 2 }
resource "terraform_data" "c" {}
module "m" {
  source = "./inner"
  count  = 1
}
""")
    (tmp_path / "inner/main.tf").write_text('data "time_static" "d" {}\n')
    t = template_state.Template(tmp_path)
    assert {".".join([*k[0], *k[1:]]): v for k, v in t.resources.items()} == {
        "managed.aws_vpc.a": (AWS + ".west", str), "managed.own_thing.b": ('provider["example.com/team/own"]', int),
        "managed.terraform_data.c": ('provider["terraform.io/builtin/terraform"]', None),
        "m.data.time_static.d": ('provider["registry.terraform.io/hashicorp/time"]', None)}
    assert t.modules == {("m",): int}


@pytest.mark.parametrize("name, text", [
    ("main.tf.json", "{}"), ("x_override.tf", ""), ("main.tf", 'resource "a_b" "c" {'), ("main.tf", 'module "m" { source = "../other" }'),
    ("main.tf", 'module "m" { source = "terraform-aws-modules/vpc/aws" }'), ("main.tf", "resource = 1"), ("main.tf", 'variable "x" {}'),
])
def test_a_template_it_cannot_read_completely_is_refused(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    with pytest.raises(template_state.Mismatch):
        template_state.Template(tmp_path)


@pytest.mark.parametrize("template", ["llm-gateway", "foundation-stack"])
def test_both_templates_are_read_completely(template):
    import re

    root = Path(template_state.__file__).resolve().parents[3] / "templates" / template / "iac/terraform"
    # Counted per file: joined, a file without a final newline hides the first block of the next one.
    declared = sum(len(re.findall(r'^(?:resource|data) "', f.read_text(), re.M))
                   for f in sorted(root.rglob("*.tf")) if ".terraform" not in f.parts)
    t = template_state.Template(root)
    assert len(t.resources) == declared > 50


@pytest.mark.parametrize("project, value, own", [
    ("gw", f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/gw-litellm-ab12", True), ("gw", "gw-litellm-ab12-postgres-1", True),
    ("gw", "/gw/prod/litellm/config.yaml", True), ("obs", "/aws/ecs/obs-langfuse/clickhouse", True), ("obs", "obs-langfuse.local", True),
    ("gw", f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:gw-old", True),
    # The reviewer's case, then the other ways one project's name is part of another's.
    ("gw", "other-gw-litellm-ffff-postgres", False), ("gw", "gw-2-litellm-ffff", False), ("gw", "gw2-litellm-ffff", False),
    ("gw", "/other/gw-x/config.yaml", False), ("gw", "gw-old2-litellm-ffff", False), ("obs", "obs-langfuse2", False),
    ("g.", "gw-litellm-ab12", False), (None, "None-litellm-ab12", False), ("", "-litellm-ab12", False),
])
def test_only_a_whole_name_counts_as_naming_this_deployment(project, value, own):
    assert bool(migrate_state._own_name(ID, project).search(value)) is own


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
    monkeypatch.setattr(migrate_state.Migration, "body", lambda self, key, v: tfstate(3, resources=GATEWAY[:1]) if key == NEW else body(self, key, v))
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
    bench.put(NEW, tfstate(9, lineage="another"), hours=0)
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
