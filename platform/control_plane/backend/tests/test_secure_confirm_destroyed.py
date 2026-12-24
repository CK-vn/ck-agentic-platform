"""B4: the way out of a record that blocks its own resources and that no build can destroy.

`python -m cli.confirm_destroyed` marks a deployment destroyed only after it has read, under
the state lease, every place its build could have kept Terraform state. Anything it cannot
read or does not know refuses. Real command and real records against moto; Step Functions,
CodeBuild, CodeCommit and the audit store are fakes.
"""

from __future__ import annotations

import hashlib
import io
import json
import threading
import zipfile
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

from secure_alt_deploy_world import ACCOUNT, REGION, World, client_error
from test_secure_destroy_teardown import seed_record

STATE, LOCKS = "platform-tfstate", "terraform-locks"
UC, FW = "kyc_banking", "strands"
STAGES = tuple(f"foundry/{UC}/{FW}/{s}/terraform.tfstate" for s in ("infra", "runtime", "ui"))
EXECUTION = f"arn:aws:states:{REGION}:{ACCOUNT}:execution:x:deploy-"


def tfstate(*managed):
    return json.dumps({"version": 4, "lineage": "l-1", "serial": 3, "resources": [
        {"mode": "managed", "type": t, "name": "r", "instances": [{}]} for t in managed]}).encode()


@pytest.fixture
def world(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        w = World(monkeypatch)
        w.s3.create_bucket(Bucket=STATE)
        w.s3.put_bucket_versioning(Bucket=STATE, VersioningConfiguration={"Status": "Enabled"})
        w.s3.create_bucket(Bucket="source-bundles")
        w.locks = boto3.resource("dynamodb", region_name=REGION).create_table(
            TableName=LOCKS, BillingMode="PAY_PER_REQUEST", KeySchema=[{"AttributeName": "LockID", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "LockID", "AttributeType": "S"}])
        w.running, w.inputs_by_arn, w.builds, w.trees = [], {}, {}, {}

        def describe_execution(executionArn):  # noqa: N803
            if executionArn not in w.inputs_by_arn:
                raise client_error("ExecutionDoesNotExist", "DescribeExecution")
            return {"status": "FAILED", "input": json.dumps(w.inputs_by_arn[executionArn])}

        w.definition = {"States": {"InvokeCodeBuild": {"Parameters": {"EnvironmentVariablesOverride": [
            {"Name": "STATE_BUCKET", "Type": "PLAINTEXT", "Value": STATE}]}}}}
        w.sfn.describe_execution = describe_execution
        w.sfn.describe_state_machine = lambda stateMachineArn: {"definition": json.dumps(w.definition)}
        w.sfn.get_paginator = lambda name: SimpleNamespace(
            paginate=lambda **kw: [{"executions": [{"name": n} for n in w.running]}])

        def get_folder(repositoryName, commitSpecifier, folderPath):  # noqa: N803
            names = w.trees[(repositoryName, commitSpecifier)]
            return {"files": [{"relativePath": n} for n in names if "." in n],
                    "subFolders": [{"relativePath": n} for n in names if "." not in n]}

        w.codecommit.get_folder = get_folder
        from core import aws_clients

        real = aws_clients.client
        codebuild = SimpleNamespace(batch_get_builds=lambda ids: {"builds": [
            {"id": i, "buildStatus": w.builds[i]} for i in ids if i in w.builds]})
        monkeypatch.setattr(aws_clients, "client",
                            lambda service, region=None, *a, **k: codebuild if service == "codebuild" else real(service, region))
        w.audited, w.audit_down = [], False
        from core.config import settings
        from secure import audit

        monkeypatch.setattr(settings, "GOVERN_AUDIT_TABLE_NAME", "govern-audit", raising=False)

        def append(req, created_by):
            w.audited.append((req, created_by))
            return SimpleNamespace(id="e")

        monkeypatch.setattr(audit, "service_provider",
                            lambda: SimpleNamespace(append=append, was_buffered=lambda _i: w.audit_down))
        yield w


def bundle(world, *names):
    """A packaged source bundle holding `names`, and the record fields that pin it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name in names or ("infra/main.tf", "runtime/main.tf"):
            z.writestr(name, "# x")
    world.s3.put_object(Bucket="source-bundles", Key="src.zip", Body=buf.getvalue())
    return {"s3_bucket": "source-bundles", "s3_key": "src.zip", "s3_sha256": hashlib.sha256(buf.getvalue()).hexdigest()}


def foundry(world, deployment_id="dep-1", status="failed", **over):
    fields = {"status": status, **({} if "s3_key" in over else bundle(world)), **over}
    seed_record(world, deployment_id, f"foundry-{UC}", {"USE_CASE_ID": UC, "FRAMEWORK": FW}, **fields)
    return deployment_id


def put_state(world, key, body=None, bucket=STATE):
    world.s3.put_object(Bucket=bucket, Key=key, Body=tfstate() if body is None else body)


def record(world, deployment_id):
    return world.deployments.get_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"})["Item"]


def holders(world):
    return [i for i in world.deployments.scan()["Items"] if i["sk"] == "LOCK" and i.get("holder_token")]


def argv(deployment_id, apply=True):
    args = [deployment_id, "--lock-table", LOCKS]
    return args + (["--reason", "removed by hand, ticket 7", "--checked-no-resources"] if apply else [])


def run(world, capsys, deployment_id, apply=True, extra=()):
    from cli import confirm_destroyed as cli

    capsys.readouterr()
    code = cli.main(argv(deployment_id, apply) + list(extra))
    out = capsys.readouterr().out
    return code, json.loads(out) if out.strip() else {}


def refused(world, capsys, deployment_id, words):
    before = record(world, deployment_id)
    code, out = run(world, capsys, deployment_id)
    assert code == 2 and not out["confirmed"], out
    assert words in " ".join(out["refusals"]), out["refusals"]
    assert record(world, deployment_id) == before and world.audited == []


def blocked(world):
    from services import state_lock
    from services.deployment_service import DeploymentService

    svc = DeploymentService("deployments", REGION)
    return state_lock.check(svc, template_id=f"foundry-{UC}", deployment_id="new", deployment_name="n",
                            parameters={"USE_CASE_ID": UC, "FRAMEWORK": FW}, region=REGION, action="deploy")


def history(status):
    from models.deployment import StatusHistoryEntry

    return StatusHistoryEntry(status=status, timestamp="2026-01-02T00:00:00", message="m")


# --- the dead ends ---------------------------------------------------------------------------


def test_a_failed_first_build_that_created_nothing_is_confirmed_and_stops_blocking(world, capsys):
    a = foundry(world, build_id="p:1")
    world.builds["p:1"] = "FAILED"
    assert blocked(world)["code"] == "state_in_use"

    code, out = run(world, capsys, a)

    assert code == 0 and out["confirmed"], out
    item = record(world, a)
    assert item["status"] == "destroyed" and item["destroy_confirmed_at"].endswith("Z")
    assert "removed by hand, ticket 7" in item["status_history"][-1]["message"]
    assert blocked(world) is None and holders(world) == []
    assert [e.action for e, _ in world.audited] == ["secure.deployment.destroy_confirmed.requested",
                                                    "secure.deployment.destroy_confirmed.succeeded"]
    assert all(actor.startswith("arn:aws:sts::") for _, actor in world.audited)


def test_the_confirmed_record_is_what_the_gateway_key_cleanup_waits_for(world, capsys):
    from services.gateway_key_cleanup import teardown_confirmed

    a = foundry(world)
    assert not teardown_confirmed(record(world, a))

    run(world, capsys, a)

    assert teardown_confirmed(record(world, a))


def test_without_the_apply_flags_it_only_reports(world, capsys):
    a = foundry(world)
    put_state(world, STAGES[0])
    before = world.deployments.scan()["Items"]
    world.ops.clear()

    code, out = run(world, capsys, a, apply=False)

    assert code == 0 and not out["confirmed"] and out["refusals"] == []
    assert [s["key"] for s in out["states"] if s["present"]] == [STAGES[0]]
    assert world.deployments.scan()["Items"] == before and world.writes() == [] and world.audited == []


def test_the_report_shows_what_an_emptied_state_last_held(world, capsys):
    """An empty state can be written over one that held resources; the operator has to see that."""
    a = foundry(world)
    put_state(world, STAGES[0], tfstate("aws_s3_bucket", "aws_iam_role"))
    put_state(world, STAGES[0], tfstate("aws_sqs_queue", "aws_sqs_queue"))
    put_state(world, STAGES[0], b"not a state")
    put_state(world, STAGES[0])
    put_state(world, STAGES[1])

    code, out = run(world, capsys, a, apply=False)

    states = {s["key"]: s for s in out["states"]}
    last = states[STAGES[0]]["last_nonempty"]
    assert code == 0 and (last["resources"], last["types"]) == (2, ["aws_sqs_queue"]), out
    assert last["version_id"] and last["last_modified"]
    assert states[STAGES[1]]["last_nonempty"] is None


def test_the_confirmation_records_which_versions_still_held_resources(world, capsys):
    a = foundry(world)
    put_state(world, STAGES[0], tfstate("aws_s3_bucket"))
    put_state(world, STAGES[0])

    code, out = run(world, capsys, a)

    version = next(s for s in out["states"] if s["key"] == STAGES[0])["last_nonempty"]["version_id"]
    assert code == 0 and out["confirmed"], out
    assert version in str(world.audited[0][0])


def test_a_deleted_state_is_refused_and_says_what_it_held(world, capsys):
    a = foundry(world)
    put_state(world, STAGES[0], tfstate("aws_s3_bucket"))
    world.s3.delete_object(Bucket=STATE, Key=STAGES[0])

    code, out = run(world, capsys, a)

    held = next(s for s in out["states"] if s["key"] == STAGES[0])
    assert code == 2 and held["last_nonempty"]["types"] == ["aws_s3_bucket"], out


@pytest.mark.parametrize("flag", [["--reason", "x"], ["--checked-no-resources"]])
def test_applying_needs_both_a_reason_and_the_operators_statement(world, capsys, flag):
    a = foundry(world)
    with pytest.raises(SystemExit):
        run(world, capsys, a, apply=False, extra=flag)
    assert record(world, a)["status"] == "failed"


@pytest.mark.parametrize("status", ["destroying", "deploying", "failed"])
def test_a_teardown_whose_last_write_failed_is_confirmed_from_its_empty_states(world, capsys, status):
    a = foundry(world, status=status, status_history=[history("deployed")])
    for key in STAGES:
        put_state(world, key)
        world.locks.put_item(Item={"LockID": f"{STATE}/{key}-md5", "Digest": hashlib.md5(tfstate()).hexdigest()})

    code, out = run(world, capsys, a)

    assert code == 0 and record(world, a)["status"] == "destroyed", out


def git_built(world, *tree):
    a = "git-1"
    seed_record(world, a, f"foundry-{UC}", {"USE_CASE_ID": UC, "FRAMEWORK": FW}, status="failed",
                s3_bucket="source-bundles", s3_key=None, execution_arn=EXECUTION + a)
    world.inputs_by_arn[EXECUTION + a] = {"codecommit_repo": "repo", "codecommit_commit": "c" * 40}
    world.trees[("repo", "c" * 40)] = tree or ("infra", "runtime", "README.md")
    return a


def test_a_git_built_app_is_judged_by_the_commit_that_was_built(world, capsys):
    a = git_built(world)

    code, out = run(world, capsys, a)

    assert code == 0 and record(world, a)["status"] == "destroyed", out


def test_a_git_built_app_that_ran_its_own_script_is_unknown(world, capsys):
    refused(world, capsys, git_built(world, "deploy.sh", "infra"), "its own script")


def test_a_git_built_app_whose_execution_history_is_gone_is_unknown(world, capsys):
    a = git_built(world)
    world.inputs_by_arn.clear()

    refused(world, capsys, a, "source of this build cannot be read")


def test_a_historical_destroy_without_a_marker_needs_the_same_check(world, capsys):
    a = foundry(world, status="destroyed")
    put_state(world, STAGES[0], tfstate("aws_s3_bucket"))
    refused(world, capsys, a, "still holds 1 resource")

    put_state(world, STAGES[0])
    code, out = run(world, capsys, a)

    assert code == 0 and record(world, a)["destroy_confirmed_at"], out


def test_a_confirmed_record_is_left_alone(world, capsys):
    a = foundry(world, status="destroyed", destroy_confirmed_at="2026-01-03T00:00:00Z")

    refused(world, capsys, a, "already confirmed")


# --- everything else refuses -----------------------------------------------------------------


def _resource(w):
    put_state(w, STAGES[1], tfstate("aws_iam_role", "aws_s3_bucket"))


def _flat_resource(w):
    put_state(w, "deployments/dep-1/terraform.tfstate", tfstate("aws_s3_bucket"))


def _foreign(w):
    put_state(w, f"foundry/{UC}/{FW}/notes.txt", b"x")


def _unexpected_state(w):
    put_state(w, f"foundry/{UC}/{FW}/extra/terraform.tfstate", tfstate("aws_s3_bucket"))


def _not_a_state(w):
    put_state(w, STAGES[0], b"not json")


def _deleted_state(w):
    put_state(w, STAGES[0])
    w.s3.delete_object(Bucket=STATE, Key=STAGES[0])


def _digest_without_state(w):
    w.locks.put_item(Item={"LockID": f"{STATE}/{STAGES[0]}-md5", "Digest": "0" * 32})


def _digest_mismatch(w):
    put_state(w, STAGES[0])
    w.locks.put_item(Item={"LockID": f"{STATE}/{STAGES[0]}-md5", "Digest": "0" * 32})


def _terraform_lock(w):
    w.locks.put_item(Item={"LockID": f"{STATE}/{STAGES[2]}", "Info": "{}"})


def _running_execution(w):
    w.running.append("destroy-dep-1-1700000000")


def _running_first_execution(w):
    w.running.append("deploy-dep-1")


def _no_bucket(w):
    w.s3.delete_bucket(Bucket=STATE)


def _bundle_gone(w):
    w.s3.delete_object(Bucket="source-bundles", Key="src.zip")


def _bundle_changed(w):
    w.s3.put_object(Bucket="source-bundles", Key="src.zip", Body=b"something else")


@pytest.mark.parametrize("breaks, words", [
    (_resource, "still holds 2 resource"),
    (_flat_resource, "still holds 1 resource"),
    (_foreign, "not part of a Terraform state"),
    (_unexpected_state, "still holds 1 resource"),
    (_not_a_state, "not a readable Terraform state"),
    (_deleted_state, "was deleted"),
    (_digest_without_state, "does not match"),
    (_digest_mismatch, "does not match"),
    (_terraform_lock, "lock is held"),
    (_running_execution, "execution of the pipeline is running"),
    (_running_first_execution, "execution of the pipeline is running"),
    (_no_bucket, "could not be read"),
    (_bundle_gone, "source of this build cannot be read"),
    (_bundle_changed, "source of this build cannot be read"),
], ids=lambda x: getattr(x, "__name__", " ")[1:])
def test_anything_left_or_unreadable_refuses(world, capsys, breaks, words):
    a = foundry(world)
    breaks(world)

    refused(world, capsys, a, words)
    assert holders(world) == []


def test_a_pipeline_that_does_not_name_its_state_bucket_refuses(world, capsys):
    a = foundry(world)
    world.definition = {"States": {}}

    refused(world, capsys, a, "state bucket")


def test_without_a_durable_audit_record_nothing_is_changed(world, capsys):
    a = foundry(world)
    world.audit_down = True

    code, out = run(world, capsys, a)

    assert code == 2 and "audit" in " ".join(out["refusals"])
    assert record(world, a)["status"] == "failed" and holders(world) == []


def test_a_build_still_running_refuses(world, capsys):
    a = foundry(world, build_id="p:2")
    world.builds["p:2"] = "IN_PROGRESS"

    refused(world, capsys, a, "build is running")


def test_a_deployed_record_whose_state_is_missing_is_not_taken_as_empty(world, capsys):
    a = foundry(world, status_history=[history("deployed")])

    refused(world, capsys, a, "was deployed and no state")


@pytest.mark.parametrize("template_id, over, words", [
    ("frontier-agents-aws-devops", {}, "does not know where"),
    ("app-factory-x", {}, "does not know where"),
    ("merchant-onboarding", {}, "does not know where"),
    (f"foundry-{UC}", {"target_account_id": "999999999999"}, "another account"),
    (f"foundry-{UC}", {"iac_type": "cdk"}, "does not know where"),
])
def test_a_build_with_unknown_state_is_left_to_a_person(world, capsys, template_id, over, words):
    fields = {"status": "failed", **bundle(world), **over}
    seed_record(world, "dep-1", template_id, {"USE_CASE_ID": UC, "FRAMEWORK": FW}, **fields)

    refused(world, capsys, "dep-1", words)


def test_a_bundle_with_its_own_script_refuses(world, capsys):
    a = foundry(world, **bundle(world, "deploy.sh"))

    refused(world, capsys, a, "its own script")


# --- the reference applications and the isolated builds --------------------------------------


@pytest.mark.parametrize("template_id, key", [
    ("llm-gateway", "gateway/dep-1/terraform.tfstate"),
    ("llm-gateway", "deployments/dep-1/terraform.tfstate"),
    ("foundation-stack", "foundation/dep-1/terraform.tfstate"),
    ("sales-recommend", "sales-recommend/dep-1/terraform.tfstate"),
])
def test_each_kind_of_build_is_checked_where_it_keeps_state(world, capsys, template_id, key):
    seed_record(world, "dep-1", template_id, status="failed")
    put_state(world, key, tfstate("aws_s3_bucket"))
    refused(world, capsys, "dep-1", "still holds 1 resource")

    put_state(world, key)
    code, out = run(world, capsys, "dep-1")

    assert code == 0 and record(world, "dep-1")["status"] == "destroyed", out


def test_market_surveillance_is_checked_in_its_own_bucket(world, capsys):
    own = f"market-surveillance-tf-state-new-{ACCOUNT}"
    seed_record(world, "dep-1", "market-surveillance", status="failed")
    world.s3.create_bucket(Bucket=own)
    put_state(world, "app-infra/terraform.tfstate", tfstate("aws_lambda_function"), bucket=own)
    refused(world, capsys, "dep-1", "still holds 1 resource")

    put_state(world, "app-infra/terraform.tfstate", bucket=own)
    code, out = run(world, capsys, "dep-1")

    assert code == 0, out


def test_market_surveillance_that_never_made_its_bucket_has_no_state(world, capsys):
    seed_record(world, "dep-1", "market-surveillance", status="failed")

    code, out = run(world, capsys, "dep-1")

    assert code == 0 and record(world, "dep-1")["status"] == "destroyed", out


# --- while it works --------------------------------------------------------------------------


def admit(deployment_id):
    from services import state_lock
    from services.deployment_service import DeploymentService

    svc = DeploymentService("deployments", REGION)
    return state_lock.admit(svc, svc.get_deployment(deployment_id), action="destroy")


def during_the_check(monkeypatch, act):
    from cli import confirm_destroyed as cli

    real, calls = cli.Recovery.inspect, []

    def inspect(self, *args):
        out = real(self, *args)
        calls.append(1)
        if len(calls) == 1:
            act()
        return out

    monkeypatch.setattr(cli.Recovery, "inspect", inspect)


def test_no_run_can_start_while_the_states_are_being_read(world, capsys, monkeypatch):
    from services import state_lock

    a, seen = foundry(world), []

    def start_a_run():
        with pytest.raises(state_lock.StateLockRefused) as refusal:
            admit(a)
        seen.append(refusal.value.detail["action"])

    during_the_check(monkeypatch, start_a_run)

    code, _ = run(world, capsys, a)

    assert code == 0 and seen == ["recovery"]


def test_a_run_that_holds_the_lease_stops_the_recovery(world, capsys):
    a = foundry(world)
    admit(a)

    refused(world, capsys, a, "Another run")
    assert [h["holder_action"] for h in holders(world)] == ["destroy"]


def test_a_record_that_changed_during_the_check_is_not_overwritten(world, capsys, monkeypatch):
    a = foundry(world)

    def another_writer():
        world.deployments.update_item(
            Key={"pk": f"DEPLOY#{a}", "sk": "META"}, UpdateExpression="SET #s = :s, updated_at = :u",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": "deployed", ":u": "2030-01-01T00:00:00"})

    during_the_check(monkeypatch, another_writer)

    code, out = run(world, capsys, a)

    assert code == 2 and "changed while" in " ".join(out["refusals"])
    assert record(world, a)["status"] == "deployed" and not record(world, a).get("destroy_confirmed_at")
    assert holders(world) == []


def test_of_several_recoveries_and_a_run_only_one_holds_the_state(world, monkeypatch):
    """DynamoDB applies each request atomically; moto does not, so each request takes a lock."""
    from botocore.client import BaseClient

    from cli import confirm_destroyed as cli

    a = foundry(world)
    lock, send = threading.RLock(), BaseClient._make_api_call

    def one_request(self, *args):
        with lock:
            return send(self, *args)

    monkeypatch.setattr(BaseClient, "_make_api_call", one_request)
    gate, held, codes = threading.Barrier(5), [], []

    def recover():
        gate.wait()
        codes.append(cli.main(argv(a)))

    def deploy_again():
        gate.wait()
        try:
            held.append(admit(a))
        except Exception:  # noqa: BLE001 - refused
            pass

    threads = [threading.Thread(target=recover) for _ in range(4)] + [threading.Thread(target=deploy_again)]
    [t.start() for t in threads], [t.join() for t in threads]

    assert len(codes) == 4 and codes.count(0) <= 1
    if held:  # the run got the state first, or after a recovery had finished with it
        assert record(world, a).get("lifecycle_token") == held[0].token
    else:
        assert codes.count(0) == 1 and record(world, a)["status"] == "destroyed"
    assert len(holders(world)) == len(held)


def test_a_recovery_that_died_is_released_only_by_an_operator(world):
    from cli import state_locks
    from services import state_lock

    state_lock.claim(world.deployments, f"foundry/{UC}/{FW}", deployment_id="dep-1", action="recovery")
    (row,) = holders(world)

    verdict, why = state_locks.examine(row, world.sfn, None)

    assert verdict == state_locks.UNKNOWN and "recovery" in why
