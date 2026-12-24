"""One execution at a time per Terraform state or fixed resource name, from admission to the
last state of the pipeline. A lease is never expired: it is released only when the work is known
to be over."""

from __future__ import annotations

import ast
import threading
from pathlib import Path

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from secure_alt_deploy_world import FRAMEWORK, REGION, UC
from secure_state_machine import Execution
from test_secure_destroy_teardown import (approve_last, auto_approve, destroy, require_approval, seed_record,
                                          world)  # noqa: F401

FOUNDRY_KEY = f"foundry/{UC}/{FRAMEWORK}"
MACHINE = "arn:aws:states:us-east-1:111111111111:stateMachine:x"
#: A run that fails before CodeBuild: the record is `failed` and owns nothing.
NOTHING_BUILT = {"PackageTemplate": "DynamoDB.InternalServerError"}


def record(world, deployment_id):
    return world.deployments.get_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"})["Item"]


def lock_row(world, key=FOUNDRY_KEY):
    return world.deployments.get_item(Key={"pk": f"STATE#{key}", "sk": "LOCK"}).get("Item", {})


def lease(world, key=FOUNDRY_KEY):
    return lock_row(world, key).get("holder_token")


def hold(world, key=FOUNDRY_KEY, token="someone-else"):
    world.deployments.put_item(Item={"pk": f"STATE#{key}", "sk": "LOCK", "holder_token": token})


def set_failed(world, deployment_id):
    world.deployments.update_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"}, UpdateExpression="SET #s=:s",
                                  ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":s": "failed"})


def deploy(world, name="team-a", key="idem-foundry-0001"):
    return world.post("foundry", key=key, deployment_name=name)


def started(world, name="team-a", key="idem-foundry-0001"):
    """A Foundry deploy whose pipeline has started and not finished: (id, execution input)."""
    auto_approve(world)
    r = deploy(world, name, key)
    assert r.status_code < 300, r.text
    require_approval(world)
    return r.json()["deployment_id"], world.sfn.inputs[-1]


def deployed(world, name="team-a", key="idem-foundry-0001"):
    did, sent = started(world, name, key)
    Execution(sent).run()
    return did, sent


def destroying(world, deployment_id, key="idem-destroy-0001"):
    """An approved destroy whose pipeline has started and not finished: its execution input."""
    assert destroy(world, deployment_id, key).status_code == 202
    r = approve_last(world)
    assert r.status_code == 200, r.text
    return world.sfn.inputs[-1]


def refusal(r):
    assert r.status_code == 409, r.text
    return r.json()["detail"]["code"]


def not_run(r, code):
    """An approval that was recorded and whose execution was refused."""
    assert r.status_code == 502 and code in r.text, r.text


def actions(world):
    return [s["action"] for s in world.sfn.inputs]


def during_start(world, monkeypatch, action):
    """Run `action` while the next StartExecution call is in flight, after admission."""
    real, seen = world.sfn.start_execution, []

    def start(**kwargs):
        monkeypatch.setattr(world.sfn, "start_execution", real)
        seen.append(action())
        return real(**kwargs)

    monkeypatch.setattr(world.sfn, "start_execution", start)
    return seen


def _svc():
    from services.deployment_service import DeploymentService

    return DeploymentService("deployments", REGION)


def direct_start(world, deployment, svc=None):
    from services import state_lock

    return state_lock.start(world.sfn, svc or _svc(), deployment, action="deploy", state_machine_arn=MACHINE,
                            name=f"deploy-{deployment.deployment_id}", sf_input={"action": "deploy"})


# --- admission -------------------------------------------------------------------------


def test_the_lease_travels_with_the_execution_and_marks_the_record(world):
    did, sent = started(world)
    assert sent["state_lock_key"] == FOUNDRY_KEY
    assert sent["state_lock_token"] == lease(world) == record(world, did)["lifecycle_token"]


def test_a_deploy_is_refused_before_approval_while_a_destroy_of_the_same_state_runs(world):
    a, _ = deployed(world)
    destroying(world, a)
    auto_approve(world)
    before, rows = len(world.sfn.inputs), len(world.approval_rows())
    assert refusal(deploy(world, "team-b", "idem-b-000001")) == "state_busy"
    assert len(world.sfn.inputs) == before and len(world.approval_rows()) == rows
    assert [r["deployment_id"] for r in world.deployed_rows() if r["deployment_name"] == "team-b"] == []


def test_a_destroy_is_refused_while_the_deploy_of_that_record_still_runs(world):
    a, _ = started(world)
    set_failed(world, a)  # the backend gave up on it; the pipeline did not
    assert refusal(destroy(world, a)) == "state_busy"


def test_a_deploy_arriving_while_a_destroy_is_starting_does_not_start(world, monkeypatch):
    a, _ = deployed(world)
    assert destroy(world, a).status_code == 202
    auto_approve(world)
    seen = during_start(world, monkeypatch, lambda: deploy(world, "team-b", "idem-b-000001"))
    assert approve_last(world).status_code == 200
    assert seen[0].status_code == 409, seen[0].text
    assert actions(world) == ["deploy", "destroy"]


def test_a_destroy_arriving_while_a_deploy_is_starting_does_not_start(world, monkeypatch):
    a, sent = started(world)
    Execution(sent, fail=NOTHING_BUILT).run()
    assert destroy(world, a).status_code == 202
    auto_approve(world)
    seen = during_start(world, monkeypatch, lambda: approve_last(world))
    assert deploy(world, "team-b", "idem-b-000001").status_code < 300
    not_run(seen[0], "destroy_shared_state")
    assert actions(world) == ["deploy", "deploy"] and record(world, a)["status"] == "failed"


def test_a_destroy_that_loses_the_lease_after_its_preflight_leaves_the_record_deployed(world, monkeypatch):
    from services import state_lock

    a, _ = deployed(world)
    assert destroy(world, a).status_code == 202
    hold(world)
    monkeypatch.setattr(state_lock, "check", lambda *a, **k: None)
    not_run(approve_last(world), "state_busy")
    assert record(world, a)["status"] == "deployed" and actions(world) == ["deploy"] and lease(world) == "someone-else"


@pytest.mark.parametrize("destroy_first", [True, False])
def test_two_approved_commands_on_one_state_cannot_both_start(world, destroy_first):
    a, sent = started(world)
    Execution(sent, fail=NOTHING_BUILT).run()
    assert destroy(world, a).status_code == 202
    assert deploy(world, "team-b", "idem-b-000001").status_code == 202
    pending = [r for r in world.approval_rows() if r["status"] == "pending"]
    pending.sort(key=lambda r: ("delete" not in r["action"]) if destroy_first else ("delete" in r["action"]))
    results = [world.approve(r["request_id"]) for r in pending]
    assert [r.status_code < 300 for r in results] == [True, False], [r.text for r in results]
    assert len(world.sfn.inputs) == 2


class _Serialized:
    """Each table call is atomic, as in DynamoDB; calls of different threads interleave freely."""

    def __init__(self, table, barrier):
        self.table, self.barrier, self.lock, self.local = table, barrier, threading.Lock(), threading.local()

    def __getattr__(self, name):
        call = getattr(self.table, name)

        def run(*args, **kwargs):
            if not getattr(self.local, "met", False):
                self.local.met = True
                self.barrier.wait(timeout=10)
            with self.lock:
                return call(*args, **kwargs)

        return run


@pytest.mark.parametrize("attempt", range(3))
def test_concurrent_claims_of_one_state_start_exactly_one_execution(world, attempt):
    from services import state_lock

    n = 8
    for i in range(n):
        seed_record(world, f"r{i}", "foundry-kyc_banking", {"USE_CASE_ID": UC, "FRAMEWORK": FRAMEWORK}, status="pending")
    svc = _svc()
    records = [svc.get_deployment(f"r{i}") for i in range(n)]
    svc.table = _Serialized(svc.table, threading.Barrier(n))
    outcomes = []

    def claim(d):
        try:
            direct_start(world, d, svc)
            outcomes.append("started")
        except state_lock.StateLockRefused as exc:
            outcomes.append(exc.detail["code"])

    threads = [threading.Thread(target=claim, args=(d,)) for d in records]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes) == ["started"] + ["state_busy"] * (n - 1)
    assert len(world.sfn.inputs) == 1


def test_a_second_live_deployment_on_the_same_state_is_refused_until_the_first_is_destroyed(world):
    a, _ = deployed(world)
    auto_approve(world)
    r = deploy(world, "team-b", "idem-b-000001")
    assert refusal(r) == "state_in_use" and r.json()["detail"]["sharing"] == [a]
    require_approval(world)
    Execution(destroying(world, a)).run()
    auto_approve(world)
    assert deploy(world, "team-b", "idem-b-000002").status_code < 300


def test_the_owner_check_holds_at_the_start_and_not_only_before_approval(world):
    from services import state_lock

    deployed(world)
    seed_record(world, "late", "foundry-kyc_banking", {"USE_CASE_ID": UC, "FRAMEWORK": FRAMEWORK}, status="pending")
    with pytest.raises(state_lock.StateLockRefused) as caught:
        direct_start(world, _svc().get_deployment("late"))
    assert caught.value.detail["code"] == "state_in_use" and lease(world) is None


@pytest.mark.parametrize("status", ["failed", "pending", "rolled_back"])
def test_a_record_that_ever_built_owns_its_state_until_it_is_destroyed(world, status):
    """A failed run, or a redeploy that never started (`pending`), leaves what its build made."""
    seed_record(world, "old-w", "foundry-kyc_banking", {"USE_CASE_ID": UC, "FRAMEWORK": FRAMEWORK},
                status=status, build_id="builds:9")
    auto_approve(world)
    assert refusal(deploy(world)) == "state_in_use"
    assert world.sfn.inputs == []


def test_replaying_a_deploy_returns_its_result_instead_of_a_state_refusal(world):
    a, _ = deployed(world)
    auto_approve(world)
    r = deploy(world)
    assert r.status_code < 300 and r.json()["deployment_id"] == a, r.text
    assert actions(world) == ["deploy"]


def _client_error(code, retries=0, status=400, operation="StartExecution"):
    return ClientError({"Error": {"Code": code, "Message": "x"},
                        "ResponseMetadata": {"RetryAttempts": retries, "HTTPStatusCode": status}}, operation)


@pytest.mark.parametrize("error, released", [
    (_client_error("StateMachineDoesNotExist"), True),
    (_client_error("AccessDeniedException"), True),
    (_client_error("StateMachineDoesNotExist", retries=1), False),
    (_client_error("ExecutionAlreadyExists"), False),
    (_client_error("ExecutionLimitExceeded"), True),
    (_client_error("AccessDeniedException", status=500), False),
    (_client_error("AccessDeniedException", operation="DescribeExecution"), False),
    (_client_error("InternalServerError"), False),
    (ReadTimeoutError(endpoint_url="https://states"), False),
    (ConnectionError("reset"), False),
])
def test_the_lease_is_released_only_when_the_pipeline_certainly_did_not_start(world, monkeypatch, error, released):
    def start(**kwargs):
        raise error

    real = world.sfn.start_execution
    monkeypatch.setattr(world.sfn, "start_execution", start)
    auto_approve(world)
    assert deploy(world).status_code >= 500
    monkeypatch.setattr(world.sfn, "start_execution", real)
    assert (lease(world) is None) == released
    auto_approve(world)
    r = deploy(world, "team-b", "idem-b-000001")
    assert (r.status_code < 300) == released, r.text
    if not released:
        assert refusal(r) == "state_busy"


def _gateway(world):
    auto_approve(world)
    r = world.post("create", {"project_name": "gw-new"}, key="idem-gw-0001", template_id="llm-gateway")
    assert r.status_code < 300, r.text
    did = r.json()["deployment_id"]
    return did, world.sfn.inputs[-1], f"deployment/{did}"


def test_the_pipeline_service_start_uses_the_lease(world, released_gateway_image):
    _, sent, key = _gateway(world)
    assert sent["state_lock_key"] == key and lease(world, key) == sent["state_lock_token"]


def test_a_redeploy_is_refused_before_anything_changes_while_the_last_run_is_unknown(world, released_gateway_image):
    did, _, key = _gateway(world)
    set_failed(world, did)
    before = record(world, did)
    r = world.http.post(f"/deployments/{did}/redeploy",
                        headers={"x-test-principal": "alice@example.com", "Idempotency-Key": "idem-re-0001"})
    assert refusal(r) == "state_busy"
    assert record(world, did) == before and len(world.sfn.inputs) == 1


def test_a_redeploy_takes_the_lease_before_it_repackages(world, released_gateway_image):
    did, sent, key = _gateway(world)
    Execution(sent).run()
    r = world.http.post(f"/deployments/{did}/redeploy",
                        headers={"x-test-principal": "alice@example.com", "Idempotency-Key": "idem-re-0002"})
    assert r.status_code == 200, r.text
    again = world.sfn.inputs[-1]
    assert again["state_lock_token"] == lease(world, key) == record(world, did)["lifecycle_token"]
    assert again["state_lock_token"] != sent["state_lock_token"]


# --- the pipeline ----------------------------------------------------------------------


def test_a_successful_deploy_releases_the_lease(world):
    a, sent = started(world)
    run = Execution(sent).run()
    assert run.status == "SUCCEEDED" and record(world, a)["status"] == "deployed" and lease(world) is None
    assert "destroy_confirmed_at" not in record(world, a)


def test_only_a_completed_destroy_build_confirms_the_destroy(world):
    a, _ = deployed(world)
    run = Execution(destroying(world, a)).run()
    assert run.status == "SUCCEEDED" and lease(world) is None
    row = record(world, a)
    assert row["status"] == "destroyed" and row["destroy_confirmed_at"]
    svc = _svc()
    svc.table.put_item(Item=svc._to_item(svc.get_deployment(a)))
    assert record(world, a)["destroy_confirmed_at"] == row["destroy_confirmed_at"]


@pytest.mark.parametrize("how, released", [
    ({"build": "FAILED"}, True),
    ({"build": "TIMED_OUT"}, False),
    ({"build": "STOPPED"}, False),
    ({"build": "FAULT"}, False),
    ({"poll": "CodeBuild.SdkClientException"}, False),
    ({"start": "States.Timeout"}, False),
    ({"start": "CodeBuild.CodeBuildException"}, False),
    ({"start": "CodeBuild.AccountLimitExceededException"}, True),
    ({"start": "CodeBuild.InvalidInputException"}, True),
    ({"start": "CodeBuild.ResourceNotFoundException"}, True),
    ({"fail": {"ValidateInput": "DynamoDB.ResourceNotFoundException"}}, True),
    ({"fail": {"PackageTemplate": "DynamoDB.InternalServerError"}}, True),
    ({"fail": {"RecordStatusDestroying": "DynamoDB.InternalServerError"}}, True),
    ({"fail": {"ConfirmLease": "DynamoDB.InternalServerError"}}, True),
])
def test_a_failed_run_releases_the_lease_only_when_no_build_can_be_running(world, how, released):
    a, _ = deployed(world)
    run = Execution(destroying(world, a), **how).run()
    assert run.status == "FAILED"
    assert record(world, a)["status"] == "failed" and "destroy_confirmed_at" not in record(world, a)
    assert (lease(world) is None) == released, run.visited
    require_approval(world)
    r = destroy(world, a, "idem-destroy-0002")
    assert r.status_code == (202 if released else 409), r.text
    if not released:
        assert refusal(r) == "state_busy"


def test_the_build_id_is_kept_on_the_lease_for_reconciliation(world):
    a, _ = deployed(world)
    Execution(destroying(world, a), build="TIMED_OUT", name="destroy-run").run()
    row = lock_row(world)
    assert row["holder_build_id"] == "builds:1" and row["holder_deployment_id"] == a
    assert row["holder_execution_arn"].endswith(":destroy-run") and row["holder_action"] == "destroy"
    assert row["holder_execution_name"].startswith(f"destroy-{a}-") and row["holder_state_machine_arn"]


def test_an_execution_without_the_lease_builds_and_writes_nothing(world):
    a, sent = deployed(world)
    before = record(world, a)
    for stale in (sent, {k: v for k, v in sent.items() if not k.startswith("state_lock")}):
        run = Execution(stale).run()
        assert run.status == "FAILED" and run.builds == 0, run.visited
        assert record(world, a) == before


@pytest.mark.parametrize("build", ["SUCCEEDED", "FAILED"])
def test_a_late_completion_cannot_confirm_destroy_or_release_a_newer_lease(world, build):
    """An operator released the lease of a run that was in fact still going."""
    from services import state_lock

    a, _ = deployed(world)
    old = Execution(destroying(world, a), build=build).run(until="CheckBuildStatus")
    assert state_lock.release(_svc().table, FOUNDRY_KEY, old.data["state_lock_token"])
    set_failed(world, a)
    require_approval(world)
    newer = destroying(world, a, "idem-destroy-0002")
    before = record(world, a)
    old.run()
    assert record(world, a) == before and lease(world) == newer["state_lock_token"]


def test_a_late_output_write_cannot_change_the_record_or_release_a_newer_lease(world):
    """The same operator release, one state later: the old build's outputs are about to be stored."""
    from services import state_lock

    a, sent = started(world)
    old = Execution(sent, outputs={"url": {"S": "https://stale.example"}}).run(until="StoreBuildOutputs")
    assert state_lock.release(_svc().table, FOUNDRY_KEY, old.data["state_lock_token"])
    set_failed(world, a)
    require_approval(world)
    newer = destroying(world, a)
    before = record(world, a)
    old.run()
    assert old.status == "FAILED", old.visited
    assert record(world, a) == before and lease(world) == newer["state_lock_token"]


def test_a_successful_deploy_stores_what_its_build_wrote(world):
    a, sent = started(world)
    Execution(sent).run()
    assert record(world, a)["outputs"] == {"url": "https://built.example"}


@pytest.mark.parametrize("fail", [{"ReadOutputArtifact": "S3.NoSuchKeyException"},
                                  {"StoreBuildOutputs": "DynamoDB.ValidationException"}])
def test_outputs_that_cannot_be_stored_fail_the_run_and_release_its_own_lease(world, fail):
    a, sent = started(world)
    run = Execution(sent, fail=fail).run()
    assert run.status == "FAILED" and record(world, a)["status"] == "failed" and lease(world) is None


@pytest.mark.parametrize("change", [{"codecommit_repo": "their-repo"}, {"s3_sha256": ""}])
def test_a_refused_build_source_builds_nothing_and_releases_only_its_own_lease(world, released_gateway_image,
                                                                               change):
    did, sent, key = _gateway(world)
    run = Execution({**sent, **change}).run()
    assert run.status == "FAILED" and run.builds == 0 and "RefuseBuildSource" in run.visited
    assert record(world, did)["status"] == "failed" and lease(world, key) is None

    hold(world, key)
    again = Execution({**sent, **change}).run()
    assert again.status == "FAILED" and again.builds == 0 and lease(world, key) == "someone-else"


def test_the_state_migration_tool_and_the_pipeline_exclude_each_other(world, released_gateway_image):
    """`cli.migrate_state` writes the lease row itself; it has to be the row the pipeline claims."""
    from cli import migrate_state, state_locks

    did, sent, key = _gateway(world)
    migration = migrate_state.Migration(did, "state", "tf-locks")
    with pytest.raises(migrate_state.Refused):  # the pipeline run is not over
        migration.claim("migration-token")
    Execution(sent).run()

    migration.claim("migration-token")
    before = record(world, did)
    set_failed(world, did)
    r = world.http.post(f"/deployments/{did}/redeploy",
                        headers={"x-test-principal": "alice@example.com", "Idempotency-Key": "idem-re-0003"})
    assert refusal(r) == "state_busy" and len(world.sfn.inputs) == 1
    assert record(world, did)["lifecycle_token"] == before["lifecycle_token"]
    released, why = state_locks.release(_svc().table, world.sfn, None, key, checked=True)
    assert not released and "offline migration" in why and lease(world, key) == "migration-token"
    migration.release("migration-token")
    assert lease(world, key) is None


@pytest.mark.parametrize("now_held_by", [None, "someone-else"], ids=["released", "taken"])
def test_the_lease_is_checked_again_right_before_the_build_starts(world, now_held_by):
    """ConfirmLease ran long ago for a stale or redriven execution: an operator may have released
    the lease, or another run may hold it, by the time this one is about to start CodeBuild."""
    a, sent = started(world)
    run = Execution(sent).run(until="NormalizeBuildInput")
    assert "ConfirmLease" in run.visited
    if now_held_by:
        hold(world, token=now_held_by)
    else:
        world.finish()

    run.run()

    assert run.builds == 0 and run.status == "FAILED"
    assert lease(world) == now_held_by and record(world, a)["status"] == "failed"


def test_nothing_stands_between_the_last_lease_check_and_the_build(world):
    _, sent = started(world)
    run = Execution(sent).run()

    assert run.visited[run.visited.index("InvokeCodeBuild") - 1] == "RecheckLease"


def test_a_repeated_completion_changes_nothing(world):
    a, _ = deployed(world)
    run = Execution(destroying(world, a)).run(until="ReleaseLease")
    assert lease(world)
    run.run()
    assert lease(world) is None
    again = Execution(run.data)
    again.next = "ReleaseLease"
    assert again.run().status == "SUCCEEDED"
    assert record(world, a)["status"] == "destroyed" and lease(world) is None


def test_a_failed_release_does_not_fail_a_finished_deploy_and_keeps_the_lease(world):
    a, sent = started(world)
    run = Execution(sent, fail={"ReleaseLease": "DynamoDB.InternalServerError"}).run()
    assert run.status == "SUCCEEDED" and record(world, a)["status"] == "deployed"
    assert lease(world) == sent["state_lock_token"]


def test_a_new_lifecycle_and_any_status_change_drop_an_earlier_confirmation(world):
    from models.deployment import DeploymentStatus

    seed_record(world, "old-1", "t1", status="failed", destroy_confirmed_at="2026-01-01T00:00:00")
    svc = _svc()
    d = svc.get_deployment("old-1")
    d.transition_to(DeploymentStatus.PENDING)
    assert d.destroy_confirmed_at is None
    d = svc.get_deployment("old-1")
    direct_start(world, d)
    assert d.destroy_confirmed_at is None and "destroy_confirmed_at" not in record(world, "old-1")


# --- holders that are not a pipeline run, and reconciliation -----------------------------


def test_an_offline_migration_takes_the_same_lease(world, released_gateway_image):
    from services import state_lock

    did, sent, key = _gateway(world)
    Execution(sent).run()
    table = _svc().table
    assert state_lock.deployment_key(did) == key
    token = state_lock.claim(table, key, deployment_id=did, action="migration")
    set_failed(world, did)
    r = world.http.post(f"/deployments/{did}/redeploy",
                        headers={"x-test-principal": "alice@example.com", "Idempotency-Key": "idem-re-0009"})
    assert refusal(r) == "state_busy" and r.json()["detail"]["action"] == "migration"
    with pytest.raises(state_lock.StateLockRefused):
        state_lock.claim(table, key, deployment_id=did, action="migration")
    assert lock_row(world, key)["holder_deployment_id"] == did and lock_row(world, key)["acquired_at"]
    assert state_lock.release(table, key, token) and lease(world, key) is None


class Aws:
    """DescribeExecution and BatchGetBuilds as the operator's CLI sees them."""

    def __init__(self, execution="SUCCEEDED", build="SUCCEEDED"):
        self.execution, self.build = execution, build

    def describe_execution(self, executionArn):
        assert ":execution:" in executionArn
        if self.execution == "missing":
            raise ClientError({"Error": {"Code": "ExecutionDoesNotExist", "Message": "x"}}, "DescribeExecution")
        if self.execution == "denied":
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "DescribeExecution")
        return {"status": self.execution}

    def batch_get_builds(self, ids):
        return {"builds": [] if self.build == "missing" else [{"id": ids[0], "buildStatus": self.build}]}


def reconcile(world, aws, checked=False):
    from cli import state_locks

    return state_locks.release(_svc().table, aws, aws, FOUNDRY_KEY, checked=checked)


@pytest.mark.parametrize("execution, build, plain, checked", [
    ("RUNNING", "SUCCEEDED", False, False),
    ("ABORTED", "IN_PROGRESS", False, False),
    ("SUCCEEDED", "SUCCEEDED", True, True),
    ("FAILED", "FAILED", True, True),
    ("FAILED", "TIMED_OUT", False, True),
    ("FAILED", "STOPPED", False, True),
    ("FAILED", "FAULT", False, True),
    ("FAILED", "missing", False, True),
    ("FAILED", None, False, True),
    ("missing", None, True, True),
    ("denied", "SUCCEEDED", False, True),
])
def test_a_lease_is_released_by_hand_only_when_the_work_is_over_or_checked(world, execution, build, plain, checked):
    a, _ = deployed(world)
    sent = destroying(world, a)
    run = Execution(sent, build="IN_PROGRESS" if build else "SUCCEEDED")
    run.run(until="CheckBuildStatus" if build else "ConfirmLease")
    for attest, expected in ((False, plain), (True, checked)):
        if lease(world) is None:
            assert expected  # released by the plain call already
            continue
        released, why = reconcile(world, Aws(execution, build or "SUCCEEDED"), checked=attest)
        assert released is expected, why
        assert (lease(world) is None) is expected


def test_a_late_start_of_a_reconciled_lease_builds_nothing(world):
    """The CLI saw no execution; the request that creates it may still arrive."""
    a, _ = deployed(world)
    sent = destroying(world, a)
    assert reconcile(world, Aws("missing"))[0]
    run = Execution(sent).run()
    assert run.status == "FAILED" and run.builds == 0


def test_a_lease_taken_but_not_yet_started_cannot_start_after_it_is_released(world):
    from services import state_lock

    a, _ = deployed(world)
    held = state_lock.admit(_svc(), _svc().get_deployment(a), action="destroy")
    assert reconcile(world, Aws())[0]
    before = len(world.sfn.inputs)
    with pytest.raises(ClientError):
        state_lock.start(world.sfn, _svc(), _svc().get_deployment(a), action="destroy", state_machine_arn=MACHINE,
                         name="destroy-late", sf_input={"action": "destroy"}, lease=held)
    assert len(world.sfn.inputs) == before


def test_a_lease_of_an_offline_holder_is_never_released_by_the_cli(world):
    from services import state_lock

    state_lock.claim(_svc().table, FOUNDRY_KEY, deployment_id="d-1", action="migration")
    for attest in (False, True):
        released, why = reconcile(world, Aws("missing"), checked=attest)
        assert not released and "migration" in why
    assert lease(world)


def test_the_cli_lists_what_is_held_and_why(world):
    from cli import state_locks

    a, _ = deployed(world)
    destroying(world, a)
    (row,) = state_locks.held(_svc().table, Aws("RUNNING"), Aws())
    assert row["state"] == FOUNDRY_KEY and row["holder_deployment_id"] == a and row["verdict"] == "running"
    assert "holder_token" not in row


# --- what shares what ------------------------------------------------------------------


@pytest.mark.parametrize("template_id, parameters, name, expected", [
    ("foundry-kyc_banking", {"USE_CASE_ID": UC, "FRAMEWORK": FRAMEWORK}, "n", (FOUNDRY_KEY, True)),
    ("app-factory-x", {"USE_CASE_ID": "x", "FRAMEWORK": "strands"}, "n", ("foundry/x/strands", True)),
    ("kyc-governance-insights", {"project_name": "a"}, "n", ("kyc-governance-insights", True)),
    ("agent-safety", {}, "n", ("agent-safety", True)),
    ("case-management", {}, "n", ("case-management", True)),
    ("market-surveillance", {}, "n", ("market-surveillance", True)),
    ("merchant-onboarding", {"project_name": "Mer-A"}, "n", ("merchant-onboarding/mer-a", True)),
    ("merchant-onboarding", {}, "n", ("merchant-onboarding/merchant-onboarding", True)),
    ("ai-eval-platform", {"project_name": "My Eval!"}, "n", ("ai-eval-platform/my-eval", True)),
    ("ai-eval-platform", {}, "Prod Eval", ("ai-eval-platform/prod-eval", True)),
    ("shopping-concierge-agent", {"project_name": "Shop-Demo-Environment-1"}, "n",
     ("shopping-concierge-agent/shopdemoenviro", True)),
    ("secure-agentcore-app", {}, "n", (f"secure-agentcore-app/{REGION}", False)),
    ("agentcore-in-a-box", {}, "n", ("deployment/d-1", True)),
    ("sales-recommend", {}, "n", ("deployment/d-1", True)),
    ("foundation-stack", {}, "n", ("deployment/d-1", True)),
    ("llm-gateway", {}, "n", ("deployment/d-1", True)),
    ("a-template-added-later", {}, "n", ("template/a-template-added-later", True)),
])
def test_what_each_template_shares(template_id, parameters, name, expected):
    from services import state_lock

    assert state_lock.lock_key(template_id, "d-1", name, parameters, REGION) == expected


def test_every_shipped_pipeline_template_says_what_it_shares():
    from api.routes import deployments
    from services import state_lock
    from services.template_job_service import has_pipeline_jobs

    jobs = {t.metadata.id for t in deployments.get_catalog().list_templates() if has_pipeline_jobs(t)}
    assert jobs and not [t for t in jobs if state_lock.lock_key(t, "d-1", "n", {}, REGION)[0].startswith("template/")]


def test_every_start_of_the_deployment_pipeline_goes_through_the_lease():
    """Frontier Agents has its own state machine, one state per record and no second action."""
    src = Path(__file__).resolve().parents[1] / "src"
    calls = [str(p.relative_to(src)) for p in src.rglob("*.py") for n in ast.walk(ast.parse(p.read_text()))
             if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "start_execution"]
    assert sorted(calls) == ["api/routes/frontier_agents.py", "services/state_lock.py"]
