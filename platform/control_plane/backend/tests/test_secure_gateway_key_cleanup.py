"""N5/N6: a gateway key is revoked by a scheduled worker, or by the deploy that failed before its
pipeline started. Never by a read, never on doubt, and never twice at once.

Real routes, real approval code and the real command the schedule runs, against moto and a
LiteLLM fake that follows the pinned version's answers.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from types import SimpleNamespace

import boto3
import pytest
from botocore.exceptions import ConnectTimeoutError, ParamValidationError, ReadTimeoutError

from secure_alt_deploy_world import ENDPOINT, MASTER, REGION
from secure_gateway_key_world import (HEADERS, aws_error, change, confirm_teardown, deploy, deploy_world, failed_deploy, key_row,  # noqa: F401
                                      keys, notes, record, records, sweep, world)

OPS = ("foundry", "foundry_git")
READ_ROUTES = ("", "/status", "/logs", "/source-zip", "/sample-data")


# --- N6: reads change nothing ---------------------------------------------------------------


@pytest.mark.parametrize("role", ["VIEWER", "OPERATOR", "ADMIN"])
@pytest.mark.parametrize("status", ["deployed", "destroying", "failed", "destroyed"])
def test_reading_a_deployment_writes_nothing_and_calls_nobody(world, monkeypatch, role, status):
    from core import rbac

    a = deploy(world)
    change(world, a, status=status, **({"destroy_confirmed_at": "2026-12-24T03:00:00Z"} if status == "destroyed" else {}))
    monkeypatch.setattr(rbac, "_extract_role", lambda _r: rbac.Role[role])
    before, calls = world.deployments.scan()["Items"], len(world.lite.calls)
    world.ops.clear()
    world.sfn.inputs.clear()
    for route in READ_ROUTES * 2:
        world.http.get(f"/deployments/{a}{route}", headers=HEADERS)
    world.http.get("/deployments", headers=HEADERS)
    assert world.writes() == [] and len(world.lite.calls) == calls
    assert not [o for s, o, _ in world.ops if s == "secretsmanager"]
    assert world.deployments.scan()["Items"] == before and len(keys()) == 1


# --- N6: the schedule -----------------------------------------------------------------------


@pytest.mark.parametrize("op", OPS)
def test_a_confirmed_teardown_is_cleaned_up_although_nobody_reads_the_record(world, op):
    a = deploy(world, op=op)
    assert sweep()[1]["keys"] == {"in_use": 1} and len(keys()) == 1
    confirm_teardown(world, a)
    code, out = sweep()
    assert (code, out["ok"], out["attention"], out["keys"]) == (0, True, 0, {"revoked": 1})
    assert keys() == {} and world.lite.keys == {} and len(world.lite.deleted) == 1
    assert world.lite.deleted[0][0] == f"{ENDPOINT}/key/delete" and world.lite.paths("/key/delete")[0][3] == f"Bearer {MASTER}"
    assert notes(world, a) == ["The LLM gateway key was revoked."]
    # Later sweeps have nothing to do, however many there are.
    world.ops.clear()
    assert [sweep()[1]["keys"] for _ in range(3)] == [{"closed": 1}] * 3
    assert len(world.lite.deleted) == 1 and len(notes(world, a)) == 1
    assert [o for s, o, _ in world.ops if not o.startswith(("Scan", "Get"))] == []


@pytest.mark.parametrize("change_", [
    {"status": "destroyed"},                                               # an earlier release wrote this without a teardown
    {"status": "destroyed", "destroy_confirmed_at": ""},
    {"status": "destroyed", "destroy_confirmed_at": "yes"},
    {"status": "destroyed_unverified", "destroy_confirmed_at": "2026-12-24T03:00:00Z"},
    {"status": "destroying", "destroy_confirmed_at": "2026-12-24T03:00:00Z"},
    {"status": "failed", "destroy_confirmed_at": "2026-12-24T03:00:00Z"},
], ids=["no-marker", "empty", "not-a-time", "unverified", "destroying", "failed"])
def test_a_key_is_kept_until_the_teardown_is_confirmed(world, change_):
    a = deploy(world)
    item = {**record(world, a), **change_}
    world.deployments.put_item(Item=item)
    world.clock.advance(days=2)
    sweep(), sweep()
    assert world.lite.deleted == [] and len(keys()) == 1 and notes(world, a) == []


@pytest.mark.parametrize("fault", [TimeoutError("t"), 500, 502, 404, ("lost", TimeoutError("t"))],
                         ids=["timeout", "500", "502", "404-from-a-proxy", "done-but-unanswered"])
def test_a_transient_gateway_error_is_retried_until_the_key_is_gone(world, fault):
    a = deploy(world)
    confirm_teardown(world, a)
    world.lite.fault("/key/delete", fault)
    world.lite.fault("/key/info", 503)
    code, out = sweep()
    assert code == 0 and out["keys"] == {"retry": 1} and len(keys()) == 1
    assert notes(world, a) == ["The LLM gateway key is not revoked yet and may still work. The platform tries again."]
    assert sweep()[1]["keys"] == {"waiting": 1}  # not before the pause is over
    world.clock.advance(minutes=16)
    assert sweep()[1]["keys"] == {"revoked": 1}
    assert keys() == {} and world.lite.keys == {} and notes(world, a)[-1] == "The LLM gateway key was revoked."


def test_a_lost_answer_is_settled_by_asking_the_gateway(world):
    a = deploy(world)
    confirm_teardown(world, a)
    world.lite.fault("/key/delete", ("lost", TimeoutError("t")))
    assert sweep()[1]["keys"] == {"revoked": 1}
    assert len(world.lite.deleted) == 1 and keys() == {}
    (asked,) = world.lite.paths("/key/info")
    assert len(asked[2]["key"]) == 64 and "sk-" not in json.dumps(asked[2])  # its hash, never the key, goes in a URL


def test_attempts_are_limited_and_an_operator_can_start_them_again(world):
    from cli import gateway_key_cleanup as cli
    from services import gateway_key_cleanup as cleanup

    a = deploy(world)
    confirm_teardown(world, a)
    world.lite.fault("/key/delete", *[500] * 50)
    for _ in range(cleanup.MAX_ATTEMPTS + 5):
        code, out = sweep()
        world.clock.advance(hours=7)
    assert len(world.lite.deleted) == cleanup.MAX_ATTEMPTS and len(keys()) == 1
    assert key_row(world, a)["key_outcome"] == "unresolved"
    assert len(notes(world, a)) == 2 and "every attempt failed" in notes(world, a)[-1]
    (event, actor), = world.audited
    assert event.action == "secure.gateway_key.cleanup.failed" and actor == "system:gateway-key-cleanup"
    assert cli.main(["--retry", "nope"]) == 1
    world.lite.fault("/key/delete")
    assert cli.main(["--retry", a]) == 0
    assert keys() == {} and key_row(world, a)["key_outcome"] == "revoked" and cli.main(["--retry", a]) == 1


def test_a_key_that_was_given_up_asks_for_attention_until_somebody_settles_it(world):
    from services import gateway_key_cleanup as cleanup

    a = deploy(world)
    confirm_teardown(world, a)
    world.lite.fault("/key/delete", *[500] * 50)
    seen = []
    for _ in range(cleanup.MAX_ATTEMPTS + 40):
        seen.append(sweep()[1]["attention"])
        world.clock.advance(hours=7)
    assert seen == [0] * (cleanup.MAX_ATTEMPTS - 1) + [1] * 41


@pytest.mark.parametrize("state", [{"status": "pending"}, {"status": "failed"}, {"outputs": {}}],
                         ids=["redeploying", "failed", "no-outputs"])
def test_a_gateway_that_is_not_ready_is_waited_for(world, state):
    a = deploy(world)
    confirm_teardown(world, a)
    gateway = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    world.deployments.put_item(Item={**gateway, **state})
    assert sweep()[1]["keys"] == {"retry": 1} and world.lite.deleted == [] and len(keys()) == 1
    world.deployments.put_item(Item=gateway)
    world.clock.advance(minutes=16)
    assert sweep()[1]["keys"] == {"revoked": 1} and keys() == {}


# --- repeated deliveries and overlapping workers --------------------------------------------


def one_simulated_request_at_a_time(monkeypatch):
    """moto only: its backends are not thread-safe. A secret lookup, or the copy of all tables that
    `transact_write_items` makes, iterates a dict that another thread's request is writing
    (`dictionary changed size during iteration`), and a conditional write can lose to another.
    AWS applies each request atomically, so each one runs alone here, and only for that long: the
    sweeps still overlap between any two requests, and the gateway stays fully concurrent."""
    from botocore.client import BaseClient

    locks = {"dynamodb": threading.Lock(), "secretsmanager": threading.Lock()}
    send = BaseClient._make_api_call

    def call(self, *args):
        lock = locks.get(self.meta.service_model.service_name)
        if lock is None:
            return send(self, *args)
        with lock:
            return send(self, *args)

    monkeypatch.setattr(BaseClient, "_make_api_call", call)


def eight_sweeps():
    from services import gateway_key_cleanup as cleanup

    gate, results = threading.Barrier(8), []

    def work():
        gate.wait()
        results.append(cleanup.sweep())

    threads = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in threads], [t.join() for t in threads]
    return results


def test_overlapping_sweeps_make_one_attempt(world, monkeypatch):
    one_simulated_request_at_a_time(monkeypatch)
    ids = [deploy(world, "team-a"), deploy(world, "team-b", framework="strands")]
    for a in ids:
        confirm_teardown(world, a)
    results = eight_sweeps()
    assert len(results) == 8 and sum(r.get("revoked", 0) for r in results) == 2
    assert not any(r.get("errors") for r in results)
    assert len(world.lite.deleted) == 2 and keys() == {} and len(world.audited) == 2
    assert [len(notes(world, a)) for a in ids] == [1, 1]
    assert [int(key_row(world, a)["key_attempts"]) for a in ids] == [1, 1]


def test_workers_that_all_saw_a_key_due_make_one_attempt(world, monkeypatch):
    """Every worker is held at the claim until all eight are there, so each of them has read
    the row as due. Only the ledger's conditional write can then keep it to one attempt."""
    from services import gateway_key_cleanup as cleanup
    from services import gateway_key_ledger as ledger

    one_simulated_request_at_a_time(monkeypatch)
    a = deploy(world)
    confirm_teardown(world, a)
    assert ledger.move(cleanup._table(), a, leave="in_use", to="due", reason="teardown_confirmed")
    all_there, claim, won = threading.Barrier(8), ledger.claim, []

    def together(*args):
        all_there.wait(timeout=30)
        row = claim(*args)
        won.append(row is not None)
        return row

    monkeypatch.setattr(ledger, "claim", together)
    eight_sweeps()
    assert sorted(won) == [False] * 7 + [True]
    assert len(world.lite.deleted) == 1 and int(key_row(world, a)["key_attempts"]) == 1 and keys() == {}


def test_a_second_worker_leaves_a_claimed_key_alone_until_the_claim_ends(world):
    from datetime import timedelta

    from services import gateway_key_cleanup as cleanup
    from services import gateway_key_ledger as ledger

    a = deploy(world)
    confirm_teardown(world, a)
    table = cleanup._table()
    ledger.move(table, a, leave="in_use", to="due", reason="teardown_confirmed")
    assert ledger.claim(table, a, "dead-worker", timedelta(minutes=10))
    assert ledger.claim(table, a, "second", timedelta(minutes=10)) is None
    assert sweep()[1]["keys"] == {"waiting": 1} and world.lite.deleted == []
    world.clock.advance(minutes=11)
    assert sweep()[1]["keys"] == {"revoked": 1} and len(world.lite.deleted) == 1


def test_a_worker_that_lost_its_claim_records_nothing(world, monkeypatch):
    from services import gateway_key_cleanup as cleanup

    a = deploy(world)
    confirm_teardown(world, a)
    real, nested = cleanup._revoke, []

    def slow(row, rec):
        if not nested:  # while this worker hangs, its claim ends and another worker finishes the job
            nested.append(1)
            world.clock.advance(minutes=11)
            nested.append(cleanup.sweep())
        return real(row, rec)

    monkeypatch.setattr(cleanup, "_revoke", slow)
    assert cleanup.sweep() == {"waiting": 1} and nested[1] == {"revoked": 1}
    assert keys() == {} and len(notes(world, a)) == 1 and len(world.audited) == 1
    assert key_row(world, a)["key_outcome"] == "revoked"


@pytest.mark.parametrize("step", ["delete_secret", "finish"])
def test_a_crash_after_the_key_was_deleted_is_finished_later(world, monkeypatch, step):
    """The key is gone, but the worker died before the secret was deleted or the end recorded."""
    from services import gateway_key_ledger as ledger
    from services import llm_gateway_provisioning as svc

    a = deploy(world)
    confirm_teardown(world, a)
    with monkeypatch.context() as m:
        def crash(*_a, **_k):
            raise ReadTimeoutError(endpoint_url="x")
        if step == "finish":
            m.setattr(ledger, "finish", crash)
        else:
            real = svc.LLMGatewayProvisioningService.__init__

            def init(self, *args, **kw):
                real(self, *args, **kw)
                self._sm.delete_secret = crash
            m.setattr(svc.LLMGatewayProvisioningService, "__init__", init)
        code, out = sweep()
        assert (code, out["keys"]) == ((1, {"errors": 1}) if step == "finish" else (0, {"retry": 1}))
    world.clock.advance(hours=1)
    assert sweep()[0] == 0
    assert key_row(world, a)["key_outcome"] in ("revoked", "absent") and keys() == {} and world.lite.keys == {}
    assert "may still work" not in notes(world, a)[-1]


# --- N5: a deploy that fails before its pipeline --------------------------------------------


def _break_packaging(monkeypatch):
    from api.routes import applications

    monkeypatch.setattr(applications.foundry_bundle, "build", lambda *a: (_ for _ in ()).throw(OSError("disk")))


def test_a_deploy_that_fails_in_packaging_gives_its_key_back(world, monkeypatch):
    _break_packaging(monkeypatch)
    a = failed_deploy(world)
    assert record(world, a)["status"] == "failed" and world.sfn.inputs == []
    assert keys() == {} and world.lite.keys == {} and len(world.lite.deleted) == 1
    row = key_row(world, a)
    assert (row["key_state"], row["key_outcome"], row["key_reason"]) == ("closed", "revoked", "packaging_failed")
    assert notes(world, a) == ["The LLM gateway key was revoked."]
    (event, _), = world.audited
    context = json.loads(event.decision_context)
    assert event.action == "secure.gateway_key.cleanup.succeeded" and context["reason"] == "packaging_failed"
    # The same request again answers from the first one: no second key, no second revocation.
    world.post("foundry", key="idem-failed-0001", deployment_name="team-f")
    sweep()
    assert len(world.lite.paths("/key/generate")) == 1 and len(world.lite.deleted) == 1


def test_a_packaging_failure_while_the_gateway_is_down_is_finished_by_the_schedule(world, monkeypatch):
    _break_packaging(monkeypatch)
    world.lite.fault("/key/delete", TimeoutError("t"))
    world.lite.fault("/key/info", TimeoutError("t"))
    a = failed_deploy(world)
    assert len(keys()) == 1 and key_row(world, a)["key_state"] == "due" and "tries again" in notes(world, a)[0]
    world.clock.advance(minutes=16)
    assert sweep()[1]["keys"] == {"revoked": 1} and keys() == {}


REFUSALS = [aws_error("AccessDeniedException", "StartExecution"), aws_error("StateMachineDoesNotExist", "StartExecution"),
            ParamValidationError(report="bad")]
DOUBTS = [
    ReadTimeoutError(endpoint_url="x"), ConnectTimeoutError(endpoint_url="x"), RuntimeError("?"),
    aws_error("AccessDeniedException", "StartExecution", retries=1),  # an earlier try may have started it
    aws_error("ExecutionAlreadyExists", "StartExecution"), aws_error("ThrottlingException", "StartExecution"),
    aws_error("InternalError", "StartExecution", status=500), aws_error("AccessDeniedException", "PutItem"),
]


@pytest.mark.parametrize("op", OPS)
@pytest.mark.parametrize("error", REFUSALS, ids=["denied", "no-machine", "never-sent"])
def test_a_refused_pipeline_start_gives_the_key_back(world, op, error):
    world.sfn.start_error = error
    a = failed_deploy(world, op)
    assert keys() == {} and world.lite.keys == {} and key_row(world, a)["key_reason"] == "pipeline_not_started"
    assert world.asked == []


@pytest.mark.parametrize("op", OPS)
@pytest.mark.parametrize("error", DOUBTS, ids=["read-timeout", "connect-timeout", "other", "refused-after-a-retry",
                                               "already-exists", "throttled", "500", "another-call"])
def test_an_uncertain_pipeline_start_never_costs_a_running_agent_its_key(world, op, error):
    world.sfn.start_error = ("lost", error)
    a = failed_deploy(world, op)
    assert record(world, a)["status"] == "failed" and key_row(world, a)["key_state"] == "held"
    assert sweep()[1]["keys"] == {"held": 1} and world.asked == []  # too early to believe "does not exist"
    world.clock.advance(hours=2)
    assert sweep()[1]["keys"] == {"in_use": 1}
    assert world.asked == [f"arn:aws:states:{REGION}:123456789012:execution:x:deploy-{a}"]
    assert world.lite.deleted == [] and len(keys()) == 1


def test_an_uncertain_start_that_started_nothing_is_cleaned_up_on_step_functions_word(world):
    world.sfn.start_error = ReadTimeoutError(endpoint_url="x")
    a = failed_deploy(world)
    sweep()
    assert len(keys()) == 1
    world.clock.advance(hours=2)
    assert sweep()[1]["keys"] == {"revoked": 1} and keys() == {}
    assert key_row(world, a)["key_reason"] == "pipeline_never_started"


@pytest.mark.parametrize("error", [aws_error("AccessDeniedException", "DescribeExecution"), aws_error("InvalidArn", "DescribeExecution"),
                                   aws_error("ExecutionDoesNotExist", "Other"), ReadTimeoutError(endpoint_url="x")],
                         ids=["denied", "bad-arn", "another-call", "timeout"])
def test_without_a_clear_answer_the_key_is_held(world, error):
    world.sfn.start_error, world.sfn.describe_error = ReadTimeoutError(endpoint_url="x"), error
    failed_deploy(world)
    world.clock.advance(days=5)
    assert sweep()[1]["keys"] == {"held": 1} and len(keys()) == 1 and world.lite.deleted == []


def test_an_old_missing_execution_proves_nothing(world):
    """Step Functions forgets executions. The key stays, and the sweep asks for a person."""
    world.sfn.start_error = ReadTimeoutError(endpoint_url="x")
    failed_deploy(world)
    world.clock.advance(days=31)
    _, out = sweep()
    assert out["keys"] == {"held_without_evidence": 1} and out["attention"] == 1 and world.asked == [] and len(keys()) == 1


@pytest.mark.parametrize("mark", [{"build_id": "b:1"}, {"execution_arn": "arn:x"}, {"failed_stage": "MonitorBuild"},
                                  {"status": "deploying"}, {"history": "validating"}],
                         ids=["build", "execution", "stage", "status", "history"])
def test_a_record_an_execution_has_touched_outweighs_a_missing_execution(world, mark):
    """Another execution name, or a redrive, still leaves its mark on the record."""
    world.sfn.start_error = ReadTimeoutError(endpoint_url="x")
    a = failed_deploy(world)
    seen = mark.pop("history", None)
    history = record(world, a)["status_history"] + ([{"status": seen, "timestamp": "t", "message": "m"}] if seen else [])
    change(world, a, status_history=history, **mark)
    world.clock.advance(hours=2)
    assert sweep()[1]["keys"] == {"in_use": 1} and world.asked == [] and len(keys()) == 1


def test_a_platform_refusal_before_the_start_is_a_409_and_gives_the_key_back(world):
    from services.pipeline_start import StartRefused

    world.sfn.start_error = StartRefused({"code": "state_in_use", "message": "busy"})
    r = world.post("foundry", key="idem-refused-0001")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "state_in_use", r.text
    assert keys() == {} and world.lite.keys == {}


def test_a_lease_lost_at_the_start_is_a_409_and_gives_the_key_back(world, monkeypatch):
    """The real state lease, not a stand-in refusal: another run claims it just before the start."""
    from services import state_lock

    real = state_lock.start

    def start(sfn, svc, deployment, **kwargs):
        state_lock.claim(svc.table, state_lock._key_of(deployment)[0], deployment_id="another", action="deploy")
        return real(sfn, svc, deployment, **kwargs)

    monkeypatch.setattr(state_lock, "start", start)
    r = world.post("foundry", key="idem-lost-lease-0001")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "state_busy", r.text
    assert keys() == {} and world.lite.keys == {} and world.sfn.inputs == []


def test_an_exception_cannot_claim_that_nothing_started():
    from services.pipeline_start import never_started

    lying = RuntimeError("x")
    lying.never_started = True
    assert not never_started(lying)
    no_count = aws_error("AccessDeniedException", "StartExecution")
    del no_count.response["ResponseMetadata"]["RetryAttempts"]
    assert not never_started(no_count)


def test_the_execution_the_cleanup_asks_about_is_the_one_the_routes_start(world, monkeypatch):
    names = []
    start = world.sfn.start_execution
    monkeypatch.setattr(world.sfn, "start_execution", lambda **kw: (names.append((kw["stateMachineArn"], kw["name"])), start(**kw))[1])
    ids = [deploy(world, op=op, framework=f) for op, f in (("foundry", "langchain_langgraph"), ("foundry_git", "strands"))]
    assert [n for _, n in names] == [f"deploy-{i}" for i in ids]
    assert [key_row(world, i)["key_state_machine_arn"] for i in ids] == [m for m, _ in names]


# --- a key whose fate at the mint is unknown -------------------------------------------------


def test_a_minted_key_whose_answer_was_lost_is_found_by_its_alias(world):
    world.lite.fault("/key/generate", ("lost", TimeoutError("t")))
    assert failed_deploy(world, status=502) is None
    assert world.lite.keys == {} and keys() == {}  # no record, no secret, and still revoked at once


def test_a_mint_that_finishes_after_the_failure_is_still_found(world):
    late = {}
    world.lite.fault("/key/generate", TimeoutError("t"))
    real = world.lite._generate
    world.lite._generate = lambda body: (late.update(body), real(body))[1]
    failed_deploy(world, status=502)
    request = world.lite.paths("/key/generate")[0][2]
    (row,) = [i for i in world.deployments.scan()["Items"] if i["sk"] == "GWKEY"]
    assert (row["key_state"], row["key_code"]) == ("due", "mint_may_still_finish")  # "no such key" is not believed yet
    real(request)
    world.clock.advance(minutes=16)
    assert sweep()[1]["keys"] == {"revoked": 1} and world.lite.keys == {}


def test_a_key_with_the_alias_but_another_owner_is_left_alone(world):
    world.lite.fault("/key/generate", ("lost", TimeoutError("t")))
    world.lite.fault("/key/list", 500)
    failed_deploy(world, status=502)
    next(iter(world.lite.keys.values()))["metadata"]["deployment_id"] = "someone-else"
    world.clock.advance(minutes=16)
    _, out = sweep()
    assert out["keys"] == {"kept": 1} and out["attention"] == 1 and world.lite.deleted == []


def test_nothing_is_minted_when_the_key_cannot_be_recorded(world, monkeypatch):
    from services import gateway_key_ledger as ledger

    monkeypatch.setattr(ledger, "open_row", lambda *a, **k: (_ for _ in ()).throw(aws_error("ProvisionedThroughputExceededException", "PutItem")))
    r = world.post("foundry", key="idem-norow-0001")
    assert r.status_code >= 500 and world.lite.calls == [] and keys() == {} and world.sfn.inputs == []


# --- what is written down --------------------------------------------------------------------


def test_the_audit_copy_is_retried_and_never_decides_the_revocation(world):
    a = deploy(world)
    confirm_teardown(world, a)
    world.audit_down = True
    assert sweep()[1]["keys"] == {"revoked": 1} and keys() == {}
    assert sweep()[1]["keys"] == {"audit_pending": 1}
    world.audit_down = False
    assert [sweep()[1]["keys"] for _ in range(2)] == [{"closed": 1}] * 2
    assert len(world.audited) == 3 and len(world.lite.deleted) == 1  # two buffered copies, then the durable one


def test_no_key_or_credential_is_written_down_anywhere(world, capsys, caplog):
    caplog.set_level("DEBUG", logger="services")
    a = deploy(world)
    confirm_teardown(world, a)
    world.lite.fault("/key/delete", 500)
    sweep()
    world.clock.advance(minutes=16)
    sweep()
    assert keys() == {}
    text = world.persisted(caplog) + capsys.readouterr().out + " ".join(e.decision_context for e, _ in world.audited)
    assert "sk-virtual" not in text and MASTER not in text and "123456789012" not in json.dumps(sweep()[1])


def test_a_sweep_that_cannot_read_the_table_fails(world, monkeypatch):
    from services import gateway_key_cleanup as cleanup

    monkeypatch.setattr(cleanup, "_rows", lambda t: (_ for _ in ()).throw(aws_error("AccessDeniedException", "Scan")))
    assert sweep() == (1, {"event": "gateway_key_cleanup", "ok": False, "error": "ClientError"})


def test_one_broken_row_does_not_stop_the_others(world):
    a, b = deploy(world, "team-a"), deploy(world, "team-b", framework="strands")
    for i in (a, b):
        confirm_teardown(world, i)
    row = key_row(world, a)
    del row["key_use_case"]
    world.deployments.put_item(Item=row)
    code, out = sweep()
    assert code == 1 and out["ok"] is False and out["keys"] == {"errors": 1, "revoked": 1}


def test_rows_of_other_owners_in_the_table_are_ignored(world):
    a = deploy(world)
    confirm_teardown(world, a)
    world.deployments.put_item(Item={"pk": "STATE#foundry/kyc_banking/strands", "sk": "LOCK", "status": "destroyed", "deployment_id": a})
    assert sweep()[1]["keys"] == {"revoked": 1}


def test_the_key_row_is_not_a_deployment(world):
    a = deploy(world)
    listed = world.http.get("/deployments", headers=HEADERS).json()
    assert [d["deployment_id"] for d in listed].count(a) == 1
    from services import teardown
    from services.deployment_service import DeploymentService

    assert [r.deployment_id for r in teardown.all_records(DeploymentService("deployments", REGION))].count(a) == 1
    from services.llm_gateway_provisioning import LLMGatewayProvisioningService

    assert LLMGatewayProvisioningService(REGION, "deployments").read_active_gateway()["deployment_id"] == "gw-1"


# --- the table as it really is: many pages, old rows, odd rows ------------------------------


def test_the_sweep_reads_every_page(world, monkeypatch):
    from services import gateway_key_cleanup as cleanup

    ids = [deploy(world, f"team-{i}") for i in range(3)]
    for a in ids:
        confirm_teardown(world, a)
    table = cleanup._table()
    scan, pages = table.scan, []

    def one_at_a_time(**kw):
        assert kw["ConsistentRead"] is True
        pages.append(kw.get("ExclusiveStartKey"))
        return scan(**kw, Limit=1)

    monkeypatch.setattr(table, "scan", one_at_a_time)
    monkeypatch.setattr(cleanup, "_table", lambda: table)
    assert sweep()[1]["keys"] == {"revoked": 3} and len(pages) > 6 and keys() == {}


ODD = [{}, {"status": "destroyed"}, {"status": "destroyed", "template_id": None, "parameters": None},
       {"status": "destroyed", "template_id": "foundry-x", "parameters": "LLM_GATEWAY_API_KEY_SECRET_ARN"},
       {"status": "destroyed", "template_id": "foundry-x", "parameters": {}, "destroy_confirmed_at": 7},
       {"status": None, "status_history": None}, {"status": "failed", "status_history": ["text", None]}]


@pytest.mark.parametrize("odd", ODD, ids=range(len(ODD)))
def test_an_odd_record_neither_stops_the_sweep_nor_gets_a_key_revoked(world, odd):
    a, b = deploy(world, "team-a"), deploy(world, "team-b", framework="strands")
    confirm_teardown(world, b)
    world.deployments.put_item(Item={"pk": "DEPLOY#odd", "sk": "META", **odd})     # a record nobody made a key for
    world.deployments.put_item(Item={"pk": f"DEPLOY#{a}", "sk": "META", **odd})    # and one whose key is in use
    _, out = sweep()
    assert out["keys"]["revoked"] == 1 and len(world.lite.deleted) == 1 and len(keys()) == 1


def test_a_confirmed_record_from_before_key_rows_gets_one_through_an_update_only(world):
    a = deploy(world)
    confirm_teardown(world, a)
    world.deployments.delete_item(Key={"pk": f"DEPLOY#{a}", "sk": "GWKEY"})
    before = record(world, a)
    world.ops.clear()
    assert sweep()[1]["keys"] == {"revoked": 1} and keys() == {}
    assert {o for s, o, _ in world.ops if s == "dynamodb"} == {"Scan", "GetItem", "UpdateItem", "TransactWriteItems"}
    after = record(world, a)
    assert after.pop("status_history")[:-1] == before.pop("status_history") and after == before


def test_the_names_the_schedules_role_may_write_are_not_fields_of_a_deployment(world):
    """IAM cannot tell a key row from its deployment record, so the attribute names must."""
    from models.deployment import Deployment
    from services import gateway_key_ledger as ledger

    a = deploy(world)
    confirm_teardown(world, a)
    world.lite.fault("/key/delete", 500)
    sweep()
    world.clock.advance(minutes=16)
    sweep()
    row = key_row(world, a)
    assert set(row) - {"pk", "sk"} <= ledger.ATTRIBUTES
    assert not ledger.ATTRIBUTES & (set(Deployment.model_fields) | {k for r in records(world) for k in r} | {"destroy_confirmed_at"})
    written = " ".join(b for s, o, b in world.ops if s == "dynamodb" and o in ("UpdateItem", "TransactWriteItems"))
    assert '"ALL_NEW"' not in written and '"ALL_OLD"' not in written


# --- one closing, one record in the audit log --------------------------------------------------


@pytest.fixture
def store(world, monkeypatch):  # noqa: F811
    """The real audit service on a table, in place of the world's recording stand-in."""
    from secure import audit
    from services.govern_audit_service import GovernAuditService

    table = boto3.resource("dynamodb", region_name=REGION).create_table(
        TableName="govern-audit", BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": name, "AttributeType": "S"} for name in ("pk", "sk")])
    for name, value in (("_mem", []), ("_table_ok", None), ("_table_failed_at", None)):
        monkeypatch.setattr(GovernAuditService, name, value)
    service = GovernAuditService("govern-audit", region=REGION)
    monkeypatch.setattr(audit, "service_provider", lambda: service)

    def published():
        bodies = [json.loads(item["data"]) for item in table.scan(ConsistentRead=True)["Items"]]
        return sorted((b for b in bodies if b["action"].startswith("secure.gateway_key.")), key=lambda b: b["action"])

    return SimpleNamespace(service=service, published=published)


class Died(BaseException):
    """The worker's process ends here: nothing in the cleanup may catch it."""


def due_key(world):  # noqa: F811
    a = deploy(world)
    confirm_teardown(world, a)
    return a


@pytest.mark.parametrize("point", ["before_the_record", "after_the_record"])
def test_a_second_sweep_inside_a_publication_adds_no_record(world, store, monkeypatch, point):  # noqa: F811
    from secure import audit
    from services import gateway_key_cleanup as cleanup
    from services import gateway_key_ledger as ledger

    a = due_key(world)
    owner, name = (audit, "command_event") if point == "before_the_record" else (ledger, "audited")
    real, second = getattr(owner, name), []

    def overlapped(*args, **kwargs):
        if not second:
            second.append(None)
            second.append(cleanup.sweep())
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, overlapped)
    cleanup.sweep()
    assert second[1] == {"closed": 1}
    assert len(store.published()) == 1 and key_row(world, a)["key_audited"] is True
    assert len(world.lite.deleted) == 1 and int(key_row(world, a)["key_attempts"]) == 1


def test_overlapping_sweeps_leave_one_record_per_key_in_the_audit_table(world, store, monkeypatch):  # noqa: F811
    one_simulated_request_at_a_time(monkeypatch)
    ids = [deploy(world, "team-a"), deploy(world, "team-b", framework="strands")]
    for a in ids:
        confirm_teardown(world, a)
    assert not any(r.get("errors") for r in eight_sweeps())
    assert sorted(json.loads(b["decision_context"])["target"] for b in store.published()) == sorted(ids)
    assert len(world.lite.deleted) == 2 and [int(key_row(world, a)["key_attempts"]) for a in ids] == [1, 1]


def test_a_refused_append_leaves_the_row_unmarked_and_ends_as_one_record(world, store, monkeypatch):  # noqa: F811
    a = due_key(world)

    def refused(**_):
        raise aws_error("ProvisionedThroughputExceededException", "PutItem")

    with monkeypatch.context() as down:
        down.setattr(store.service.table, "put_item", refused)
        assert sweep()[1]["keys"] == {"revoked": 1}
        assert sweep()[1]["keys"] == {"audit_pending": 1}
        assert store.published() == [] and "key_audited" not in key_row(world, a)
        assert len(store.service._mem) == 1  # the feed still shows it, once
    assert sweep()[1]["keys"] == {"closed": 1}
    assert len(store.published()) == 1 and key_row(world, a)["key_audited"] is True and store.service._mem == []


@pytest.mark.parametrize("point", ["before_the_record", "after_the_record"])
def test_a_worker_that_dies_while_publishing_loses_and_repeats_nothing(world, store, monkeypatch, point):  # noqa: F811
    from services import gateway_key_cleanup as cleanup
    from services import gateway_key_ledger as ledger

    a = due_key(world)

    def die(*args, **kwargs):
        raise Died

    with monkeypatch.context() as dying:
        owner, name = (store.service.table, "put_item") if point == "before_the_record" else (ledger, "audited")
        dying.setattr(owner, name, die)
        with pytest.raises(Died):
            cleanup.sweep()
    assert len(store.published()) == (0 if point == "before_the_record" else 1)
    assert "key_audited" not in key_row(world, a)
    assert sweep()[1]["keys"] == {"closed": 1}
    assert len(store.published()) == 1 and key_row(world, a)["key_audited"] is True
    assert len(world.lite.deleted) == 1


def test_each_closing_has_its_own_record_and_only_its_own_mark(world, store, monkeypatch):  # noqa: F811
    from cli import gateway_key_cleanup as cli
    from services import gateway_key_cleanup as cleanup
    from services import gateway_key_ledger as ledger

    frozen = ledger.now()
    monkeypatch.setattr(ledger, "now", lambda: frozen)  # both closings carry the same time
    monkeypatch.setattr(cleanup, "MAX_ATTEMPTS", 1)
    a = due_key(world)
    world.lite.fault("/key/delete", 500)
    assert sweep()[1]["keys"] == {"unresolved": 1}
    first = len(key_row(world, a)["key_events"])

    with monkeypatch.context() as down:
        refuse_records(down, store, "secure.gateway_key.cleanup.succeeded")
        assert cli.main(["--retry", a]) == 0
    ledger.audited(cleanup._table(), a, first)  # a worker that published the first closing, arriving late
    assert "key_audited" not in key_row(world, a)
    assert sweep()[1]["keys"] == {"closed": 1}
    assert [b["action"].rsplit(".", 1)[1] for b in store.published()] == ["failed", "succeeded"]


def refuse_records(monkeypatch, store, *actions):
    """The audit table refuses these events (every event when none is named)."""
    put = store.service.table.put_item

    def refused(**kwargs):
        if not actions or kwargs["Item"]["category"] == "deployment" and json.loads(kwargs["Item"]["data"])["action"] in actions:
            raise aws_error("ProvisionedThroughputExceededException", "PutItem")
        return put(**kwargs)

    monkeypatch.setattr(store.service.table, "put_item", refused)


def given_up(world, store, monkeypatch, *, published):  # noqa: F811
    """A key whose only attempt failed: closed `unresolved`, with or without its audit record."""
    from services import gateway_key_cleanup as cleanup

    monkeypatch.setattr(cleanup, "MAX_ATTEMPTS", 1)
    a = due_key(world)
    world.lite.fault("/key/delete", 500)
    with monkeypatch.context() as down:
        if not published:
            refuse_records(down, store)
        assert sweep()[1]["keys"] == {"unresolved": 1}
    return a


def outcomes(store):
    return [b["action"].rsplit(".", 1)[1] for b in store.published()]


def test_retry_refuses_while_the_ending_it_would_replace_cannot_be_published(world, store, monkeypatch, capsys):  # noqa: F811
    from cli import gateway_key_cleanup as cli

    a = given_up(world, store, monkeypatch, published=False)
    before, calls = key_row(world, a), list(world.lite.calls)
    capsys.readouterr()
    with monkeypatch.context() as down:
        refuse_records(down, store)
        assert cli.main(["--retry", a]) == 1
    assert json.loads(capsys.readouterr().out) == {"event": "gateway_key_cleanup", "ok": False, "error": "audit_unavailable"}
    assert key_row(world, a) == before and world.lite.calls == calls and store.published() == []
    assert cli.main(["--retry", a]) == 0
    assert keys() == {} and outcomes(store) == ["failed", "succeeded"]


def test_retry_publishes_an_ending_older_than_the_sweeps_still_try(world, store, monkeypatch):  # noqa: F811
    from cli import gateway_key_cleanup as cli

    a = given_up(world, store, monkeypatch, published=False)
    world.clock.advance(days=8)  # past AUDIT_RETRY_LIMIT: no sweep writes it any more
    assert sweep()[1]["keys"] == {"unresolved": 1} and store.published() == []
    assert cli.main(["--retry", a]) == 0
    assert outcomes(store) == ["failed", "succeeded"]


def test_retry_does_not_write_an_ending_that_is_already_recorded(world, store, monkeypatch):  # noqa: F811
    from cli import gateway_key_cleanup as cli

    a = given_up(world, store, monkeypatch, published=True)
    with monkeypatch.context() as down:
        refuse_records(down, store, "secure.gateway_key.cleanup.failed")  # it is not asked to write this again
        assert cli.main(["--retry", a]) == 0
    assert keys() == {} and outcomes(store) == ["failed", "succeeded"]


@pytest.mark.parametrize("point", ["before_the_mark", "before_the_reopening"])
def test_a_retry_that_dies_is_safe_to_run_again(world, store, monkeypatch, point):  # noqa: F811
    from cli import gateway_key_cleanup as cli
    from services import gateway_key_ledger as ledger

    a = given_up(world, store, monkeypatch, published=False)

    def die(*args, **kwargs):
        raise Died

    with monkeypatch.context() as dying:
        dying.setattr(ledger, "audited" if point == "before_the_mark" else "reopen", die)
        with pytest.raises(Died):
            cli.main(["--retry", a])
    assert outcomes(store) == ["failed"] and key_row(world, a)["key_outcome"] == "unresolved"
    assert cli.main(["--retry", a]) == 0
    assert keys() == {} and outcomes(store) == ["failed", "succeeded"]


def test_two_retries_at_once_reopen_once(world, store, monkeypatch):  # noqa: F811
    from cli import gateway_key_cleanup as cli
    from services import gateway_key_ledger as ledger

    a = given_up(world, store, monkeypatch, published=False)
    mark, second = ledger.audited, []

    def overlapped(*args):
        if not second:
            second.append(None)
            second.append(cli.main(["--retry", a]))
        return mark(*args)

    monkeypatch.setattr(ledger, "audited", overlapped)
    assert cli.main(["--retry", a]) == 1 and second[1] == 0
    assert outcomes(store) == ["failed", "succeeded"] and len(world.lite.deleted) == 2  # the failed one and one retry


def test_a_retry_never_drops_an_ending_that_came_after_the_one_it_published(world, store, monkeypatch):  # noqa: F811
    """Between publishing and reopening, another operator retries, that fails too, and its record
    cannot be written. The first retry must not reopen over it."""
    from cli import gateway_key_cleanup as cli
    from services import gateway_key_ledger as ledger

    a = given_up(world, store, monkeypatch, published=True)
    reopen, meanwhile = ledger.reopen, []

    def late(*args, **kwargs):
        if not meanwhile:
            meanwhile.append(None)
            world.clock.advance(minutes=1)
            world.lite.fault("/key/delete", 500)
            with monkeypatch.context() as down:
                refuse_records(down, store)
                meanwhile.append(cli.main(["--retry", a]))
        return reopen(*args, **kwargs)

    monkeypatch.setattr(ledger, "reopen", late)
    assert cli.main(["--retry", a]) == 1 and meanwhile[1] == 0
    row = key_row(world, a)
    assert row["key_outcome"] == "unresolved" and "key_audited" not in row and outcomes(store) == ["failed"]
    assert sweep()[1]["keys"] == {"unresolved": 1}
    assert outcomes(store) == ["failed", "failed"]


def test_the_record_is_written_once_and_never_rewritten(store):
    from models.govern_audit import AuditCategory
    from secure import audit

    def publish(code):
        req = audit.command_event("secure.gateway_key.cleanup.succeeded", source="s", category=AuditCategory.DEPLOYMENT,
                                  actor="a", intent_id="i", action="x", target="t", details={"code": code})
        audit.append_strict_once(req, event_id="ae-same", ts=datetime(2026, 1, 2, 3, 4, 5), created_by="a")

    publish("first")
    publish("second")
    (only,) = store.published()
    assert only["id"] == "ae-same" and json.loads(only["decision_context"])["code"] == "first"


def test_publishing_drops_no_event_that_another_request_buffered(store, monkeypatch):
    """The feed's buffer is shared by the whole process."""
    from models.govern_audit import AuditCategory, AuditEvent
    from secure import audit

    put = store.service.table.put_item
    other = AuditEvent(category=AuditCategory.CONFIG, actor="a", summary="s", action="someone.else")

    def meanwhile(**kwargs):
        store.service._buffer(other)
        return put(**kwargs)

    monkeypatch.setattr(store.service.table, "put_item", meanwhile)
    req = audit.command_event("secure.gateway_key.cleanup.succeeded", source="s", category=AuditCategory.DEPLOYMENT,
                              actor="a", intent_id="i", action="x", target="t")
    audit.append_strict_once(req, event_id="ae-same", ts=datetime(2026, 1, 2), created_by="a")
    assert store.service._mem == [other]
