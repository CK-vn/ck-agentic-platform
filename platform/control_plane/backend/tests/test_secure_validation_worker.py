"""Secure T09 worker: SQS record handling, DLQ routing, scheduled reconcile and temp-draft cleanup."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError

from secure_guardrail_fakes import client_error
from secure_guardrail_world import RICH, build_world
from secure_jobs_world import ALICE, Crash, world  # noqa: F401 - `world` is the fixture

from secure import jobs, worker
from services.guardrail_tools_service import GuardrailToolsService


def rec(job_id, mid="m1", **extra):
    return {"messageId": mid, "body": json.dumps({"v": 1, "job_id": job_id}), **extra}


# ---------------------------------------------------------------------------------------- records


@pytest.mark.parametrize("body", [
    "not json", "[]", "{}", '{"v":1}', '{"v":2,"job_id":"job-aaaaaaaaaaaaaaaaaaaaaaaa"}',
    '{"v":1,"job_id":"../etc"}', '{"v":1,"job_id":"job-aaaaaaaaaaaaaaaaaaaaaaaa","prompt":"leak"}',
    '{"v":1,"job_id":"job-aaaaaaaaaaaaaaaaaaaaaaaa","key":"sk-x"}',
])
def test_a_message_that_is_not_exactly_an_id_is_dropped_not_cycled(world, body):
    out = worker.handler({"Records": [{"messageId": "m1", "body": body}]}, None)
    assert out == {"batchItemFailures": []}  # retrying a malformed message can never succeed
    assert world.runtime.calls == []


def test_an_unknown_job_id_is_a_no_op_and_a_dying_worker_is_not_swallowed(world):
    ok = world.submit()
    out = worker.handler({"Records": [rec("job-" + "b" * 24, "bad"), rec(ok.id, "good")]}, None)
    assert out == {"batchItemFailures": []}  # an unknown id is `missing`: nothing to do
    world.runtime.script[len(world.runtime.calls) + 1] = Crash()  # not an Exception: the batch dies, which SQS redelivers
    job2 = world.submit(key="run-key-0002", dataset=world.dataset(key="ds-key-0002"))
    with pytest.raises(Crash):
        worker.handler({"Records": [rec(job2.id)]}, None)


def test_a_store_outage_is_a_batch_item_failure_so_sqs_redelivers(world):
    job = world.submit()

    class Broken:
        def get_item(self, **kw):
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetItem")

    world.deps.store._t = Broken()
    assert worker.handler({"Records": [rec(job.id, "m9")]}, None) == {"batchItemFailures": [{"itemIdentifier": "m9"}]}


def test_the_function_deadline_leaves_a_margin_to_finalize(world):
    class Ctx:
        @staticmethod
        def get_remaining_time_in_millis():
            return 60_000

    job = world.submit(n=4)
    world.runtime.cost_s = 20  # remaining 60 s - 25 s margin = 35 s: two cases fit
    worker.process_record(rec(job.id), Ctx())
    got = jobs.get_job(ALICE, job.id)
    assert got.state == "partial" and got.failure_code == "deadline_exceeded" and len(world.runtime.calls) == 2


def test_the_jobs_function_ignores_a_schedule_event_and_the_maintenance_function_ignores_queue_records(world):
    job = world.submit()
    assert worker.handler({"source": "aws.events"}, None) == {"batchItemFailures": []}  # no Records: nothing to run
    assert worker.maintenance_handler({"Records": [{"messageId": "m1", "body": "{}"}]}, None) == {"error": "not_a_schedule_event"}
    assert world.runtime.calls == [] and jobs.get_job(ALICE, job.id).state == "queued"


def test_a_dlq_message_is_drained_by_the_maintenance_function_not_run_by_the_jobs_function(world):
    job = world.submit()
    world.runtime.script[1] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    world.clock.advance(400)
    world.sqs.send_message(QueueUrl=world.dlq_url, MessageBody=json.dumps({"v": 1, "job_id": job.id}))
    # the same record arriving on the jobs function is just a job message: it runs nothing it should not
    out = worker.maintenance_handler({"source": "aws.events", "detail-type": "Scheduled Event"}, None)["reconcile"]
    assert out["dead_letters"]["dead_lettered"] == 1
    assert jobs.get_job(ALICE, job.id).state == "dead_lettered"
    assert len(world.runtime.calls) == 1  # draining never runs a case


def test_a_malformed_dlq_body_is_dropped_so_it_cannot_cycle(world):
    world.sqs.send_message(QueueUrl=world.dlq_url, MessageBody='{"v":1,"job_id":"x","prompt":"leak"}')
    assert jobs.drain_dead_letters()["dropped"] == 1
    assert world.sqs.receive_message(QueueUrl=world.dlq_url, VisibilityTimeout=0).get("Messages") is None


# ---------------------------------------------------------------------------------------- scheduled reconcile


def test_the_schedule_sweeps_jobs_and_cleans_temp_drafts_independently(world, monkeypatch):
    class Boom:
        def reconcile_temp_drafts(self):
            raise RuntimeError("bedrock down")

    monkeypatch.setattr(worker, "tools_provider", lambda: Boom())
    world.queue.fail = True
    job = world.submit()
    world.queue.fail = False
    out = worker.maintenance_handler({"source": "aws.events", "detail-type": "Scheduled Event"}, None)["reconcile"]
    assert out["jobs"]["enqueued"] == 1                                    # the sweep still ran
    assert out["temp_drafts"] == {"state": "failed", "code": "RuntimeError"}  # and the failure is reported, not hidden
    assert jobs.get_job(ALICE, job.id).enqueue_state == "sent"


def test_a_sweep_failure_does_not_hide_the_cleanup_result(monkeypatch):
    class Tools:
        def reconcile_temp_drafts(self):
            return {"examined": 2, "deleted": 2, "absent": 0, "failed": 0, "details": []}

    monkeypatch.setattr(worker, "tools_provider", lambda: Tools())
    monkeypatch.setattr(jobs, "deps_provider", lambda: (_ for _ in ()).throw(jobs.JobError(503, "operations_store_not_configured", "x")))
    out = worker.reconcile()
    assert out["jobs"]["state"] == "failed" and out["temp_drafts"]["deleted"] == 2


@pytest.fixture
def gworld(monkeypatch):
    w = build_world(monkeypatch)
    monkeypatch.setattr(worker, "tools_provider", lambda: GuardrailToolsService(w.svc))
    for name in ("sweep", "drain_dead_letters", "sweep_key_references"):
        monkeypatch.setattr(jobs, name, lambda: {"examined": 0})
    return w


def _past():
    return (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()


def _ledger(w, gid="gr9tmp", state="ready", name="ck-tmp-abc", expires=None, with_id=True):
    row = {"pk": "TEMPDRAFT#abc", "sk": "META", "draft_id": "abc", "state": state, "name": name, "expires_at": expires or _past()}
    if with_id:
        row["guardrail_id"] = gid
    w.table.put_item(Item=row)
    return row


def test_scheduled_cleanup_deletes_an_expired_draft_and_reads_back_that_it_is_gone(gworld):
    w = gworld
    w.bedrock.seed({**RICH}, "gr9tmp")
    _ledger(w)
    out = worker.maintenance_handler({"source": "aws.events", "detail-type": "Scheduled Event"}, None)["reconcile"]["temp_drafts"]
    assert out["deleted"] == 1 and "gr9tmp" not in w.bedrock.guardrails
    assert w.table.items[("TEMPDRAFT#abc", "META")]["state"] == "deleted"
    again = worker.reconcile()["temp_drafts"]
    assert again["examined"] == 0  # idempotent


def test_a_delete_that_returns_but_leaves_the_draft_readable_is_not_called_deleted(gworld):
    w = gworld
    w.bedrock.seed({**RICH}, "gr9tmp")
    _ledger(w)
    real = w.bedrock.delete_guardrail
    w.bedrock.delete_guardrail = lambda **kw: {}  # accepted, but nothing is removed
    out = worker.reconcile()["temp_drafts"]
    assert out["deleted"] == 0 and out["failed"] == 1
    assert w.table.items[("TEMPDRAFT#abc", "META")]["state"] == "delete_unconfirmed"
    w.bedrock.delete_guardrail = real
    assert worker.reconcile()["temp_drafts"]["deleted"] == 1


def test_a_timed_out_listing_never_concludes_the_draft_is_absent(gworld):
    """The create outcome was unknown (no guardrail id). If the by-name lookup cannot complete, the row stays."""
    w = gworld
    w.bedrock.seed({**RICH}, "gr9tmp")
    w.bedrock.guardrails["gr9tmp"]["DRAFT"]["name"] = "ck-tmp-abc"
    _ledger(w, state="creating", with_id=False)
    w.bedrock.fail["list_guardrails"] = client_error("ThrottlingException", "ListGuardrails")
    out = worker.reconcile()["temp_drafts"]
    assert out["failed"] == 1 and out["absent"] == 0 and "gr9tmp" in w.bedrock.guardrails
    assert w.table.items[("TEMPDRAFT#abc", "META")]["state"] == "creating"
    del w.bedrock.fail["list_guardrails"]
    assert worker.reconcile()["temp_drafts"]["deleted"] == 1 and "gr9tmp" not in w.bedrock.guardrails


def test_cleanup_never_touches_a_guardrail_outside_its_ledger(gworld):
    w = gworld
    w.bedrock.seed({**RICH}, "gr1real")
    _ledger(w, gid="gr9tmp")  # the ledger names a draft that no longer exists
    out = worker.reconcile()["temp_drafts"]
    assert "gr1real" in w.bedrock.guardrails
    assert [c for c in w.bedrock.calls if c[0] == "delete_guardrail"] == [("delete_guardrail", {"guardrailIdentifier": "gr9tmp"})]
    assert out["failed"] == 0


# ---------------------------------------------------------------------------------------- review F7: the maintenance function takes ONE event


SCHEDULE = {"source": "aws.events", "detail-type": "Scheduled Event"}


class Spies:
    """Every maintenance duty and every dependency it could reach, counting."""

    def __init__(self, monkeypatch, world=None):
        self.calls = []
        for name in ("sweep", "drain_dead_letters", "sweep_key_references"):
            monkeypatch.setattr(jobs, name, lambda n=name: self.calls.append(n) or {"examined": 0})
        monkeypatch.setattr(worker, "tools_provider", lambda: self.calls.append("tools") or type("T", (), {"reconcile_temp_drafts": lambda s: {}})())
        real = jobs.deps_provider
        monkeypatch.setattr(jobs, "deps_provider", lambda: self.calls.append("deps") or real())


@pytest.mark.parametrize("event", [
    {},
    {"source": "aws.events"},                                        # one marker
    {"detail-type": "Scheduled Event"},                              # the other marker
    {"source": "aws.events", "detail-type": "Other"},                # one right, one wrong
    {"source": "someone.else", "detail-type": "Scheduled Event"},
    {"source": "aws.events", "detail-type": None},
    {"source": "AWS.EVENTS", "detail-type": "Scheduled Event"},     # exact, not case-insensitive
    {"source": "aws.events", "detail-type": "Scheduled Event "},
    {"source": ["aws.events"], "detail-type": "Scheduled Event"},
    {"Records": [{"messageId": "m1", "body": "{}"}], "source": "aws.events"},
    {"Records": [{"messageId": "m1", "body": "{}"}]},
])
def test_the_maintenance_function_refuses_anything_but_both_exact_schedule_markers_and_touches_nothing(world, monkeypatch, event):
    # Real work waiting for a maintenance run: an unsent job message, a dead letter, an unclaimed key reference, a temp-draft ledger row.
    world.queue.fail = True
    job = world.submit()
    world.queue.fail = False
    world.issue_key()
    ref = world.stage_key()
    world.clock.advance(world.cfg.keyref_stage_ttl_s + 1)
    world.sqs.send_message(QueueUrl=world.dlq_url, MessageBody=json.dumps({"v": 1, "job_id": job.id}))
    spies = Spies(monkeypatch)
    assert worker.maintenance_handler(event, None) == {"error": "not_a_schedule_event"}
    assert spies.calls == []                                    # no duty, no dependency, no AWS client was even built
    assert world.queued_bodies() == []                          # nothing re-sent to the jobs queue
    assert world.sqs.receive_message(QueueUrl=world.dlq_url, VisibilityTimeout=0).get("Messages")  # the dead letter is untouched
    assert jobs.get_job(ALICE, job.id).enqueue_state == "pending" and jobs.get_job(ALICE, job.id).state == "queued"
    assert world.deleted_secrets == [] and world.sm.describe_secret(SecretId=ref).get("DeletedDate") is None


def test_the_exact_generated_eventbridge_input_is_accepted_and_runs_every_duty(world, monkeypatch):
    import json as _json
    from pathlib import Path

    svc = _json.loads((Path(__file__).resolve().parents[2] / "infrastructure" / "aws-backend" / "service.json").read_text())
    rule = svc["Resources"]["SecureMaintenanceSchedule"]["Properties"]
    (target,) = rule["Targets"]
    generated = _json.loads(target["Input"])
    assert generated == SCHEDULE  # the handler accepts exactly what the rule sends
    spies = Spies(monkeypatch)
    out = worker.maintenance_handler(generated, None)
    assert set(out["reconcile"]) == {"jobs", "dead_letters", "key_references", "temp_drafts"}
    assert spies.calls == ["sweep", "drain_dead_letters", "sweep_key_references", "tools"]
    # The permission stays scoped to the one rule and the one function.
    perm = svc["Resources"]["SecureMaintenanceSchedulePermission"]["Properties"]
    assert perm["SourceArn"] == {"Fn::GetAtt": ["SecureMaintenanceSchedule", "Arn"]} and perm["FunctionName"] == {"Ref": "SecureMaintenance"}
    assert perm["Principal"] == "events.amazonaws.com"
    assert [t["Arn"] for t in rule["Targets"]] == [{"Fn::GetAtt": ["SecureMaintenance", "Arn"]}]


def test_extra_fields_on_a_real_scheduled_event_do_not_matter(world, monkeypatch):
    spies = Spies(monkeypatch)
    worker.maintenance_handler({**SCHEDULE, "id": "e-1", "account": "111111111111", "detail": {}}, None)
    assert spies.calls == ["sweep", "drain_dead_letters", "sweep_key_references", "tools"]
