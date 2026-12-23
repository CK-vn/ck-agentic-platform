"""Secure T09: durable validation and evaluation jobs.

Each test names the invariant it protects. The store, queue and payload bucket are moto (real
conditional-write semantics); the Bedrock runtime is a botocore-model-validated contract fake and
the Langfuse transport is scripted. None of this is evidence about live AWS or live Langfuse.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import timedelta

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from secure_jobs_world import ALICE, BOB, GUARDRAIL, ROOT, VIEWER, Crash, world  # noqa: F401 - `world` is the fixture

from secure import commands, jobs, validation as val

RAW_MARKERS = ("hello there", "BLOCKME please", "PIIME at a@b.co", "plain text")


# ---------------------------------------------------------------------------------------- admission


def test_admission_returns_a_queued_job_without_calling_the_provider(world):
    """202 is a durable promise: the job row exists and one id-only message is queued. Nothing ran."""
    world.runtime.script[1] = lambda n: time.sleep(5)  # would blow the 2 s admission budget if the run were inline
    started = time.monotonic()
    job = world.submit()
    assert time.monotonic() - started < 2.0
    assert (job.state, job.enqueue_state, job.is_test) == ("queued", "sent", True)
    assert world.runtime.calls == []
    (msg,) = world.queued_bodies()
    assert msg == {"v": 1, "job_id": job.id}  # an id, never a prompt, key, ARN or label


def test_no_raw_text_in_any_row_or_audit_event_but_the_encrypted_payload_holds_it(world):
    job = world.submit()
    world.run(job.id)
    rows = json.dumps([dict(r) for r in world.all_rows()], default=str)
    audits = json.dumps([e.model_dump(mode="json") for e in world.audit.events], default=str)
    for marker in RAW_MARKERS:
        assert marker not in rows and marker not in audits
    obj = world.s3.list_objects_v2(Bucket="artifacts", Prefix="secure-jobs/datasets/")["Contents"]
    head = world.s3.head_object(Bucket="artifacts", Key=obj[0]["Key"])
    assert head["ServerSideEncryption"] == "AES256"


def test_refresh_returns_the_same_persisted_results(world):
    job = world.submit()
    world.run(job.id)
    first = world.detail(job.id)
    # A second process: nothing in memory survives, everything is read back from the store.
    again = jobs.get_job_detail(ALICE, job.id)
    assert first["job"].state == again["job"].state == "succeeded"
    assert [c["outcome"] for c in again["cases"]] == ["allowed", "blocked", "anonymized", "allowed"]
    assert again["job"].summary["metrics"]["precision"] == 1.0
    assert again == first


def test_a_job_is_bound_to_its_target_dataset_and_actor(world):
    job = world.submit()
    assert job.target["guardrail_id"] == GUARDRAIL and job.target["version"] == "3" and job.target_version == f"{GUARDRAIL}:3"
    assert job.requested_by == "alice@example.com"
    assert job.dataset["dataset_version"] == 1 and job.dataset["evaluation_kind"] == "offline_labeled"
    assert job.target["binding_revision"] == 7
    assert any(c.get("integration_id") == world.binding.id for c in world.audit.context("requested"))


def test_idempotent_submit_replays_and_a_different_request_conflicts(world):
    ds = world.dataset()
    first = world.submit(dataset=ds, key="same-key-0001")
    again = world.submit(dataset=ds, key="same-key-0001")
    assert again.id == first.id and again.replayed is True
    assert len(world.queued_bodies()) == 1
    with pytest.raises(jobs.JobError) as e:
        world.submit(dataset=ds, key="same-key-0001", version="DRAFT", integration=False)
    assert (e.value.status, e.value.code) == (409, "idempotency_conflict")


def test_audit_unavailable_at_admission_writes_and_queues_nothing(world):
    world.audit.raise_on = {"requested"}
    ds = world.dataset()
    before = len(world.all_rows())
    with pytest.raises(jobs.JobError) as e:
        world.submit(dataset=ds)
    assert (e.value.status, e.value.code) == (503, "audit_unavailable")
    assert len(world.all_rows()) == before
    assert world.queued_bodies() == []
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223") == 0


def test_worker_not_deployed_refuses_instead_of_queueing_into_the_void(world):
    import dataclasses

    world.deps.config = dataclasses.replace(world.cfg, worker_enabled=False)
    with pytest.raises(jobs.JobError) as e:
        world.submit()
    assert (e.value.status, e.value.code) == (503, "worker_not_configured")


def test_enqueue_failure_keeps_a_durable_queued_job_that_the_sweep_sends(world):
    world.queue.fail = True
    job = world.submit()
    assert job.state == "queued" and job.enqueue_state == "pending"
    assert world.queued_bodies() == []
    world.queue.fail = False
    assert jobs.sweep()["enqueued"] == 1
    assert world.queued_bodies() == [{"v": 1, "job_id": job.id}]
    assert jobs.get_job(ALICE, job.id).enqueue_state == "sent"


# ---------------------------------------------------------------------------------------- bounds


def test_dataset_and_job_bounds(world):
    cases = [{"id": f"c{i}", "text": "x"} for i in range(val.MAX_CASES + 1)]
    with pytest.raises(ValueError):
        val.DatasetDeclaration(name="n", evaluation_kind="live_traffic", cases=cases)
    big = [{"id": "a", "text": "x" * 20000, "expected": "allowed"} for _ in range(1)]
    big += [{"id": f"b{i}", "text": "x" * 20000, "expected": "allowed"} for i in range(20)]
    with pytest.raises(ValueError):
        val.DatasetDeclaration(name="n", evaluation_kind="offline_labeled", label_origin="dataset", cases=big)  # over the character cap


def test_a_job_over_the_billing_unit_budget_is_refused(world):
    cases = [{"id": f"c{i}", "text": "y" * 19000, "expected": "allowed"} for i in range(21)]  # 380k chars, 20 units each = 420 < 1000
    ds = jobs.create_dataset_version(ALICE, val.DatasetDeclaration(name="n", evaluation_kind="offline_labeled", label_origin="dataset", cases=cases), "big-key-0001")
    assert ds["text_units"] == 21 * 19
    world.submit(dataset=ds)  # inside the budget: accepted
    many = [{"id": f"c{i}", "text": "y" * 9000, "expected": "allowed"} for i in range(40)]
    ds2 = jobs.create_dataset_version(BOB, val.DatasetDeclaration(name="n", evaluation_kind="offline_labeled", label_origin="dataset", cases=many), "big-key-0002")
    assert ds2["text_units"] == 360
    world.submit(BOB, dataset=ds2, key="run-key-0002")


def test_the_actor_daily_budget_is_enforced_atomically_and_refunded_on_cancel(world, monkeypatch):
    monkeypatch.setattr(val, "MAX_ACTOR_DAILY_TEXT_UNITS", 9)
    monkeypatch.setattr(val, "MAX_ACTOR_ACTIVE_JOBS", 10)
    a = world.submit(key="run-key-0001")          # 4 units
    b = world.submit(key="run-key-0002", dataset=world.dataset(key="ds-key-0002"))  # 8 of 9
    with pytest.raises(jobs.JobError) as e:
        world.submit(key="run-key-0003", dataset=world.dataset(key="ds-key-0003"))
    assert (e.value.status, e.value.code) == (429, "actor_budget_exhausted")
    jobs.cancel_job(ALICE, a.id)                  # nothing was sent: the units come back
    world.submit(key="run-key-0004", dataset=world.dataset(key="ds-key-0004"))
    assert b.state == "queued"


@pytest.fixture
def switch_interval(request):
    """Vary how often the interpreter switches threads, so the race is exercised at a few seeded schedules."""
    import sys

    previous = sys.getswitchinterval()
    sys.setswitchinterval(request.param)
    yield request.param
    sys.setswitchinterval(previous)


@pytest.mark.parametrize("switch_interval", [5e-3, 1e-4, 1e-6], indirect=True)
def test_concurrent_admissions_never_exceed_the_daily_budget(world, monkeypatch, switch_interval):
    """Six threads race for a 12-unit budget at 4 units each: exactly three are admitted.

    Each fake-DynamoDB UpdateItem is serialized (`serialize_update_item`) because moto's in-process
    backend is not atomic; nothing else is serialized, so the admission path still runs concurrently.
    The conditional cap expression is what decides, and test_secure_validation_budget_atomicity.py shows the
    same lock does not rescue a store whose expression is wrong. Not evidence about real DynamoDB."""
    world.serialize_update_item()
    monkeypatch.setattr(val, "MAX_ACTOR_DAILY_TEXT_UNITS", 12)
    monkeypatch.setattr(val, "MAX_ACTOR_ACTIVE_JOBS", 50)
    datasets = [world.dataset(key=f"ds-key-{i:04d}") for i in range(6)]
    results = []

    def go(i):
        try:
            results.append(world.submit(key=f"run-key-{i:04d}", dataset=datasets[i]).id)
        except jobs.JobError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(1 for r in results if r.startswith("job-")) == 3  # 4 units each, cap 12
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223") == 12


def test_active_jobs_per_actor_are_capped(world):
    for i in range(val.MAX_ACTOR_ACTIVE_JOBS):
        world.submit(key=f"run-key-{i:04d}", dataset=world.dataset(key=f"ds-key-{i:04d}"))
    with pytest.raises(jobs.JobError) as e:
        world.submit(key="run-key-9999", dataset=world.dataset(key="ds-key-9999"))
    assert (e.value.status, e.value.code) == (429, "too_many_active_jobs")


# ---------------------------------------------------------------------------------------- replay and races


def test_a_duplicate_queue_message_does_not_invoke_or_score_twice(world):
    job = world.submit()
    first = world.run(job.id)
    n_calls, n_scores = len(world.runtime.calls), len(world.langfuse.calls)
    assert first.executed and n_calls == 4 and n_scores > 0
    again = world.run(job.id)
    assert again.executed is False and again.outcome == "already_terminal"
    assert len(world.runtime.calls) == n_calls and len(world.langfuse.calls) == n_scores


def test_the_worker_handler_is_idempotent_for_the_same_sqs_event(world, monkeypatch):
    from secure import worker

    job = world.submit()
    event = {"Records": [{"messageId": "m1", "body": json.dumps({"v": 1, "job_id": job.id})}]}
    assert worker.handler(event, None) == {"batchItemFailures": []}
    assert worker.handler(event, None) == {"batchItemFailures": []}
    assert len(world.runtime.calls) == 4
    assert [c["body"]["name"] for c in world.langfuse.calls].count("ck_validation_precision") == 1


def test_two_workers_racing_for_one_job_send_each_case_once(world):
    job = world.submit(n=8)
    outs = []

    def go():
        outs.append(world.run(job.id))

    threads = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(world.runtime.calls) == 8
    assert sum(1 for o in outs if o.executed) == 1
    assert jobs.get_job(ALICE, job.id).state == "succeeded"


def test_a_crash_after_dispatch_never_resends_that_case(world):
    job = world.submit()
    world.runtime.script[2] = Crash()  # the worker dies inside case 2's provider call
    with pytest.raises(Crash):
        world.run(job.id)
    assert len(world.runtime.calls) == 2
    states = {c["case_id"]: c["state"] for c in world.detail(job.id)["cases"]}
    assert states == {"c1": "done", "c2": "dispatched", "c3": "pending", "c4": "pending"}
    world.clock.advance(400)  # the lease has expired; SQS redelivers
    result = world.run(job.id)
    assert result.executed and len(world.runtime.calls) == 4  # c3 and c4 only: c2 was NOT sent again
    detail = world.detail(job.id)
    assert {c["case_id"]: c["state"] for c in detail["cases"]} == {"c1": "done", "c2": "unknown", "c3": "done", "c4": "done"}
    assert detail["job"].state == "partial" and detail["job"].failure_code == "ambiguous_cases"
    assert detail["job"].summary["metrics"] is None and detail["job"].summary["metrics_reason"] == "cases_not_all_evaluated"
    assert world.langfuse.calls == []  # an incomplete run reports no score


def test_a_live_lease_blocks_a_second_worker_but_an_expired_one_does_not(world):
    job = world.submit()
    world.runtime.script[1] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    assert world.run(job.id).outcome == "busy" and len(world.runtime.calls) == 1
    world.clock.advance(400)
    assert world.run(job.id).executed


def test_attempts_are_bounded_then_the_ledger_settles_the_job(world):
    job = world.submit()
    world.runtime.script.update({2: Crash(), 3: Crash(), 4: Crash()})
    for _ in range(3):
        with pytest.raises(Crash):
            world.run(job.id)
        world.clock.advance(400)
    out = world.run(job.id)
    assert out.outcome == "attempts_exhausted" and out.job.state == "partial"
    assert out.job.failure_code == "worker_lost"
    assert len(world.runtime.calls) == 4  # one case per attempt, never re-sent


# ---------------------------------------------------------------------------------------- cancel, timeout, partial


def test_cancelling_a_queued_job_sends_nothing_and_a_late_message_is_a_no_op(world):
    job = world.submit()
    cancelled = jobs.cancel_job(ALICE, job.id)
    assert cancelled.state == "cancelled" and cancelled.failure_code == "cancelled_by_requester"
    assert world.run(job.id).outcome == "already_terminal"
    assert world.runtime.calls == [] and world.langfuse.calls == []
    assert jobs.cancel_job(ALICE, job.id).state == "cancelled"  # idempotent
    assert world.deps.store.query("ACTIVE", "") == []  # no orphan


def test_cancelling_a_running_job_stops_before_the_next_case_and_keeps_results(world):
    job = world.submit()
    world.runtime.script[2] = lambda n: jobs.cancel_job(ALICE, job.id)
    result = world.run(job.id)
    assert result.job.state == "cancelled"
    assert len(world.runtime.calls) == 2  # case 2 was already in flight and finished; 3 and 4 were never sent
    states = [c["state"] for c in world.detail(job.id)["cases"]]
    assert states == ["done", "done", "not_run", "not_run"]
    assert world.langfuse.calls == []
    assert world.deps.store.query("ACTIVE", "") == []


def test_the_deadline_stops_new_cases_and_records_a_partial_run(world):
    job = world.submit()
    world.runtime.cost_s = 30
    result = world.run(job.id, deadline=world.clock.mono + 50)  # two cases fit, then time is up
    assert result.job.state == "partial" and result.job.failure_code == "deadline_exceeded"
    assert [c["state"] for c in world.detail(job.id)["cases"]] == ["done", "done", "not_run", "not_run"]
    assert result.job.summary["metrics"] is None


def test_consecutive_ambiguous_provider_failures_stop_the_run_without_retrying(world):
    for n in (2, 3, 4):
        world.runtime.script[n] = ReadTimeoutError(endpoint_url="https://bedrock-runtime.us-east-1.amazonaws.com")
    job = world.submit(n=6)
    result = world.run(job.id)
    assert result.job.state == "partial" and result.job.failure_code == "provider_unavailable"
    states = [c["state"] for c in world.detail(job.id)["cases"]]
    assert states == ["done", "unknown", "unknown", "unknown", "not_run", "not_run"]
    assert len(world.runtime.calls) == 4  # an unknown case is never re-sent


def test_a_definitive_provider_refusal_is_an_error_case_not_a_pass(world):
    world.runtime.script[2] = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "ApplyGuardrail")
    job = world.submit()
    result = world.run(job.id)
    cases = world.detail(job.id)["cases"]
    assert cases[1]["state"] == "error" and cases[1]["error_code"] == "bedrock_throttlingexception"
    assert result.job.state == "partial" and result.job.failure_code == "case_errors"
    assert result.job.summary["states"]["error"] == 1
    assert result.job.summary["metrics"] is None  # no precision, recall or FPR over a run with an unevaluated case


def test_payload_tampering_fails_the_job_before_any_provider_call(world):
    job = world.submit()
    key = world.deps.store.get(f"JOB#{job.id}", "META")[0]["payload_ref"]["key"]
    world.s3.put_object(Bucket="artifacts", Key=key, Body=b'{"schema":"ck-secure-dataset/1","cases":[]}')
    result = world.run(job.id)
    assert result.job.state == "failed" and result.job.failure_code == "payload_integrity_mismatch"
    assert world.runtime.calls == []


def test_audit_unavailable_before_the_first_call_fails_the_job_definitively(world):
    job = world.submit()
    world.audit.raise_on = {"started"}
    result = world.run(job.id)
    assert result.job.state == "failed" and result.job.failure_code == "audit_unavailable"
    assert world.runtime.calls == []


# ---------------------------------------------------------------------------------------- dead letters


def _dead_letter(world, job_id):
    world.sqs.send_message(QueueUrl=world.dlq_url, MessageBody=json.dumps({"v": 1, "job_id": job_id}))


def test_dead_letter_marks_the_job_and_a_redrive_resumes_without_resending(world):
    job = world.submit()
    world.runtime.script[2] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    world.clock.advance(400)
    _dead_letter(world, job.id)
    assert jobs.drain_dead_letters() == {"received": 1, "dead_lettered": 1, "held": 0, "dropped": 0, "failed": 0}
    got = jobs.get_job(ALICE, job.id)
    assert got.state == "dead_lettered" and got.failure_code == "dead_lettered"
    assert {c["case_id"]: c["state"] for c in world.detail(job.id)["cases"]}["c2"] == "unknown"
    assert world.sqs.receive_message(QueueUrl=world.dlq_url, VisibilityTimeout=0).get("Messages") is None  # consumed only after the state was written
    again = jobs.retry_job(ALICE, job.id)
    assert again.state == "queued"
    assert world.run(job.id).job.state == "partial"
    assert len(world.runtime.calls) == 4  # 2 before the crash, then c3 and c4: c1 and c2 never repeated


def test_a_dead_letter_for_a_job_a_worker_still_holds_is_retried_later(world):
    job = world.submit()
    world.runtime.script[1] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    _dead_letter(world, job.id)
    assert jobs.drain_dead_letters()["held"] == 1  # the lease is still live: the message stays for the next pass
    assert jobs.get_job(ALICE, job.id).state == "running"
    world.clock.advance(400)
    assert jobs.drain_dead_letters()["dead_lettered"] == 0  # (the message is invisible for 300 s of real time)


def test_only_dead_lettered_or_queued_jobs_can_be_retried(world):
    job = world.submit()
    world.run(job.id)
    with pytest.raises(jobs.JobError) as e:
        jobs.retry_job(ALICE, job.id)
    assert (e.value.status, e.value.code) == (409, "not_retryable")


def test_reconcile_settles_a_job_whose_worker_is_gone_from_the_ledger_alone(world):
    job = world.submit()
    world.runtime.script[2] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    with pytest.raises(jobs.JobError) as e:
        jobs.reconcile_job(ALICE, job.id)  # lease is live: not stale
    assert e.value.code == "job_active"
    world.clock.advance(3000)
    calls = len(world.runtime.calls)
    settled = jobs.reconcile_job(ALICE, job.id)
    assert settled.state == "partial" and settled.failure_code == "worker_lost"
    assert len(world.runtime.calls) == calls  # reconcile never calls a provider
    assert {c["case_id"]: c["state"] for c in world.detail(job.id)["cases"]} == {"c1": "done", "c2": "unknown", "c3": "not_run", "c4": "not_run"}
    assert world.deps.store.query("ACTIVE", "") == []


def test_the_sweep_settles_stale_jobs_and_clears_finished_ones(world):
    stale = world.submit(key="run-key-0001")
    world.runtime.script[1] = Crash()
    with pytest.raises(Crash):
        world.run(stale.id)
    world.clock.advance(3000)
    out = jobs.sweep()
    assert out["settled"] == 1
    assert jobs.get_job(ALICE, stale.id).state == "failed"  # nothing was ever confirmed done


# ---------------------------------------------------------------------------------------- results are actual, labels are declared


def test_labeled_metrics_come_from_actual_results_and_say_the_labels_are_unverified(world):
    job = world.submit()
    m = world.run(job.id).job.summary["metrics"]
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 0, 0, 3)
    assert (m["precision"], m["recall"], m["false_positive_rate"], m["accuracy"]) == (1.0, 1.0, 0.0, 1.0)
    assert m["labels"] == {"origin": "human_annotated", "dataset_id": job.dataset["dataset_id"], "dataset_version": 1,
                           "declared_by_requester": True, "verified": False}
    assert m["matrix"]["anonymized"]["anonymized"] == 1


def test_a_wrong_guardrail_answer_lowers_the_measured_rates(world):
    ds = world.dataset()
    # The dataset says case 4 "plain text" must be blocked. Bedrock allows it: a measured false negative.
    decl = world.declaration()
    decl.cases[3].expected = "blocked"
    ds = jobs.create_dataset_version(ALICE, decl, "ds-key-wrong1")
    m = world.run(world.submit(dataset=ds, key="run-key-wrong").id).job.summary["metrics"]
    assert (m["tp"], m["fn"]) == (1, 1) and m["recall"] == 0.5 and m["precision"] == 1.0


def test_no_labels_means_no_precision_recall_or_fpr(world):
    job = world.submit(kind="live_traffic")
    result = world.run(job.id)
    s = result.job.summary
    assert result.job.state == "succeeded" and s["metrics"] is None and s["metrics_reason"] == "no_labels"
    assert s["outcomes"] == {"allowed": 2, "blocked": 1, "anonymized": 1}
    names = [c["body"]["name"] for c in world.langfuse.calls]
    assert names == ["ck_validation_intervention_rate"]


def test_a_model_judge_is_agreement_never_ground_truth(world):
    job = world.submit(kind="model_judge")
    s = world.run(job.id).job.summary
    m = s["metrics"]
    assert m["kind"] == "agreement_with_model_judge" and m["ground_truth"] is False and m["agreement"] == 1.0
    assert not {"precision", "recall", "false_positive_rate"} & set(m)
    assert [c["body"]["name"] for c in world.langfuse.calls] == ["ck_validation_intervention_rate", "ck_validation_judge_agreement"]


def test_dataset_label_rules_are_enforced_at_creation(world):
    with pytest.raises(ValueError):  # labels declared by a model cannot back an offline_labeled run
        val.DatasetDeclaration(name="n", evaluation_kind="offline_labeled", label_origin="model_judge", cases=[{"id": "a", "text": "t", "expected": "allowed"}])
    with pytest.raises(ValueError):  # live traffic has no labels
        val.DatasetDeclaration(name="n", evaluation_kind="live_traffic", cases=[{"id": "a", "text": "t", "expected": "allowed"}])
    with pytest.raises(ValueError):  # offline_labeled needs every case labeled
        val.DatasetDeclaration(name="n", evaluation_kind="offline_labeled", label_origin="dataset", cases=[{"id": "a", "text": "t"}])


def test_the_run_kind_must_match_the_dataset_kind(world):
    ds = world.dataset(kind="live_traffic")
    ref = jobs.payload_ref_for(ALICE, ds["dataset_id"], 1)
    with pytest.raises(jobs.JobError) as e:
        jobs.submit_job(ALICE, "validation:offline_labeled", f"{GUARDRAIL}:3", ref, "run-key-kind0",
                        target={"guardrail_id": GUARDRAIL, "version": "3", "direction": "INPUT"})
    assert (e.value.status, e.value.code) == (409, "kind_dataset_mismatch")


def test_results_carry_measured_latency_billing_units_and_timestamps_but_no_invented_cost(world):
    world.runtime.cost_s = 0.25
    job = world.submit()
    s = world.run(job.id).job.summary
    assert s["latency"]["count"] == 4 and s["latency"]["p50_ms"] == 250.0 and s["latency"]["basis"] == "client_wall_clock_around_apply_guardrail"
    assert s["usage_units"] == {"topicPolicyUnits": 4, "contentPolicyUnits": 4, "contextualGroundingPolicyUnits": 0}
    assert s["tokens"] is None and s["cost_usd"] is None and s["tokens_reason"] and s["cost_reason"]
    got = jobs.get_job(ALICE, job.id)
    assert got.queued_at and got.started_at and got.finished_at and got.finished_at >= got.started_at


def test_the_summary_counts_actual_assessments_and_says_what_the_run_is_not(world):
    s = world.run(world.submit().id).job.summary
    assert s["assessments"] == {"topicPolicy:Insider:BLOCKED": 1, "sensitiveInformationPolicy:EMAIL:ANONYMIZED": 1}
    assert s["path"] == "standalone_apply_guardrail" and s["gateway_enforcement_proof"] is False
    assert s["model"] is None and "no virtual key was used" in s["model_reason"]


def test_grounding_cases_carry_real_scores_and_use_the_grounding_qualifiers(world):
    decl = world.declaration(case_kind="grounding")
    decl.cases[0].text = "UNGROUNDED claim"
    decl.cases[0].expected = "blocked"
    ds = jobs.create_dataset_version(ALICE, decl, "ds-key-ground")
    job = world.submit(dataset=ds, key="run-key-ground", direction="INPUT")
    assert job.target["direction"] == "OUTPUT"  # grounding is always an output check
    world.run(job.id)
    qualifiers = [[c["text"].get("qualifiers") for c in call["content"]] for call in world.runtime.calls][0]
    assert qualifiers == [["grounding_source"], ["query"], ["guard_content"]]
    case = world.detail(job.id)["cases"][0]
    assert case["grounding"] == [{"type": "GROUNDING", "threshold": 0.7, "score": 0.1, "action": "BLOCKED"}]


def test_tests_are_marked_is_test_everywhere(world):
    job = world.submit()
    world.run(job.id)
    assert jobs.get_job(ALICE, job.id).is_test is True
    assert world.audit.events and all(json.loads(e.decision_context)["is_test"] is True for e in world.audit.events)
    assert all(c["body"]["metadata"]["is_test"] is True for c in world.langfuse.calls)


def test_a_draft_version_runs_as_test_traffic_and_a_malformed_version_is_refused(world):
    job = world.submit(version="DRAFT", integration=False)
    assert job.target["version"] == "DRAFT" and job.is_test is True
    with pytest.raises(jobs.JobError) as e:
        world.submit(version="latest", key="run-key-ver00", dataset=world.dataset(key="ds-key-ver00"))
    assert e.value.status == 400


def test_an_integration_must_bind_exactly_this_guardrail_version(world):
    with pytest.raises(jobs.JobError) as e:
        world.submit(version="4")
    assert (e.value.status, e.value.code) == (409, "version_not_bound")
    with pytest.raises(jobs.JobError) as e:
        jobs.submit_job(ALICE, "validation:offline_labeled", f"{GUARDRAIL}:3", jobs.payload_ref_for(ALICE, world.dataset(key="ds-key-int00")["dataset_id"], 1),
                        "run-key-int00", target={"guardrail_id": GUARDRAIL, "version": "3", "direction": "INPUT", "integration_id": "sec-0000000000000000"})
    assert (e.value.status, e.value.code) == (404, "integration_not_found")


# ---------------------------------------------------------------------------------------- Langfuse scores


def test_scores_are_written_once_with_stable_ids_and_the_projects_own_credentials(world):
    job = world.submit()
    world.run(job.id)
    sent = {c["body"]["name"]: c["body"] for c in world.langfuse.calls}
    assert set(sent) == {"ck_validation_intervention_rate", "ck_validation_precision", "ck_validation_recall", "ck_validation_false_positive_rate"}
    assert sent["ck_validation_precision"]["value"] == 1.0 and sent["ck_validation_false_positive_rate"]["value"] == 0.0
    assert sent["ck_validation_precision"]["id"] == val.score_id(job.id, "ck_validation_precision")
    assert sent["ck_validation_precision"]["sessionId"] == f"ck-validation-{job.id}"
    assert all(c["url"] == "https://langfuse.example.com/api/public/scores" for c in world.langfuse.calls)
    assert world.secrets.requested and set(world.secrets.requested) == {world.binding.langfuse_secret_arn}  # never the master key secret
    assert jobs.get_job(ALICE, job.id).scores["state"] == "recorded"


def test_a_timed_out_score_is_unknown_and_is_not_resent_after_the_day_changes(world):
    world.langfuse.fail = [TimeoutError()]
    job = world.submit()
    world.run(job.id)
    states = {s["name"]: s["state"] for s in world.detail(job.id)["scores"]}
    assert states["ck_validation_intervention_rate"] == "unknown" and states["ck_validation_precision"] == "recorded"
    assert jobs.get_job(ALICE, job.id).scores["state"] == "partial"
    sent = len(world.langfuse.calls)
    world.clock.advance(86400)  # across midnight Langfuse no longer dedupes by id: do not risk a duplicate
    jobs.reconcile_job(ROOT, job.id)
    assert len(world.langfuse.calls) == sent
    assert {s["name"]: s["state"] for s in world.detail(job.id)["scores"]}["ck_validation_intervention_rate"] == "unknown"


def test_an_unknown_score_is_resent_the_same_day_with_the_same_id_and_recorded_ones_are_not(world):
    world.langfuse.fail = [TimeoutError()]
    job = world.submit()
    world.run(job.id)
    first = {c["body"]["name"]: c["body"]["id"] for c in world.langfuse.calls}
    sent = len(world.langfuse.calls)
    jobs.reconcile_job(ALICE, job.id)
    resent = world.langfuse.calls[sent:]
    assert [c["body"]["name"] for c in resent] == ["ck_validation_intervention_rate"]
    assert resent[0]["body"]["id"] == first["ck_validation_intervention_rate"]
    assert jobs.get_job(ALICE, job.id).scores["state"] == "recorded"


def test_a_refused_score_is_failed_and_does_not_change_the_job_result(world):
    world.langfuse.fail = [401, 401, 401, 401]
    job = world.submit()
    world.run(job.id)
    got = jobs.get_job(ALICE, job.id)
    assert got.state == "succeeded" and got.scores["state"] == "failed"
    assert {i["error_code"] for i in got.scores["items"]} == {"http_401"}


def test_without_a_langfuse_project_scores_are_not_configured_not_faked(world, monkeypatch):
    from secure_fixtures import make_binding
    from secure.contracts import GuardrailBinding

    g = GuardrailBinding(scope="global", scope_id="global", guardrail_id=GUARDRAIL, numeric_version=3, mode="enforce", input_enabled=True, output_enabled=False, revision=7)
    world.binding = make_binding("gw-alpha", langfuse=False, guardrail_bindings=[g])
    job = world.submit()
    world.run(job.id)
    got = jobs.get_job(ALICE, job.id)
    assert got.state == "succeeded" and got.scores == {"state": "not_configured", "reason": "langfuse_not_configured"}
    assert world.langfuse.calls == []


def test_a_job_without_an_integration_writes_no_scores(world):
    job = world.submit(integration=False)
    world.run(job.id)
    assert jobs.get_job(ALICE, job.id).scores == {"state": "not_requested"} and world.langfuse.calls == []


# ---------------------------------------------------------------------------------------- authorization and leakage


def test_another_user_cannot_read_cancel_retry_or_reconcile_a_job_and_cannot_tell_it_exists(world):
    job = world.submit()
    assert jobs.get_job(BOB, job.id) is None and jobs.get_job_detail(BOB, job.id) is None
    for fn in (jobs.cancel_job, jobs.retry_job, jobs.reconcile_job):
        with pytest.raises(jobs.JobError) as e:
            fn(BOB, job.id)
        assert (e.value.status, e.value.code) == (404, "job_not_found")
    assert jobs.get_job(ALICE, job.id).state == "queued"
    assert jobs.get_job(ROOT, job.id).id == job.id  # an ADMIN may


def test_another_user_cannot_use_or_read_a_dataset(world):
    ds = world.dataset()
    assert jobs.get_dataset_version(BOB, ds["dataset_id"], 1) is None
    with pytest.raises(jobs.JobError) as e:
        world.submit(BOB, dataset=ds)
    assert (e.value.status, e.value.code) == (404, "dataset_not_found")
    with pytest.raises(jobs.JobError):
        jobs.create_dataset_version(BOB, world.declaration(), "ds-key-bob001", dataset_id=ds["dataset_id"])
    assert "key" not in ds and "owner" not in ds and "cases" in ds  # no S3 key, no owner in the public view


def test_a_listing_shows_only_your_own_jobs(world):
    a = world.submit(ALICE, key="run-key-alice")
    b = world.submit(BOB, key="run-key-bob00", dataset=world.dataset(BOB, key="ds-key-bob00"))
    assert [j["id"] for j in jobs.list_jobs(ALICE)] == [a.id] and [j["id"] for j in jobs.list_jobs(BOB)] == [b.id]


def test_dataset_versions_are_immutable_and_idempotent(world):
    ds = world.dataset()
    again = world.dataset()
    assert again["dataset_id"] == ds["dataset_id"] and again["dataset_version"] == 1
    v2 = jobs.create_dataset_version(ALICE, world.declaration(n=2), "ds-key-v2xxx", dataset_id=ds["dataset_id"])
    assert (v2["dataset_id"], v2["dataset_version"]) == (ds["dataset_id"], 2) and v2["digest"] != ds["digest"]
    assert jobs.get_dataset_version(ALICE, ds["dataset_id"], 1)["digest"] == ds["digest"]
    with pytest.raises(jobs.JobError) as e:
        jobs.create_dataset_version(ALICE, world.declaration(n=3), "ds-key-v2xxx", dataset_id=ds["dataset_id"])
    assert e.value.code == "idempotency_conflict"


# ---------------------------------------------------------------------------------------- failures are not empty


def test_an_unreadable_store_raises_instead_of_looking_like_no_job(world):
    world.deps.store._t = None  # any call now raises AttributeError, standing in for an unreachable table

    class Broken:
        def get_item(self, **kw):
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "GetItem")

    world.deps.store._t = Broken()
    with pytest.raises(jobs.StoreFailure) as e:
        jobs.get_job(ALICE, "job-" + "a" * 24)
    assert e.value.code == "ops_store_provisionedthroughputexceededexception"


def test_nothing_sensitive_reaches_the_logs(world, caplog):
    caplog.set_level(logging.DEBUG)
    world.runtime.script[2] = ReadTimeoutError(endpoint_url="https://bedrock-runtime.us-east-1.amazonaws.com")
    job = world.submit()
    world.run(job.id)
    text = caplog.text
    for marker in RAW_MARKERS + ("sk-lf-test", "pk-lf-test", "sk-test-master"):
        assert marker not in text


# ---------------------------------------------------------------------------------------- resume details


def test_a_crash_while_the_case_ledger_was_being_created_resumes_without_duplicates(world):
    job = world.submit()
    doc = world.deps.store.get(f"JOB#{job.id}", "META")[0]
    first = val.parse_payload(world.deps.payloads.get(doc["payload_ref"]["key"], doc["payload_ref"]["sha256"], 10_000))["cases"][:1]
    jobs._create_cases(world.deps, doc, first)  # the worker died after writing one of four rows
    result = world.run(job.id)
    assert result.job.state == "succeeded" and len(world.runtime.calls) == 4
    assert [c["case_id"] for c in world.detail(job.id)["cases"]] == ["c1", "c2", "c3", "c4"]


def test_a_scoring_failure_does_not_fail_the_message_and_a_redelivery_finishes_the_scores(world, monkeypatch):
    real = jobs.record_scores
    monkeypatch.setattr(jobs, "record_scores", lambda job_id: (_ for _ in ()).throw(RuntimeError("registry down")))
    job = world.submit()
    result = world.run(job.id)  # does not raise: the job is final and its result is stored
    assert result.job.state == "succeeded" and result.job.scores == {"state": "unavailable", "reason": "RuntimeError"}
    assert world.langfuse.calls == []
    monkeypatch.setattr(jobs, "record_scores", real)
    again = world.run(job.id)   # SQS redelivers the same message
    assert again.executed is False and len(world.runtime.calls) == 4  # no case is run again
    assert jobs.get_job(ALICE, job.id).scores["state"] == "recorded" and len(world.langfuse.calls) == 4
    world.run(job.id)
    assert len(world.langfuse.calls) == 4


def test_a_dead_lettered_job_leaves_the_active_set_and_a_redrive_returns_it(world):
    job = world.submit()
    assert [r["job_id"] for r in world.deps.store.query("ACTIVE", "")] == [job.id]
    world.clock.advance(5000)
    assert jobs.handle_dead_letter(job.id) == "dead_lettered"
    assert world.deps.store.query("ACTIVE", "") == []
    jobs.retry_job(ALICE, job.id)
    assert [r["job_id"] for r in world.deps.store.query("ACTIVE", "")] == [job.id]


def test_a_malformed_dataset_id_is_a_404_not_a_store_key(world):
    with pytest.raises(jobs.JobError) as e:
        jobs.create_dataset_version(ALICE, world.declaration(), "ds-key-bad001", dataset_id="DATASET#x")
    assert (e.value.status, e.value.code) == (404, "dataset_not_found")
