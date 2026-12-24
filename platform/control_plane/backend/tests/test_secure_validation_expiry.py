"""Secure T09 (review F5): a job cannot start a NEW provider call once its approval has expired.

`commands.verify_executed` is the real function from `secure.commands` over the approval-row fake; the job store, queue and bucket are
moto; only the Bedrock/gateway boundary is faked. Expiry is the approval row's `expires_at`, compared with `>=` (at the boundary is
expired). The policy re-check keeps its documented cadence (before each attempt and every 10 cases); expiry is a cheap pre-dispatch
check on every case, because a ten-case window would let a run keep sending after its approval ended.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from secure_jobs_world import ALICE, Crash, GUARDRAIL, START, world  # noqa: F401 - `world` is the fixture

from secure import commands, jobs


def expire_at(world, job, at: datetime) -> None:
    world.gate.table.rows[job.approval_request_id]["expires_at"] = at.isoformat()


def states(world, job):
    return [c["state"] for c in world.detail(job.id)["cases"]]


# ---------------------------------------------------------------------------------------- the function contract


def test_verify_executed_fails_at_and_after_the_exact_expiry_and_not_a_microsecond_before(world):
    job = world.submit()
    row = world.gate.table.rows[job.approval_request_id]
    at = datetime(2026, 12, 25, 9, 0, 0, tzinfo=timezone.utc)
    row["expires_at"] = at.isoformat()
    args = (job.approval_request_id, row["command_revision"], row["lease_id"])
    assert commands.verify_executed(*args, now=at - timedelta(microseconds=1)) == at  # still valid: the expiry it enforces is returned
    for later in (at, at + timedelta(microseconds=1), at + timedelta(days=3)):
        with pytest.raises(commands.Expired):
            commands.verify_executed(*args, now=later)


def test_verify_executed_without_an_explicit_clock_uses_real_time(world):
    job = world.submit()
    row = world.gate.table.rows[job.approval_request_id]
    row["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with pytest.raises(commands.Expired):
        commands.verify_executed(job.approval_request_id, row["command_revision"], row["lease_id"])


def test_an_unparseable_expiry_is_expired_not_valid(world):
    job = world.submit()
    row = world.gate.table.rows[job.approval_request_id]
    row["expires_at"] = "not-a-date"
    with pytest.raises(commands.Expired):
        commands.verify_executed(job.approval_request_id, row["command_revision"], row["lease_id"])


# ---------------------------------------------------------------------------------------- the job contract


def test_expiry_before_the_first_case_sends_nothing(world):
    job = world.submit()
    expire_at(world, job, world.clock.now - timedelta(seconds=1))
    out = world.run(job.id)
    assert out.job.state == "failed" and out.job.failure_code == "approval_expired"
    assert world.runtime.calls == [] and world.langfuse.calls == []
    assert all(st == "not_run" for st in states(world, job))  # no case was ever dispatched (no row even exists when the check fails first)


def test_expiry_exactly_at_the_boundary_is_expired_and_one_second_before_is_not(world):
    job = world.submit()
    expire_at(world, job, world.clock.now)  # now == expires_at
    out = world.run(job.id)
    assert out.job.failure_code == "approval_expired" and world.runtime.calls == []
    job2 = world.submit(key="run-key-00002", dataset=world.dataset(key="ds-key-00002"))
    expire_at(world, job2, world.clock.now + timedelta(seconds=1))
    assert world.run(job2.id).job.state == "succeeded" and len(world.runtime.calls) == 4  # the run is shorter than the validity left


def test_expiry_between_cases_stops_before_the_next_dispatch_not_ten_cases_later(world):
    """Not on the policy re-check cadence: after case 3 of 6. Without a pre-dispatch expiry check the run would continue."""
    job = world.submit(n=6)
    expire_at(world, job, world.clock.now + timedelta(seconds=100))
    world.runtime.script[3] = lambda n: world.clock.advance(100)  # the third provider call ends exactly at the expiry
    out = world.run(job.id)
    assert len(world.runtime.calls) == 3
    assert out.job.state == "partial" and out.job.failure_code == "approval_expired"
    assert states(world, job) == ["done", "done", "done", "not_run", "not_run", "not_run"]
    assert out.job.summary["metrics"] is None and world.langfuse.calls == []  # an incomplete run reports no score


def test_expiry_between_case_ten_and_eleven_at_the_default_cadence(world):
    assert jobs.AUTH_RECHECK_EVERY == 10  # the documented cadence is unchanged
    job = world.submit(n=12)
    expire_at(world, job, world.clock.now + timedelta(seconds=30))
    world.runtime.script[10] = lambda n: world.clock.advance(31)
    out = world.run(job.id)
    assert len(world.runtime.calls) == 10 and out.job.failure_code == "approval_expired"
    assert states(world, job) == ["done"] * 10 + ["not_run"] * 2


def test_a_policy_change_still_waits_for_the_documented_cadence(world):
    from secure_gate_fakes import policy

    job = world.submit(n=12)
    world.runtime.script[3] = lambda n: setattr(world.gate.policies, "policies", [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="deny")])
    out = world.run(job.id)
    assert len(world.runtime.calls) == 10 and out.job.failure_code == "approval_policy_denied"  # unchanged: policy is re-read every 10 cases


def test_a_later_sqs_attempt_after_expiry_sends_nothing_and_never_retries_the_dispatched_case(world):
    job = world.submit()
    expire_at(world, job, world.clock.now + timedelta(seconds=500))
    world.runtime.script[3] = Crash()  # attempt 1 dies inside case 3
    with pytest.raises(Crash):
        world.run(job.id)
    assert len(world.runtime.calls) == 3 and states(world, job) == ["done", "done", "dispatched", "pending"]
    world.clock.advance(600)  # the lease is long gone and so is the approval
    out = world.run(job.id)
    assert len(world.runtime.calls) == 3  # no new provider call begins
    assert out.job.state == "partial" and out.job.failure_code == "approval_expired"  # two cases really ran: partial, not failed
    assert states(world, job) == ["done", "done", "unknown", "not_run"]  # the dispatched case is unknown, never re-sent
    again = world.run(job.id)
    assert again.executed is False and len(world.runtime.calls) == 3


def test_a_redelivery_through_the_worker_handler_after_expiry_is_acknowledged_without_a_call(world):
    from secure import worker

    job = world.submit()
    expire_at(world, job, world.clock.now + timedelta(seconds=10))
    world.clock.advance(11)
    out = worker.handler({"Records": [{"messageId": "m1", "body": json.dumps({"v": 1, "job_id": job.id})}]}, None)
    assert out == {"batchItemFailures": []}  # a definitive refusal is final: SQS must not redeliver it forever
    assert world.runtime.calls == [] and jobs.get_job(ALICE, job.id).failure_code == "approval_expired"


def test_a_dead_lettered_job_cannot_be_retried_past_its_approval(world):
    job = world.submit()
    expire_at(world, job, world.clock.now + timedelta(seconds=100))
    world.runtime.script[2] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    world.clock.advance(400)
    world.sqs.send_message(QueueUrl=world.dlq_url, MessageBody=json.dumps({"v": 1, "job_id": job.id}))
    jobs.drain_dead_letters()
    with pytest.raises(jobs.JobError) as e:
        jobs.retry_job(ALICE, job.id)
    assert (e.value.status, e.value.code) == (409, "approval_expired")
    assert jobs.get_job(ALICE, job.id).state == "dead_lettered" and len(world.queued_bodies()) == 1


def test_a_gateway_run_obeys_the_same_expiry(world):
    world.issue_key()
    job = world.submit_gateway()
    expire_at(world, job, world.clock.now + timedelta(seconds=100))
    world.gateway.script[2] = lambda: None  # (unused: the response below is the default verdict)
    world.gateway.script.pop(2)
    orig = world.gateway.__call__

    def advancing(*a, **kw):
        out = orig(*a, **kw)
        if len(world.gateway.calls) == 2:
            world.clock.advance(100)
        return out

    world.deps.gateway_transport = advancing
    out = world.run(job.id)
    assert len(world.gateway.calls) == 2 and out.job.failure_code == "approval_expired" and out.job.state == "partial"
