"""Secure T09: a validation run is a `guardrail:invoke` command. It never starts, reserves or sends before approval.

The approval gate is the real `secure.commands` over a compare-and-swap fake of the approval table and a switchable
policy store (`secure_gate_fakes`); the job store, queue and payload bucket are moto. These tests prove ordering and
refusal: what exists after each refusal is exactly nothing.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError

from secure_gate_fakes import policy
from secure_jobs_world import ALICE, APPROVER, BOB, GUARDRAIL, ROOT, Crash, world  # noqa: F401 - `world` is the fixture

from secure import commands, jobs, validation as val

RAW = ("hello there", "BLOCKME please", "PIIME at a@b.co", "plain text")


def nothing_exists(world, *, budget_units=0):
    """No job, ACTIVE row, case, score, listing, queue message, provider call or reserved unit."""
    keys = {(r["pk"], r["sk"]) for r in world.all_rows()}
    assert not [k for k in keys if k[0].startswith("JOB#") or k[0] == "ACTIVE" or (k[0].startswith("ACTOR#") and k[1].startswith("JOB#"))], keys
    assert world.queued_bodies() == []
    assert world.runtime.calls == [] and world.gateway.calls == [] and world.langfuse.calls == []
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223") == budget_units


def intent_rows(world):
    return list(world.gate.table.rows.values())


# ---------------------------------------------------------------------------------------- pending, deny, unreadable


def test_pending_approval_creates_only_the_intent(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    assert e.value.intent.status == "pending" and e.value.intent.action == "guardrail:invoke"
    nothing_exists(world)
    (row,) = intent_rows(world)
    blob = json.dumps(row, default=str)
    for marker in RAW:
        assert marker not in blob  # ids, digests and counts only: no case text in the approval row
    payload = commands.payload_of(row)
    assert payload["op"] == "validation_run" and payload["payload_ref"]["dataset_id"] == ds["dataset_id"] and payload["planned"]["cases"] == 4
    assert any(c.get("op") == "validation_run" and c["status"] == "pending" for c in world.audit.context("requested"))  # strict audit before the 202


def test_approval_then_the_same_request_admits_exactly_once(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    nothing_exists(world)  # an approved but unclaimed intent still reserves nothing
    job = world.submit(dataset=ds)
    assert job.state == "queued" and job.approval_request_id == e.value.intent.intent_id and job.enqueue_state == "sent"
    assert len(world.queued_bodies()) == 1
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223") == 4
    again = world.submit(dataset=ds)  # the approval is single use: a replay returns the same job
    assert again.id == job.id and again.replayed is True
    assert world.queued_bodies() == []
    assert world.run(job.id).job.state == "succeeded"
    assert commands.get_intent(e.value.intent.intent_id).execution_state == "succeeded"


def test_a_denied_request_never_runs(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    commands.cast_vote(APPROVER, e.value.intent.intent_id, "deny")
    with pytest.raises(jobs.JobError) as err:
        world.submit(dataset=ds)
    assert (err.value.status, err.value.code) == (409, "intent_not_executable")
    nothing_exists(world)


def test_a_deny_policy_refuses_before_anything_is_written(world):
    world.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="deny")]
    ds = world.dataset()
    with pytest.raises(commands.PolicyDenied):
        world.submit(dataset=ds)
    nothing_exists(world)
    assert intent_rows(world) == []


def test_an_unreadable_policy_store_fails_closed(world):
    ds = world.dataset()
    world.gate.policies.read_ok = False
    with pytest.raises(commands.PolicyUnavailable):
        world.submit(dataset=ds)
    world.gate.policies.read_ok = True
    world.gate.policies.raise_exc = RuntimeError("table gone")
    with pytest.raises(commands.PolicyUnavailable):
        world.submit(dataset=ds)
    nothing_exists(world)
    assert intent_rows(world) == []


def test_an_expired_approval_cannot_be_claimed(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    world.gate.table.rows[e.value.intent.intent_id]["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    with pytest.raises(commands.Expired):
        world.submit(dataset=ds)
    nothing_exists(world)


def test_self_approval_does_not_count(world):
    world.require_approval()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit()
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(ALICE, e.value.intent.intent_id, "approve")
    with pytest.raises(jobs.ApprovalRequired):
        world.submit()  # still pending
    nothing_exists(world)


# ---------------------------------------------------------------------------------------- strict audit


def test_audit_failure_at_request_withdraws_the_intent(world):
    world.require_approval()
    ds = world.dataset()
    world.audit.raise_on = {"requested"}
    with pytest.raises(jobs.JobError) as e:
        world.submit(dataset=ds)
    assert (e.value.status, e.value.code) == (503, "audit_unavailable")
    (row,) = intent_rows(world)
    assert row["status"] == "cancelled"  # no orphan pending request
    nothing_exists(world)


def test_audit_failure_at_admission_writes_no_job_budget_or_message(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    world.audit.raise_on = {"started"}
    with pytest.raises(jobs.JobError) as err:
        world.submit(dataset=ds)
    assert err.value.status == 503 and err.value.code == "audit_unavailable"
    nothing_exists(world)
    assert commands.get_intent(e.value.intent.intent_id).execution_state == "failed"  # definite: nothing was written


# ---------------------------------------------------------------------------------------- the approval is bound to what was approved


def test_a_policy_change_after_the_decision_needs_a_new_approval(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    world.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="require_approval",
                                           quorum=2, updated_at="2026-12-23T00:00:00+00:00")]
    with pytest.raises(commands.PolicyChanged):
        world.submit(dataset=ds)
    nothing_exists(world)


def test_a_target_that_changed_after_approval_needs_a_new_approval(world):
    from secure_fixtures import make_binding
    from secure.contracts import GuardrailBinding

    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    g = GuardrailBinding(scope="global", scope_id="global", guardrail_id=GUARDRAIL, numeric_version=3, mode="enforce", input_enabled=True,
                         output_enabled=False, revision=8)  # the integration's binding moved on
    world.binding = make_binding("gw-alpha", guardrail_bindings=[g])
    # The new request describes a different target, so the old approval does not match it (the gate says the key was
    # used for a different revision). Had the target moved between the plan and the claim, the claim itself refuses.
    with pytest.raises((commands.IdempotencyConflict, commands.RevisionMismatch)):
        world.submit(dataset=ds)
    nothing_exists(world)
    assert commands.get_intent(e.value.intent.intent_id).execution_state == "none"  # never claimed


def test_a_deleted_dataset_cannot_be_claimed_either(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    world.table.delete_item(Key={"pk": f"DATASET#{ds['dataset_id']}", "sk": "V#000001"})
    with pytest.raises((commands.RevisionMismatch, jobs.JobError)):
        world.submit(dataset=ds)
    nothing_exists(world)


def test_an_ambiguous_legacy_identity_needs_a_new_approval(world):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    row = world.gate.table.rows[e.value.intent.intent_id]
    row.pop("identity_semantics_version")  # a row written before canonical identities
    row["approvers"] = ["Opaque-Sub-AbC"]
    with pytest.raises(commands.RequiresNewApproval):
        world.submit(dataset=ds)
    nothing_exists(world)


def test_an_unverified_identity_cannot_ask(world):
    ds = world.dataset()
    ref = jobs.payload_ref_for(ALICE, ds["dataset_id"], 1)
    unverified = commands.Actor("dev-auth (unverified)", ALICE.role)
    with pytest.raises(jobs.JobError) as e:
        jobs.submit_job(unverified, "validation:offline_labeled", f"{GUARDRAIL}:3", ref, "run-key-unver",
                        target={"guardrail_id": GUARDRAIL, "version": "3", "direction": "INPUT"})
    assert e.value.status == 401
    nothing_exists(world)


def test_a_capacity_refusal_happens_before_an_approval_is_requested(world, monkeypatch):
    monkeypatch.setattr(val, "MAX_ACTOR_DAILY_TEXT_UNITS", 3)
    world.require_approval()
    with pytest.raises(jobs.JobError) as e:
        world.submit()
    assert (e.value.status, e.value.code) == (429, "actor_budget_exhausted")
    assert intent_rows(world) == []  # nobody is asked to approve a run that could not start


def test_capacity_lost_after_approval_refuses_without_consuming_the_approval(world, monkeypatch):
    world.require_approval()
    ds = world.dataset()
    with pytest.raises(jobs.ApprovalRequired) as e:
        world.submit(dataset=ds)
    world.approve(e.value.intent.intent_id)
    monkeypatch.setattr(val, "MAX_ACTOR_DAILY_TEXT_UNITS", 3)
    with pytest.raises(jobs.JobError) as err:
        world.submit(dataset=ds)
    assert (err.value.status, err.value.code) == (429, "actor_budget_exhausted")
    nothing_exists(world)
    assert commands.get_intent(e.value.intent.intent_id).execution_state == "none"  # refused in the read-only plan: the approval stays usable


# ---------------------------------------------------------------------------------------- the worker re-proves the approval


def test_a_policy_that_now_denies_stops_the_worker_before_any_provider_call(world):
    job = world.submit()
    world.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="deny")]
    out = world.run(job.id)
    assert out.job.state == "failed" and out.job.failure_code == "approval_policy_denied"
    assert world.runtime.calls == [] and world.langfuse.calls == []


def test_a_policy_that_changed_stops_the_worker_before_any_provider_call(world):
    job = world.submit()
    world.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="auto_approve",
                                           updated_at="2026-12-24T00:00:00+00:00")]
    out = world.run(job.id)
    assert out.job.state == "failed" and out.job.failure_code == "approval_policy_changed"
    assert world.runtime.calls == []


def test_an_unreadable_policy_gives_the_claim_back_and_sends_nothing(world):
    job = world.submit()
    world.gate.policies.read_ok = False
    from secure import worker

    out = worker.handler({"Records": [{"messageId": "m1", "body": json.dumps({"v": 1, "job_id": job.id})}]}, None)
    assert out == {"batchItemFailures": [{"itemIdentifier": "m1"}]}  # SQS redelivers it
    got = jobs.get_job(ALICE, job.id)
    assert got.state == "queued" and got.attempts == 0  # the attempt was not consumed
    assert world.runtime.calls == []
    world.gate.policies.read_ok = True
    assert world.run(job.id).job.state == "succeeded"


def test_a_job_that_no_longer_matches_its_approved_revision_is_refused(world):
    job = world.submit()
    doc = world.deps.store.get(f"JOB#{job.id}", "META")[0]
    world.deps.store.cas(f"JOB#{job.id}", "META", lambda x: {**x, "approved_revision": "0" * 64})
    out = world.run(job.id)
    assert out.job.state == "failed" and out.job.failure_code == "approval_revision_mismatch" and world.runtime.calls == []


def test_a_job_that_does_not_belong_to_the_approved_execution_is_refused(world):
    job = world.submit()
    world.deps.store.cas(f"JOB#{job.id}", "META", lambda x: {**x, "lease_id": "somebody-elses-lease"})
    out = world.run(job.id)
    assert out.job.state == "failed" and out.job.failure_code == "approval_already_claimed" and world.runtime.calls == []


def test_a_policy_denied_mid_run_stops_the_next_case(world, monkeypatch):
    monkeypatch.setattr(jobs, "AUTH_RECHECK_EVERY", 2)
    job = world.submit(n=6)
    world.runtime.script[2] = lambda n: setattr(world.gate.policies, "policies", [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="deny")])
    out = world.run(job.id)
    assert out.job.state == "partial" and out.job.failure_code == "approval_policy_denied"
    assert len(world.runtime.calls) == 2  # the re-check before the third case stopped the run
    assert [c["state"] for c in world.detail(job.id)["cases"]] == ["done", "done", "not_run", "not_run", "not_run", "not_run"]


# ---------------------------------------------------------------------------------------- retry and cancel do not circumvent approval


def test_retry_needs_the_approval_to_still_hold_and_adds_no_budget(world):
    job = world.submit()
    world.runtime.script[2] = Crash()
    with pytest.raises(Crash):
        world.run(job.id)
    world.clock.advance(400)
    world.sqs.send_message(QueueUrl=world.dlq_url, MessageBody=json.dumps({"v": 1, "job_id": job.id}))
    jobs.drain_dead_letters()
    units = world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223")
    world.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="deny")]
    with pytest.raises(jobs.JobError) as e:
        jobs.retry_job(ALICE, job.id)
    assert (e.value.status, e.value.code) == (409, "approval_policy_denied")
    world.gate.policies.read_ok = False
    world.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="auto_approve")]
    with pytest.raises(jobs.JobError) as e:
        jobs.retry_job(ALICE, job.id)
    assert (e.value.status, e.value.code) == (503, "approval_unreadable")
    assert jobs.get_job(ALICE, job.id).state == "dead_lettered" and len(world.queued_bodies()) == 1  # only the original message
    world.gate.policies.read_ok = True
    assert jobs.retry_job(ALICE, job.id).state == "queued"
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223") == units  # retry reserved nothing


def test_cancel_returns_only_unsent_budget_and_a_cancelled_run_cannot_be_replayed(world):
    ds = world.dataset()
    job = world.submit(dataset=ds)
    world.runtime.script[2] = lambda n: jobs.cancel_job(ALICE, job.id)
    world.run(job.id)
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "DAY#20261223") == 2  # two cases were sent and stay spent
    again = world.submit(dataset=ds)  # same key: the approval was consumed by this run
    assert again.id == job.id and again.state == "cancelled" and again.replayed is True
    assert len(world.runtime.calls) == 2
    with pytest.raises(jobs.JobError):
        jobs.retry_job(ALICE, job.id)  # a cancelled run is final
