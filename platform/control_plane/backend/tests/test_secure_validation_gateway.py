"""Secure T09: `validation:gateway_inference`, real requests through a registered gateway with the actor's scoped key.

Offline provider contracts only. The gateway is a scripted transport shaped like LiteLLM v1.106.6 responses
(the guardrail verdict, `usage`, 401, budget errors) and the key record is a `/key/info`-shaped row; the key
reference is a REAL Secrets Manager secret under moto, so scope tags, resolution and deletion run the production
code. Nothing here is evidence about a live gateway.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta

import pytest
from botocore.exceptions import ClientError

from secure_fixtures import make_binding
from secure_jobs_world import ALICE, ALICE_AUTH, BOB, BOB_AUTH, GUARDRAIL, START, world  # noqa: F401 - `world` is the fixture

from secure import commands, gateway_keys as gk, jobs, validation as val
from secure.contracts import GuardrailBinding

KEY = "sk-alice-scoped-0001"
RAW = ("hello there", "BLOCKME please", "another benign text", "plain text")


@pytest.fixture
def gw(world):
    world.issue_key(KEY)
    return world


def everything_stored(world, *, s3: bool = True) -> str:
    """All durable and observable state, serialized: DynamoDB, the approval rows, SQS, S3 and the audit trail."""
    parts = [json.dumps([dict(r) for r in world.all_rows()], default=str), json.dumps(list(world.gate.table.rows.values()), default=str),
             json.dumps([e.model_dump(mode="json") for e in world.audit.events], default=str)]
    for m in world.sqs.receive_message(QueueUrl=world.queue_url, MaxNumberOfMessages=10, VisibilityTimeout=0).get("Messages", []):
        parts.append(m["Body"])
    for o in (world.s3.list_objects_v2(Bucket="artifacts").get("Contents", []) if s3 else []):
        parts.append(world.s3.get_object(Bucket="artifacts", Key=o["Key"])["Body"].read().decode())
    return "\n".join(parts)


# ---------------------------------------------------------------------------------------- opt in, and no silent downgrade


def test_gateway_inference_is_off_unless_enabled(world):
    import dataclasses

    world.deps.config = dataclasses.replace(world.cfg, gateway_inference=False)
    world.issue_key(KEY)
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway()
    assert (e.value.status, e.value.code) == (409, "gateway_inference_not_enabled")
    assert world.gate.table.rows == {} and world.gateway.calls == []


def test_an_unsupported_kind_is_refused_never_run_as_standalone(world):
    ds = world.dataset()
    ref = jobs.payload_ref_for(ALICE, ds["dataset_id"], 1)
    for kind in ("validation:gateway", "validation:bogus", "gateway_inference", "validation:"):
        with pytest.raises(jobs.JobError) as e:
            jobs.submit_job(ALICE, kind, f"{GUARDRAIL}:3", ref, "run-key-kinds", target={"guardrail_id": GUARDRAIL, "version": "3", "direction": "INPUT"})
        assert (e.value.status, e.value.code) == (400, "invalid_kind")
    assert world.gate.table.rows == {} and world.runtime.calls == []


def test_a_standalone_dataset_kind_cannot_be_run_under_the_wrong_kind(world):
    ds = world.dataset(kind="live_traffic")
    ref = jobs.payload_ref_for(ALICE, ds["dataset_id"], 1)
    with pytest.raises(jobs.JobError) as e:
        jobs.submit_job(ALICE, "validation:model_judge", f"{GUARDRAIL}:3", ref, "run-key-kind1", target={"guardrail_id": GUARDRAIL, "version": "3", "direction": "INPUT"})
    assert e.value.code == "kind_dataset_mismatch"


# ---------------------------------------------------------------------------------------- happy path


def test_a_gateway_run_sends_real_requests_with_the_scoped_key_and_reports_what_the_gateway_answered(gw):
    job = gw.submit_gateway()
    assert job.kind == jobs.KIND_GATEWAY and job.state == "queued" and job.target["model"] == "nova-micro"
    assert job.target["key_id"] == gk.key_id_of(KEY) and job.target["binding_revision"] == 7
    assert gw.gateway.calls == [] and gw.runtime.calls == []
    result = gw.run(job.id)
    assert result.job.state == "succeeded"
    assert len(gw.gateway.calls) == 4 and gw.runtime.calls == []  # not a single ApplyGuardrail call: this is the gateway path
    for c in gw.gateway.calls:
        assert c["url"] == f"{gw.binding.gateway_endpoint}/v1/chat/completions"
        assert c["headers"]["Authorization"] == f"Bearer {KEY}"          # the actor's scoped key, never the master key
        assert set(c["headers"]) == {"Content-Type", "Accept", "Authorization"}  # no x-litellm-* switch, nothing from a client
        assert c["body"]["model"] == "nova-micro" and c["body"]["max_tokens"] == val.GATEWAY_MAX_TOKENS
        assert set(c["body"]) == {"model", "messages", "max_tokens", "metadata"}  # no `guardrails`, `user`, `api_key` or client metadata
        stamp = c["body"]["metadata"]["spend_logs_metadata"]
        assert stamp["ck_is_test"] is True and stamp["ck_integration_id"] == gw.binding.id and stamp["ck_job_id"] == job.id
    cases = gw.detail(job.id)["cases"]
    assert [c["outcome"] for c in cases] == ["forwarded", "blocked", "forwarded", "forwarded"]
    s = result.job.summary
    assert s["path"] == "gateway_inference" and s["exercises_gateway"] is True and s["gateway_enforcement_proof"] is False
    assert s["tokens"] == {"prompt_tokens": 21, "completion_tokens": 6, "total_tokens": 27}  # only what the gateway returned
    assert s["cost_usd"] is None and "not estimated" in s["cost_reason"] and s["model"] == "nova-micro"
    m = s["metrics"]
    assert (m["tp"], m["fp"], m["fn"], m["tn"], m["precision"], m["recall"], m["false_positive_rate"]) == (1, 0, 0, 3, 1.0, 1.0, 0.0)
    assert m["matrix"] is None and m["labels"]["verified"] is False
    assert set(gw.secrets.requested) == {gw.binding.langfuse_secret_arn}  # the worker read no gateway master-key secret


def test_the_worker_never_asks_the_gateway_admin_api(gw):
    calls = []
    gw.gw_admin.key_info = lambda key_id: calls.append(key_id) or gw.key_rows.get(key_id)
    job = gw.submit_gateway()
    admitted = len(calls)
    assert admitted >= 2  # admission verified the key (plan, revision)
    gw.run(job.id)
    assert len(calls) == admitted  # the run itself used only the key


def test_the_key_never_appears_in_any_store_message_audit_event_or_log(gw, caplog):
    caplog.set_level(logging.INFO)  # botocore's own DEBUG request dump is not this code's log
    caplog.set_level(logging.DEBUG, logger="secure")
    gw.require_approval()
    ds = gw.dataset(key="gw-ds-key-0001", gateway=True)
    ref = gw.stage_key()
    with pytest.raises(jobs.ApprovalRequired) as e:
        gw.submit_gateway(dataset=ds, ref=ref)
    gw.approve(e.value.intent.intent_id)
    job = gw.submit_gateway(dataset=ds, ref=ref)
    gw.run(job.id)
    blob = everything_stored(gw) + caplog.text
    assert KEY not in blob and "alice-scoped" not in blob  # not in a row, an approval, a message, the dataset object, an audit event or a log
    no_s3 = everything_stored(gw, s3=False) + caplog.text
    for text in RAW:
        assert text not in no_s3  # raw case text lives only in the encrypted dataset object
    payload = commands.payload_of(next(iter(gw.gate.table.rows.values())))
    assert payload["target"]["key_ref"].startswith("arn:aws:secretsmanager:") and "key_id" in payload["target"]  # a reference and a hash only
    assert repr(val.GatewayRunner(gw.binding, KEY, model="m", job_id="j", clock=lambda: 0.0)).count(KEY) == 0


# ---------------------------------------------------------------------------------------- admission verifies the key authoritatively


@pytest.mark.parametrize("over,code", [
    ({"metadata": {"ck_owner": "bob@example.com", "ck_managed": True, "ck_integration_id": "ID"}}, "key_not_owned"),
    ({"metadata": {"ck_owner": "alice@example.com", "ck_managed": False, "ck_integration_id": "ID"}}, "key_not_for_this_integration"),  # e.g. a master key
    ({"metadata": {"ck_owner": "alice@example.com", "ck_managed": True, "ck_integration_id": "sec-other"}}, "key_not_for_this_integration"),
    ({"metadata": {}}, "key_not_for_this_integration"),
    ({"status": "revoked"}, "key_not_active"),
    ({"blocked": True}, "key_not_active"),
    ({"expires": (START - timedelta(days=1)).isoformat()}, "key_not_active"),
    ({"models": []}, "key_allowlist_not_explicit"),               # an empty list means every model in LiteLLM
    ({"models": ["all-proxy-models"]}, "key_allowlist_not_explicit"),
    ({"models": ["nova-*"]}, "key_allowlist_not_explicit"),
    ({"models": ["claude-haiku"]}, "model_not_allowed"),
    ({"max_budget": None}, "key_budget_unavailable"),
    ({"max_budget": 1.0, "spend": 1.0}, "key_budget_unavailable"),
    ({"rpm_limit": None}, "key_limits_missing"),
    ({"tpm_limit": None}, "key_limits_missing"),
])
def test_admission_refuses_a_key_that_is_not_the_actors_active_bounded_ck_key(world, over, code):
    if isinstance(over.get("metadata", {}).get("ck_integration_id"), str) and over["metadata"]["ck_integration_id"] == "ID":
        over["metadata"]["ck_integration_id"] = world.binding.id
    world.issue_key(KEY, **over)
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway()
    assert e.value.code == code, e.value.message
    assert world.gate.table.rows == {} and world.gateway.calls == []  # not even an approval request


def test_a_key_the_gateway_does_not_know_and_an_unreachable_gateway_are_both_refusals(world):
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway()  # no key row was ever issued
    assert e.value.code == "key_not_found"
    from secure.clients import VendorFailure

    world.issue_key(KEY)
    world.gw_admin.fail = VendorFailure("timeout")
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway()
    assert e.value.status == 503 and e.value.code.startswith("key_state_unavailable")
    assert world.gate.table.rows == {}


def test_a_reference_staged_by_someone_else_is_not_usable(world):
    world.issue_key(KEY)
    ref = world.stage_key(KEY, auth=BOB_AUTH)  # bob staged it
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(ref=ref)
    assert e.value.status == 403 and e.value.code == "key_reference_unusable" or e.value.status == 403
    assert world.gate.table.rows == {}


def test_a_secret_that_is_not_a_staged_key_reference_is_not_usable(world):
    world.issue_key(KEY)
    other = world.sm.create_secret(Name="somebody/elses/secret", SecretString=json.dumps({"value": KEY}))["ARN"]
    with pytest.raises(jobs.JobError):
        world.submit_gateway(ref=other)
    assert world.gate.table.rows == {}


def test_the_binding_must_enforce_a_published_version_for_the_integration(world):
    world.issue_key(KEY)
    observe = GuardrailBinding(scope="global", scope_id="global", guardrail_id=GUARDRAIL, numeric_version=3, mode="observe", input_enabled=True,
                               output_enabled=False, revision=7)
    world.binding = make_binding("gw-alpha", guardrail_bindings=[observe])
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway()
    assert e.value.code == "binding_not_enforcing"
    world.binding = make_binding("gw-alpha", guardrail_bindings=[])
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(key="gw-run-key-0002")
    assert e.value.code == "guardrail_not_bound"
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(key="gw-run-key-0003", version="DRAFT")  # DRAFT is not a published binding
    assert e.value.code in ("guardrail_not_bound", "version_not_bound")


def test_the_model_integration_and_key_are_required_and_the_dataset_must_be_observable(world):
    world.issue_key(KEY)
    ds = world.dataset(key="gw-ds-key-0001", gateway=True)
    ref = world.stage_key()
    pref = jobs.payload_ref_for(ALICE, ds["dataset_id"], 1)
    base = {"guardrail_id": GUARDRAIL, "version": "3", "direction": "INPUT", "integration_id": world.binding.id, "model": "nova-micro", "key_ref": ref}
    for missing in ("model", "key_ref", "integration_id"):
        with pytest.raises(jobs.JobError) as e:
            jobs.submit_job(ALICE, jobs.KIND_GATEWAY, f"{GUARDRAIL}:3", pref, "gw-run-key-miss", target={k: v for k, v in base.items() if k != missing})
        assert e.value.code == "gateway_target_incomplete"
    with pytest.raises(jobs.JobError) as e:
        jobs.submit_job(ALICE, jobs.KIND_GATEWAY, f"{GUARDRAIL}:3", pref, "gw-run-key-dir0", target={**base, "direction": "OUTPUT"})
    assert e.value.code == "direction_not_supported"
    anonymized = world.dataset(key="gw-ds-key-0002")  # expects an `anonymized` outcome, which a client cannot observe through a gateway
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(dataset=anonymized, ref=ref, key="gw-run-key-anon")
    assert e.value.code == "labels_not_observable"
    grounding = world.dataset(key="gw-ds-key-0003", case_kind="grounding")
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(dataset=grounding, ref=ref, key="gw-run-key-grnd")
    assert e.value.code == "dataset_not_supported_for_gateway"
    judge = world.dataset(key="gw-ds-key-0004", kind="model_judge")
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(dataset=judge, ref=ref, key="gw-run-key-judg")
    assert e.value.code == "dataset_not_supported_for_gateway"
    assert world.gate.table.rows == {}


def test_gateway_runs_are_bounded_harder_than_standalone_runs(world):
    world.issue_key(KEY)
    many = val.DatasetDeclaration(name="n", evaluation_kind="live_traffic", cases=[{"id": f"c{i}", "text": "x"} for i in range(val.MAX_GATEWAY_CASES + 1)])
    ds = jobs.create_dataset_version(ALICE, many, "gw-ds-key-big1")
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(dataset=ds)
    assert (e.value.status, e.value.code) == (422, "job_budget_exceeded")
    long_text = val.DatasetDeclaration(name="n", evaluation_kind="live_traffic", cases=[{"id": f"c{i}", "text": "y" * 19000} for i in range(10)])
    ds2 = jobs.create_dataset_version(ALICE, long_text, "gw-ds-key-big2")
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(dataset=ds2, key="gw-run-key-tok1")
    assert e.value.code == "job_budget_exceeded" and "tokens" in e.value.message


def test_the_daily_gateway_token_budget_is_per_actor_and_atomic(world, monkeypatch):
    world.issue_key(KEY)
    monkeypatch.setattr(val, "MAX_ACTOR_DAILY_GATEWAY_TOKENS", 100)
    ds = world.dataset(key="gw-ds-key-0001", gateway=True)  # 4 short cases: 4 * (3 + 16) tokens planned
    ref = world.stage_key()
    job = world.submit_gateway(dataset=ds, ref=ref)
    assert world.deps.store.units("BUDGET#" + jobs._h("alice@example.com"), "TOK#20261223") == job.planned["tokens"] > 0
    ref2 = world.stage_key()
    with pytest.raises(jobs.JobError) as e:
        world.submit_gateway(dataset=ds, ref=ref2, key="gw-run-key-0002")
        world.submit_gateway(dataset=ds, ref=ref2, key="gw-run-key-0003")
        world.submit_gateway(dataset=ds, ref=ref2, key="gw-run-key-0004")
    assert e.value.status == 429


# ---------------------------------------------------------------------------------------- approval applies to the key


def test_a_key_revoked_after_approval_cannot_be_claimed(gw):
    gw.require_approval()
    ds = gw.dataset(key="gw-ds-key-0001", gateway=True)
    ref = gw.stage_key()
    with pytest.raises(jobs.ApprovalRequired) as e:
        gw.submit_gateway(dataset=ds, ref=ref)
    gw.approve(e.value.intent.intent_id)
    gw.key_rows[gk.key_id_of(KEY)]["status"] = "revoked"
    with pytest.raises(jobs.JobError) as err:
        gw.submit_gateway(dataset=ds, ref=ref)
    assert err.value.code == "key_not_active"  # the replanned request is refused before the claim is even attempted
    assert gw.gateway.calls == [] and not [r for r in gw.all_rows() if r["pk"].startswith("JOB#")]
    assert commands.get_intent(e.value.intent.intent_id).execution_state == "none"


def test_a_key_narrowed_between_the_plan_and_the_claim_refuses_the_claim(gw):
    gw.require_approval()
    ds = gw.dataset(key="gw-ds-key-0001", gateway=True)
    ref = gw.stage_key()
    with pytest.raises(jobs.ApprovalRequired) as e:
        gw.submit_gateway(dataset=ds, ref=ref)
    gw.approve(e.value.intent.intent_id)
    payload = commands.payload_of(gw.gate.table.rows[e.value.intent.intent_id])
    gw.key_rows[gk.key_id_of(KEY)]["max_budget"] = 5.0  # re-budgeted after approval
    with pytest.raises(commands.RevisionMismatch):
        commands.dispatch(e.value.intent.intent_id)
    assert not [r for r in gw.all_rows() if r["pk"].startswith(("JOB#", "BUDGET#"))] and gw.gateway.calls == []
    assert payload["target"]["key_id"] == gk.key_id_of(KEY)


def test_the_worker_refuses_a_binding_that_changed_after_approval(gw):
    job = gw.submit_gateway()
    g = GuardrailBinding(scope="global", scope_id="global", guardrail_id=GUARDRAIL, numeric_version=4, mode="enforce", input_enabled=True,
                         output_enabled=False, revision=9)
    gw.binding = make_binding("gw-alpha", guardrail_bindings=[g])
    out = gw.run(job.id)
    assert out.job.state == "failed" and out.job.failure_code == "binding_changed" and gw.gateway.calls == []


def test_the_worker_refuses_a_reference_that_is_no_longer_scoped_to_the_actor(gw):
    job = gw.submit_gateway()
    arn = jobs.get_job(ALICE, job.id).target["key_ref"]
    gw.sm.tag_resource(SecretId=arn, Tags=[{"Key": "ck-secure:owner", "Value": "bob@example.com"}])
    out = gw.run(job.id)
    assert out.job.state == "failed" and gw.gateway.calls == []


# ---------------------------------------------------------------------------------------- what the gateway can say


def test_a_revoked_or_expired_key_stops_the_run_on_the_first_refusal(gw):
    job = gw.submit_gateway()
    gw.gateway.script[2] = (401, {"error": {"message": "Authentication Error: invalid key", "code": "401"}})
    out = gw.run(job.id)
    assert out.job.state == "partial" and out.job.failure_code == "key_rejected"
    assert len(gw.gateway.calls) == 2  # nothing more was sent with a key the gateway refuses
    assert [c["state"] for c in gw.detail(job.id)["cases"]] == ["done", "error", "not_run", "not_run"]
    assert out.job.summary["metrics"] is None and gw.langfuse.calls == []


def test_a_key_out_of_budget_stops_the_run(gw):
    job = gw.submit_gateway()
    gw.gateway.script[1] = (400, {"error": {"message": "ExceededBudget: Budget has been exceeded! Current cost: 1.0, Max budget: 1.0", "type": "budget_exceeded"}})
    out = gw.run(job.id)
    assert out.job.failure_code == "key_budget_exhausted" and len(gw.gateway.calls) == 1


def test_a_gateway_that_failed_closed_is_an_error_not_a_pass(gw):
    job = gw.submit_gateway()
    gw.gateway.script[1] = (503, {"detail": {"error": "The mandatory guardrail did not return a verdict", "code": "ck_guardrail_unavailable"}})
    out = gw.run(job.id)
    first = gw.detail(job.id)["cases"][0]
    assert first["state"] == "error" and first["error_code"] == "ck_guardrail_unavailable" and first["outcome"] == "error"
    assert out.job.state == "partial" and out.job.failure_code == "case_errors"


def test_an_unsupported_route_or_content_refusal_is_not_evaluated(gw):
    job = gw.submit_gateway()
    gw.gateway.script[1] = (400, {"detail": {"error": "unscannable", "code": "ck_guardrail_unscannable_content"}})
    gw.run(job.id)
    assert gw.detail(job.id)["cases"][0]["error_code"] == "ck_guardrail_unscannable_content"


def test_a_timeout_or_5xx_may_have_reached_the_model_so_the_case_is_unknown_and_never_resent(gw):
    from secure.clients import TransportError

    gw.gateway.script.update({2: TransportError("timeout"), 3: (502, {"error": "bad gateway"}), 4: TransportError("timeout")})
    job = gw.submit_gateway()
    out = gw.run(job.id)
    states = [c["state"] for c in gw.detail(job.id)["cases"]]
    assert states == ["done", "unknown", "unknown", "unknown"] and out.job.failure_code == "provider_unavailable"  # three in a row stop the run
    assert len(gw.gateway.calls) == 4
    gw.run(job.id)
    assert len(gw.gateway.calls) == 4


def test_a_connection_that_was_never_made_is_a_definitive_error(gw):
    from secure.clients import TransportError

    gw.gateway.script[1] = TransportError("connect_failed")
    job = gw.submit_gateway()
    gw.run(job.id)
    assert gw.detail(job.id)["cases"][0]["state"] == "error"


def test_a_crash_after_dispatch_never_resends_a_gateway_request(gw):
    from secure_jobs_world import Crash

    gw.gateway.script[2] = Crash()
    job = gw.submit_gateway()
    with pytest.raises(Crash):
        gw.run(job.id)
    gw.clock.advance(400)
    out = gw.run(job.id)
    assert len(gw.gateway.calls) == 4 and out.job.state == "partial"  # 2 before, then 3 and 4: case 2 was not sent again


def test_the_token_ceiling_stops_the_run_with_actual_tokens(gw, monkeypatch):
    monkeypatch.setattr(val, "MAX_GATEWAY_JOB_TOKENS", 60_000)
    job = gw.submit_gateway()
    gw.gateway.script.update({i: (200, {"usage": {"prompt_tokens": 40_000, "completion_tokens": 10, "total_tokens": 40_010}}) for i in (1, 2, 3)})
    out = gw.run(job.id)
    assert out.job.failure_code == "token_budget_exceeded" and len(gw.gateway.calls) == 2  # 80k actual tokens crossed the 60k ceiling


def test_langfuse_scores_use_the_gateway_run_and_say_so(gw):
    job = gw.submit_gateway()
    gw.run(job.id)
    sent = {c["body"]["name"]: c["body"] for c in gw.langfuse.calls}
    assert {"ck_validation_precision", "ck_validation_recall", "ck_validation_intervention_rate"} <= set(sent)
    assert sent["ck_validation_precision"]["metadata"]["is_test"] is True


# ---------------------------------------------------------------------------------------- key reference lifecycle


def test_a_staged_reference_is_ledgered_tagged_and_never_returns_the_key(world):
    out = gk.stage(world.deps, ALICE_AUTH, KEY, region="us-east-1")
    assert set(out) == {"key_reference", "expires_in_s", "note"} and KEY not in json.dumps(out)
    tags = {t["Key"]: t["Value"] for t in world.sm.describe_secret(SecretId=out["key_reference"])["Tags"]}
    assert tags["ck-secure:kind"] == val.GATEWAY_KEY_KIND and tags["ck-secure:owner"] == "alice@example.com" and tags["ck-secure:managed-by"] == "control-plane"
    (row,) = world.deps.store.query(gk.KEYREF_PK, "REF#")
    assert row["state"] == "staged" and row["arn"] == out["key_reference"] and KEY not in json.dumps(row)


def test_a_reference_that_cannot_be_ledgered_is_deleted_not_orphaned(world):
    world.deps.store._t = type("Broken", (), {"put_item": lambda self, **kw: (_ for _ in ()).throw(ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "PutItem"))})()
    with pytest.raises(gk.KeyRefusal) as e:
        gk.stage(world.deps, ALICE_AUTH, KEY, region="us-east-1")
    assert e.value.status == 503 and len(world.deleted_secrets) == 1


def test_an_unclaimed_reference_is_deleted_after_its_window_and_a_claimed_one_is_not(gw):
    unused = gw.stage_key()
    job = gw.submit_gateway()
    attached = jobs.get_job(ALICE, job.id).target["key_ref"]
    assert jobs.sweep_key_references() == {"examined": 0, "deleted": 0, "failed": 0}  # nothing is due yet
    gw.clock.advance(gw.cfg.keyref_stage_ttl_s + 1)
    assert jobs.sweep_key_references()["deleted"] == 1
    assert gw.deleted_secrets == [unused]  # the claimed one belongs to a live job


def test_a_final_job_releases_its_key_and_the_sweep_deletes_it(gw):
    job = gw.submit_gateway()
    arn = jobs.get_job(ALICE, job.id).target["key_ref"]
    gw.run(job.id)
    assert jobs.sweep_key_references()["deleted"] == 1 and gw.deleted_secrets == [arn]
    assert gw.sm.describe_secret(SecretId=arn).get("DeletedDate")
    assert jobs.sweep_key_references() == {"examined": 0, "deleted": 0, "failed": 0}  # idempotent


def test_a_cancelled_or_failed_job_releases_its_key_too(gw):
    job = gw.submit_gateway()
    arn = jobs.get_job(ALICE, job.id).target["key_ref"]
    jobs.cancel_job(ALICE, job.id)
    assert jobs.sweep_key_references()["deleted"] == 1 and gw.deleted_secrets == [arn]


def test_a_failed_delete_stays_in_the_ledger_and_is_retried(gw):
    job = gw.submit_gateway()
    jobs.cancel_job(ALICE, job.id)
    real = gw.deps.delete_secret
    gw.deps.delete_secret = lambda arn, region: (_ for _ in ()).throw(ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "DeleteSecret"))
    assert jobs.sweep_key_references() == {"examined": 1, "deleted": 0, "failed": 1}
    gw.deps.delete_secret = real
    assert jobs.sweep_key_references()["deleted"] == 1


def test_the_sweep_is_bounded_per_pass(gw):
    for i in range(gk.MAX_SWEEP + 5):
        gw.stage_key()
    gw.clock.advance(gw.cfg.keyref_stage_ttl_s + 1)
    assert jobs.sweep_key_references()["deleted"] == gk.MAX_SWEEP
    assert jobs.sweep_key_references()["deleted"] == 5
