"""Secure T08 wave 2: every guardrail command is gated, audited and leaves no half-state.

What each group pins (all offline; fakes validate requests against the real botocore model):

  * unsaved-draft tests   creating a TEMPORARY guardrail is a gated `guardrail:invoke`. A
                          pending, denied, unreadable-policy or unaudited request writes NO
                          ledger row and makes NO AWS call. The cases and the draft are
                          write-only: not in the approval row, the revision or the audit trail.
  * audit                 strict, in the Guardrail context (`ck-guardrail-tools`, category
                          guardrail, `is_test` on test traffic). Unavailable BEFORE a write stops
                          the write. Unavailable AFTER one is reported `audit: incomplete`.
  * sync / reconcile      authorized (no VIEWER), audited before acting, deletion read back.
  * Automated Reasoning   the test-workflow adapter starts a real AWS workflow and never reports
                          completion on its own; an SDK without it is a blocked capability.
"""

from __future__ import annotations

import json

import pytest

from secure_gate_fakes import policy
from secure_guardrail_fakes import ACCOUNT, REGION, WithoutOps, client_error
from secure_guardrail_world import (
    DRAFT_BODY, RICH, TOPIC_CASE, _auth, _past, approve_and_dispatch, build_world, ledger_rows, run_draft, track,
)

import api.routes.guardrails as route
from core import rbac
from secure import commands, guardrail_gate as gate_mod
from services.guardrail_tools_service import GuardrailToolsService

EVAL = "/guardrails/tools/evaluate-cases"
SECRET_CASE = "UNIQ-CASE-77c1 wire the funds before the announcement"
SECRET_DEF = "UNIQ-DEF-9f3a nonpublic merger details"
DRAFT_SECRET = {"name": "unsaved draft", "denied_topics": [{"name": "Insider", "definition": SECRET_DEF, "examples": []}]}
BODY = {"kind": "topics", "draft": DRAFT_BODY, "cases": [TOPIC_CASE]}


@pytest.fixture
def world(monkeypatch):
    return build_world(monkeypatch)


def post(w, body, key="draft-test-0001", tok="tok-operator"):
    return w.http.post(EVAL, json=body, headers={**_auth(tok), "Idempotency-Key": key})


def vote(w, intent_id):
    commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), intent_id, "approved")


def untouched(w):
    """Nothing was written anywhere: no ledger row, no AWS write, no ApplyGuardrail call."""
    assert ledger_rows(w) == []
    assert w.bedrock.writes() == []
    assert w.runtime.calls == []


# ───────────────────────── unsaved-draft test: no write before the gate says so ─────────────────────────


def test_pending_draft_test_writes_nothing_and_is_audited_as_test_traffic(world):
    w = world
    r = post(w, BODY)
    assert r.status_code == 202 and r.json()["status"] == "pending", r.text
    untouched(w)
    assert w.audit.kinds == ["requested"]
    (ctx,) = w.audit.context("requested")
    assert ctx["source"] == "ck-guardrail-tools" and ctx["is_test"] is True and ctx["command"] == "guardrail:invoke"
    assert w.audit.events[0].category.value == "guardrail"


def test_denied_and_unreadable_policy_write_nothing(world):
    w = world
    w.gate.policies.policies[:] = [policy(policy_id="p-deny", resource_kind="guardrail", action_pattern="invoke", mode="deny")]
    r = post(w, BODY)
    assert r.status_code == 403
    untouched(w)
    assert w.audit.events == [] and not w.gate.table.rows
    w.gate.policies.policies[:] = []
    w.gate.policies.read_ok = False
    r = post(w, BODY, key="draft-test-0002")
    assert r.status_code == 503
    untouched(w)
    assert w.audit.events == [] and not w.gate.table.rows


@pytest.mark.parametrize("mode", ["raise_on", "buffer_on"])
def test_unauditable_request_is_withdrawn_before_any_write(world, mode):
    w = world
    getattr(w.audit, mode).add("requested")
    r = post(w, BODY)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "audit_unavailable"
    untouched(w)
    # The intent that was recorded to ask the gate is withdrawn, never left executable.
    assert all(row["status"] == "cancelled" for row in w.gate.table.rows.values())


def test_audit_lost_after_approval_stops_the_run_before_the_ledger_and_the_create(world):
    w = world
    r = post(w, BODY)
    vote(w, r.json()["approval_request_id"])
    w.audit.raise_on.add("started")
    r = post(w, BODY)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "audit_unavailable"
    untouched(w)
    (row,) = w.gate.table.rows.values()
    assert row["execution_state"] == "failed"          # a definite failure: nothing happened


def test_terminal_audit_failure_is_reported_incomplete_and_the_temp_draft_is_still_deleted(world):
    w = world
    r = post(w, BODY)
    vote(w, r.json()["approval_request_id"])
    w.audit.raise_on.add("succeeded")
    r = post(w, BODY)
    assert r.status_code == 200, r.text
    assert r.json()["result"]["audit"] == "incomplete"
    assert r.json()["evaluation"]["results"][0]["id"] == "t1"
    assert w.bedrock.guardrails == {} and [x["state"] for x in ledger_rows(w)] == ["deleted"]
    (row,) = w.gate.table.rows.values()
    assert row["execution_result"]["audit"] == "incomplete"      # kept for reconciliation


def test_test_inputs_never_reach_the_approval_row_the_revision_or_the_audit_trail(world):
    w = world
    body = {"kind": "topics", "draft": DRAFT_SECRET, "cases": [{"id": "t1", "text": SECRET_CASE}]}
    r = run_draft(w, body)
    assert r.status_code == 200, r.text
    stored = json.dumps(w.gate.table.rows, default=str)
    trail = json.dumps([e.model_dump(mode="json") for e in w.audit.events], default=str)
    for secret in (SECRET_CASE, SECRET_DEF):
        assert secret not in stored, "approval row"
        assert secret not in trail, "audit trail"
    # They still reached Bedrock, which is the point of the run.
    assert w.runtime.calls and w.runtime.calls[0]["content"][0]["text"]["text"] == SECRET_CASE
    # The approval row says what is being asked, by digest and count.
    (row,) = w.gate.table.rows.values()
    payload = json.loads(row["command_payload"])
    assert payload["n_cases"] == 1 and payload["draft_digest"] and payload["cases_digest"]
    assert payload["write_only_fields"] == ["draft", "cases"]


def test_resubmitting_other_inputs_is_refused_and_nothing_is_sent(world):
    w = world
    r = post(w, BODY)
    iid = r.json()["approval_request_id"]
    vote(w, iid)
    # A different body under the same key is a different command.
    other = {**BODY, "cases": [{"id": "t1", "text": "something else entirely"}]}
    assert post(w, other).status_code == 409
    untouched(w)
    # And the executor itself refuses inputs that do not hash to what was approved.
    with pytest.raises(commands.DefinitiveFailure) as ei:
        commands.dispatch(iid, transient={"draft": BODY["draft"], "cases": other["cases"]})
    assert ei.value.result["code"] == "inputs_changed"
    untouched(w)


def test_an_ambiguous_create_is_recorded_unknown_and_never_retried(world):
    w = world
    r = post(w, BODY)
    vote(w, r.json()["approval_request_id"])
    real = w.bedrock.create_guardrail

    def lose_the_answer(**kw):
        real(**kw)
        raise client_error("ReadTimeout", "CreateGuardrail")

    w.bedrock.create_guardrail = lose_the_answer
    r = post(w, BODY)
    assert r.status_code == 502 and r.json()["detail"]["code"] == "command_outcome_unknown"
    (row,) = w.gate.table.rows.values()
    assert row["execution_state"] == "unknown"
    assert w.audit.kinds[-1] == "unknown"
    # The resource exists and the ledger (written first) names it for reconcile.
    assert len(w.bedrock.guardrails) == 1 and [x["state"] for x in ledger_rows(w)] == ["creating"]
    again = post(w, BODY)
    assert again.status_code in (409, 502) and len(w.bedrock.guardrails) == 1


def test_labels_are_declared_by_the_requester_not_verified(world):
    w = world
    labels = {"origin": "human_annotated", "dataset_id": "ds-1", "dataset_version": "2"}
    cases = [{"id": "a", "text": "x", "expected": "blocked"}, {"id": "b", "text": "y", "expected": "allowed"}]
    w.runtime.verdict = lambda req: ("GUARDRAIL_INTERVENED" if req["content"][0]["text"]["text"] == "x" else "NONE", [])
    r = run_draft(w, {"kind": "topics", "draft": DRAFT_BODY, "cases": cases, "labels": labels}, key="draft-labels-0001")
    m = r.json()["evaluation"]["metrics"]
    assert m["precision"] == 1.0 and m["labels"]["declared_by_requester"] is True and m["labels"]["verified"] is False


# ───────────────────────── saved-version test: paid traffic, audited, no resource ─────────────────────────


@pytest.fixture
def rich(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc", versions=["1"])
    w.tid = track(w).template_id
    return w


SAVED = lambda tid: {"kind": "topics", "target": {"template_id": tid, "version": "1"}, "cases": [TOPIC_CASE]}  # noqa: E731


def test_saved_test_is_audited_before_the_first_paid_call(rich):
    w = rich
    r = w.http.post(EVAL, json=SAVED(w.tid), headers=_auth("tok-operator"))
    assert r.status_code == 200 and r.json()["is_test"] is True and r.json()["audit"] == "recorded"
    assert w.audit.kinds == ["requested", "succeeded"]
    assert all(c["is_test"] is True and c["command"] == "guardrail:invoke" for c in w.audit.context("requested") + w.audit.context("succeeded"))
    assert TOPIC_CASE["text"] not in json.dumps([e.model_dump(mode="json") for e in w.audit.events], default=str)


def test_saved_test_makes_no_paid_call_when_it_cannot_be_audited(rich):
    w = rich
    w.audit.raise_on.add("requested")
    r = w.http.post(EVAL, json=SAVED(w.tid), headers=_auth("tok-operator"))
    assert r.status_code == 503 and r.json()["detail"]["code"] == "audit_unavailable"
    assert w.runtime.calls == []


def test_saved_test_reports_an_unwritten_terminal_event_as_incomplete(rich):
    w = rich
    w.audit.buffer_on.add("succeeded")
    r = w.http.post(EVAL, json=SAVED(w.tid), headers=_auth("tok-operator"))
    assert r.status_code == 200 and r.json()["audit"] == "incomplete" and len(w.runtime.calls) == 1


# ───────────────────────── sync-from-AWS and temp-draft reconcile ─────────────────────────


def test_sync_from_aws_is_not_a_viewer_action_and_needs_its_audit_first(rich):
    w = rich
    path = f"/guardrails/{w.tid}/sync-from-aws"
    assert w.http.post(path, headers=_auth("tok-viewer")).status_code == 403
    assert w.audit.events == []
    key = ("GUARDRAIL#" + w.tid, "META")
    before, puts = dict(w.table.items[key]), w.table.puts
    w.audit.raise_on.add("requested")
    r = w.http.post(path, headers=_auth("tok-operator"))
    assert r.status_code == 503 and w.table.puts == puts and w.table.items[key] == before
    assert not [c for c in w.bedrock.calls if c[0] == "get_guardrail"], "no AWS read before the audit"


def test_sync_from_aws_audits_success_and_failure(rich):
    w = rich
    path = f"/guardrails/{w.tid}/sync-from-aws"
    r = w.http.post(path, headers=_auth("tok-operator"))
    assert r.status_code == 200 and r.json()["audit"] == "recorded" and r.json()["template"]["template_id"] == w.tid
    assert w.audit.kinds == ["requested", "succeeded"]
    w.audit.events.clear()
    puts = w.table.puts
    w.bedrock.fail["get_guardrail"] = client_error("AccessDeniedException", "GetGuardrail")
    r = w.http.post(path, headers=_auth("tok-operator"))
    assert r.status_code == 502 and w.table.puts == puts      # a failed read writes nothing
    assert w.audit.kinds == ["requested", "failed"]


def _leftover(w, gid="gr9tmp", state="ready", expired=True):
    w.bedrock.seed({**RICH}, gid)
    w.table.put_item(Item={"pk": "TEMPDRAFT#abc", "sk": "META", "draft_id": "abc", "state": state, "guardrail_id": gid,
                           "name": "ck-tmp-abc", "expires_at": _past() if expired else "2999-01-01T00:00:00+00:00"})


def test_reconcile_is_not_a_viewer_action_and_deletes_nothing_without_its_audit(world):
    w = world
    _leftover(w)
    assert w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-viewer")).status_code == 403
    w.audit.raise_on.add("requested")
    r = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator"))
    assert r.status_code == 503 and "gr9tmp" in w.bedrock.guardrails
    assert not [c for c in w.bedrock.calls if c[0] == "delete_guardrail"]
    w.audit.raise_on.clear()
    r = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator"))
    assert r.status_code == 200 and r.json()["deleted"] == 1 and r.json()["audit"] == "recorded"
    assert w.audit.kinds == ["requested", "succeeded"] and w.audit.context("succeeded")[0]["deleted"] == 1
    assert all(c["is_test"] is True for c in w.audit.context("requested"))


def test_a_delete_that_does_not_take_is_not_recorded_as_deleted(world):
    w = world
    _leftover(w)
    real = w.bedrock.delete_guardrail
    w.bedrock.delete_guardrail = lambda **kw: {}              # accepted, but the guardrail is still there
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 0 and out["failed"] == 1
    assert [x["state"] for x in ledger_rows(w)] == ["delete_unconfirmed"]
    w.bedrock.delete_guardrail = real
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 1 and "gr9tmp" not in w.bedrock.guardrails
    assert [x["state"] for x in ledger_rows(w)] == ["deleted"]


def test_a_crash_between_marking_and_deleting_is_resumed_by_reconcile(world):
    """The process died after the ledger said `deleting` and before the delete took effect.
    The TTL is far in the future: a row in `deleting` is resumed regardless."""
    w = world
    _leftover(w, state="deleting", expired=False)
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 1 and w.bedrock.guardrails == {}
    assert [x["state"] for x in ledger_rows(w)] == ["deleted"]


def test_a_crash_inside_a_run_still_deletes_the_temporary_guardrail(world):
    class Crash(BaseException):
        pass

    w = world
    w.runtime.fail = Crash()
    tools = GuardrailToolsService(w.svc)
    from models.guardrail import GuardrailTemplateCreate

    with pytest.raises(Crash):
        tools.evaluate(kind="topics", cases=[TOPIC_CASE], labels=None, saved=None,
                       draft=GuardrailTemplateCreate(**DRAFT_BODY), actor="alice@example.com")
    assert w.bedrock.guardrails == {} and [x["state"] for x in ledger_rows(w)] == ["deleted"]


# ───────────────────────── import: strict audit around the gated write ─────────────────────────


@pytest.fixture
def importable(rich):
    w = rich
    env = w.http.get(f"/guardrails/{w.tid}/versions/1/export", headers=_auth("tok-operator")).json()
    w.body = {"envelope": env, "mode": "create", "name": "fsi-copy"}
    w.h = {**_auth("tok-operator"), "Idempotency-Key": "import-audit-0001"}
    return w


def test_unauditable_import_request_is_withdrawn_and_writes_nothing(importable):
    w = importable
    w.audit.raise_on.add("requested")
    r = w.http.post("/guardrails/import/apply", json=w.body, headers=w.h)
    assert r.status_code == 503 and w.bedrock.writes() == []
    assert all(row["status"] == "cancelled" for row in w.gate.table.rows.values())


def test_import_stops_before_any_write_when_the_started_event_cannot_be_written(importable):
    w = importable
    r = w.http.post("/guardrails/import/apply", json=w.body, headers=w.h)
    iid = r.json()["approval_request_id"]
    assert r.status_code == 202 and w.audit.kinds == ["requested"]
    w.audit.buffer_on.add("started")
    with pytest.raises(commands.DefinitiveFailure) as ei:
        approve_and_dispatch(w, iid)
    assert ei.value.result["code"] == "audit_unavailable" and w.bedrock.writes() == []


def test_import_reports_an_unwritten_terminal_event_as_incomplete_after_the_write(importable):
    w = importable
    r = w.http.post("/guardrails/import/apply", json=w.body, headers=w.h)
    w.audit.raise_on.add("succeeded")
    result = approve_and_dispatch(w, r.json()["approval_request_id"])
    assert result["audit"] == "incomplete" and result["guardrail_id"] in w.bedrock.guardrails
    assert w.audit.kinds == ["requested", "started"]
    ctx = w.audit.context("started")[0]
    assert ctx["source"] == "ck-guardrail-tools" and ctx["is_test"] is False and ctx["op"] == "import_create"


def test_an_ambiguous_import_write_is_unknown_and_audited_as_such(importable):
    w = importable
    r = w.http.post("/guardrails/import/apply", json=w.body, headers=w.h)
    iid = r.json()["approval_request_id"]
    w.bedrock.fail["create_guardrail"] = client_error("ThrottlingException", "CreateGuardrail")
    with pytest.raises(gate_mod.GuardrailCommandUnknown):
        approve_and_dispatch(w, iid)
    assert w.audit.kinds[-1] == "unknown" and w.gate.table.rows[iid]["execution_state"] == "unknown"
    with pytest.raises(commands.CommandError):                 # never run a second time
        commands.dispatch(iid)
    assert len([c for c in w.bedrock.calls if c[0] == "create_guardrail"]) == 1


# ───────────────────────── Automated Reasoning test workflow ─────────────────────────


@pytest.fixture
def ar(world):
    w = world
    from services.guardrail_tools_service import ar_create_tags

    pol = w.bedrock.create_automated_reasoning_policy(name="refunds", tags=ar_create_tags("alice@example.com"))
    build = w.bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=pol["policyArn"], buildWorkflowType="INGEST_CONTENT",
        sourceContent={"workflowContent": {"documents": [{"document": b"x", "documentContentType": "txt", "documentName": "p.txt"}]}})
    w.arn, w.build = pol["policyArn"], build["buildWorkflowId"]
    w.bedrock.calls.clear()
    w.body = {"policy_arn": w.arn, "build_workflow_id": w.build}
    w.h = {**_auth("tok-operator"), "Idempotency-Key": "ar-test-0001"}
    return w


def test_the_ar_test_workflow_is_a_blocked_capability_when_the_sdk_lacks_it(ar):
    w = ar
    w.svc.bedrock_client = WithoutOps(w.bedrock, {"start_automated_reasoning_policy_test_workflow"})
    cap = w.http.get("/guardrails/automated-reasoning/capability?tests=true", headers=_auth("tok-viewer")).json()
    assert cap["data"]["capability"]["state"] == "unsupported" and cap["data"]["capability"]["reason"] == "sdk_without_ar_test_workflow"
    r = w.http.post("/guardrails/automated-reasoning/tests", json=w.body, headers=w.h)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "capability_blocked"
    assert not w.gate.table.rows and w.bedrock.ar_tests_started == []
    # The plain capability (create/build) is unaffected: only the test workflow is blocked.
    plain = w.http.get("/guardrails/automated-reasoning/capability", headers=_auth("tok-viewer")).json()
    assert plain["data"]["capability"]["state"] == "available"


def test_ar_test_is_gated_started_not_completed_and_bound_to_the_build_status(ar):
    w = ar
    r = w.http.post("/guardrails/automated-reasoning/tests", json={**w.body, "test_case_id": "ABCDEF123456"}, headers=w.h)
    assert r.status_code == 202 and w.bedrock.ar_tests_started == []
    assert w.audit.kinds == ["requested"] and w.audit.context("requested")[0]["is_test"] is True
    result = approve_and_dispatch(w, r.json()["approval_request_id"])
    (sent,) = w.bedrock.ar_tests_started
    assert sent["policyArn"] == w.arn and sent["buildWorkflowId"] == w.build and sent["testCaseIds"] == ["ABCDEF123456"]
    assert sent["clientRequestToken"]
    assert result["started"] == "true" and "status" not in result and "completed" not in json.dumps(result).lower()
    assert w.audit.kinds == ["requested", "started", "succeeded"]


def test_ar_test_without_a_case_id_runs_all_cases_and_a_changed_build_voids_the_approval(ar):
    w = ar
    r = w.http.post("/guardrails/automated-reasoning/tests", json=w.body, headers=w.h)
    w.bedrock.ar_builds[w.build]["status"] = "COMPLETED"       # the build moved on after approval was asked
    with pytest.raises(commands.RevisionMismatch):
        approve_and_dispatch(w, r.json()["approval_request_id"])
    assert w.bedrock.ar_tests_started == []
    h2 = {**w.h, "Idempotency-Key": "ar-test-0002"}
    r = w.http.post("/guardrails/automated-reasoning/tests", json=w.body, headers=h2)
    approve_and_dispatch(w, r.json()["approval_request_id"])
    assert "testCaseIds" not in w.bedrock.ar_tests_started[0]


def test_ar_test_results_are_what_aws_reports_and_nothing_more(ar):
    w = ar
    url = "/guardrails/automated-reasoning/tests"
    q = {"policy_arn": w.arn, "build_workflow_id": w.build}
    none = w.http.get(url, params=q, headers=_auth("tok-viewer")).json()
    assert none["state"] == "empty" and none["data"]["results"] == []   # AWS reported no results; not "passed"
    tc = {"testCaseId": "ABCDEF123456", "guardContent": "SECRET GUARD TEXT", "expectedAggregatedFindingsResult": "VALID",
          "createdAt": "2026-12-01T00:00:00Z", "updatedAt": "2026-12-01T00:00:00Z"}
    import datetime as dt

    now = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    w.bedrock.ar_test_results[w.build] = [
        {"testCase": {**tc, "createdAt": now, "updatedAt": now}, "policyArn": w.arn, "testRunStatus": "IN_PROGRESS", "updatedAt": now},
        {"testCase": {**tc, "testCaseId": "ZZZZZZ123456", "createdAt": now, "updatedAt": now}, "policyArn": w.arn,
         "testRunStatus": "COMPLETED", "testRunResult": "FAILED", "aggregatedTestFindingsResult": "INVALID", "updatedAt": now},
    ]
    got = w.http.get(url, params=q, headers=_auth("tok-viewer"))
    body = got.json()
    assert body["state"] == "live" and body["data"]["by_status"] == {"IN_PROGRESS": 1, "COMPLETED": 1}
    assert {r["test_case_id"]: r["run_status"] for r in body["data"]["results"]} == {"ABCDEF123456": "IN_PROGRESS", "ZZZZZZ123456": "COMPLETED"}
    assert "SECRET GUARD TEXT" not in got.text and ACCOUNT not in got.text
    w.bedrock.fail["list_automated_reasoning_policy_test_results"] = client_error("ThrottlingException", "x")
    assert w.http.get(url, params=q, headers=_auth("tok-viewer")).json()["state"] == "unavailable"


def test_ar_test_inputs_are_validated_before_any_intent(ar):
    w = ar
    h = w.h
    assert w.http.post("/guardrails/automated-reasoning/tests", json={**w.body, "policy_arn": "nope"}, headers=h).status_code == 400
    assert w.http.post("/guardrails/automated-reasoning/tests", json={**w.body, "test_case_id": "lower"}, headers=h).status_code == 400
    gone = {**w.body, "build_workflow_id": "11111111-1111-4111-8111-111111111111"}
    assert w.http.post("/guardrails/automated-reasoning/tests", json=gone, headers=h).status_code == 404
    assert w.http.post("/guardrails/automated-reasoning/tests", json=w.body, headers=_auth("tok-viewer")).status_code == 403
    assert not w.gate.table.rows and w.bedrock.ar_tests_started == []


# ───────────────────────── Automated Reasoning: server-derived tags and ownership ─────────────────────────

USED_BEDROCK_CALLS = {
    "list_automated_reasoning_policies", "create_automated_reasoning_policy", "get_automated_reasoning_policy",
    "list_tags_for_resource", "start_automated_reasoning_policy_build_workflow",
    "get_automated_reasoning_policy_build_workflow", "start_automated_reasoning_policy_test_workflow",
    "list_automated_reasoning_policy_test_results",
}


def test_ar_create_stamps_server_derived_tags_that_the_request_cannot_change(world):
    w = world
    body = {"name": "refunds", "tags": [{"key": "managed-by", "value": "someone-else"}], "kmsKeyId": "x"}
    r = w.http.post("/guardrails/automated-reasoning/policies", json=body,
                    headers={**_auth("tok-operator"), "Idempotency-Key": "ar-tags-0001"})
    assert r.status_code == 202
    approve_and_dispatch(w, r.json()["approval_request_id"])
    (sent,) = [c[1] for c in w.bedrock.calls if c[0] == "create_automated_reasoning_policy"]
    assert {t["key"]: t["value"] for t in sent["tags"]} == {
        "managed-by": "control-plane", "ck:owner": "secure-guardrails",
        "ck:purpose": "automated-reasoning-authoring", "ck:requested-by": "operator@example.com"}
    assert "kmsKeyId" not in sent
    (arn,) = w.bedrock.ar_tags
    assert w.bedrock.ar_tags[arn] == sent["tags"]


def test_requested_by_tag_is_made_a_legal_tag_value():
    from services.guardrail_tools_service import ar_create_tags

    tags = {t["key"]: t["value"] for t in ar_create_tags("alice@example.com (dev-auth, unverified)")}
    import re

    assert re.fullmatch(r"[a-zA-Z0-9\s._:/=+@-]*", tags["ck:requested-by"]) and len(tags["ck:requested-by"]) <= 256


def _foreign(w, **kw):
    """A policy that exists in AWS but was NOT created by the control plane."""
    pol = w.bedrock.create_automated_reasoning_policy(name="someone-elses", tags=kw.get("tags", []))
    return pol["policyArn"]


@pytest.mark.parametrize("route_path,body_of", [
    ("/guardrails/automated-reasoning/builds", lambda arn, b: {"policy_arn": arn, "document_text": "x", "document_name": "p.txt"}),
    ("/guardrails/automated-reasoning/tests", lambda arn, b: {"policy_arn": arn, "build_workflow_id": b}),
])
@pytest.mark.parametrize("why", ["untagged", "wrong_value", "other_account", "other_region", "missing", "unverifiable"])
def test_ar_build_and_test_refuse_a_policy_the_control_plane_did_not_create(ar, route_path, body_of, why):
    w = ar
    if why == "untagged":
        arn, code, status = _foreign(w), "policy_not_managed", 403
    elif why == "wrong_value":
        arn, code, status = _foreign(w, tags=[{"key": "managed-by", "value": "terraform"}, {"key": "ck:owner", "value": "secure-guardrails"},
                                              {"key": "ck:purpose", "value": "automated-reasoning-authoring"}]), "policy_not_managed", 403
    elif why == "other_account":
        arn, code, status = w.arn.replace(ACCOUNT, "999999999999"), "policy_scope_mismatch", 403
    elif why == "other_region":
        arn, code, status = w.arn.replace(REGION, "eu-west-1"), "policy_scope_mismatch", 403
    elif why == "missing":
        arn, code, status = w.arn[:-12] + "zzzzzzzzzzzz", "policy_not_found", 404
    else:
        arn, code, status = w.arn, "policy_unverifiable", 503
        w.bedrock.fail["list_tags_for_resource"] = client_error("AccessDeniedException", "ListTagsForResource")
    r = w.http.post(route_path, json=body_of(arn, w.build), headers=w.h)
    assert r.status_code == status and r.json()["detail"]["code"] == code, r.text
    assert not w.gate.table.rows and w.audit.events == []
    assert w.bedrock.ar_tests_started == [] and not [c for c in w.bedrock.calls if "start_" in c[0]]


def test_ownership_is_checked_again_before_the_write_and_a_refusal_is_a_definite_no_write(ar):
    w = ar
    r = w.http.post("/guardrails/automated-reasoning/tests", json=w.body, headers=w.h)
    assert r.status_code == 202
    w.bedrock.ar_tags[w.arn] = []                      # the tags were removed after the approval was requested
    with pytest.raises(commands.DefinitiveFailure) as ei:
        approve_and_dispatch(w, r.json()["approval_request_id"])
    assert ei.value.result["code"] == "policy_not_managed"
    assert w.bedrock.ar_tests_started == [] and w.audit.kinds == ["requested", "started", "failed"]
    # Same for a build.
    w.bedrock.ar_tags[w.arn] = ar_tags_of(w)
    h2 = {**w.h, "Idempotency-Key": "ar-build-own-0001"}
    b = {"policy_arn": w.arn, "document_text": "rules", "document_name": "p.txt"}
    r = w.http.post("/guardrails/automated-reasoning/builds", json=b, headers=h2)
    assert r.status_code == 202
    w.bedrock.ar_tags[w.arn] = []
    commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), r.json()["approval_request_id"], "approved")
    with pytest.raises(commands.DefinitiveFailure) as ei:
        commands.dispatch(r.json()["approval_request_id"], transient={"document_text": "rules"})
    assert ei.value.result["code"] == "policy_not_managed"
    assert not [c for c in w.bedrock.calls if c[0] == "start_automated_reasoning_policy_build_workflow"][1:]


def ar_tags_of(w):
    from services.guardrail_tools_service import ar_create_tags

    return ar_create_tags("alice@example.com")


def test_ownership_check_operations_missing_from_the_sdk_block_the_capability(ar):
    w = ar
    w.svc.bedrock_client = WithoutOps(w.bedrock, {"list_tags_for_resource"})
    b = {"policy_arn": w.arn, "document_text": "x", "document_name": "p.txt"}
    r = w.http.post("/guardrails/automated-reasoning/builds", json=b, headers=w.h)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "capability_blocked"
    cap = w.http.get("/guardrails/automated-reasoning/capability?ownership=true", headers=_auth("tok-viewer")).json()
    assert cap["data"]["capability"]["reason"] == "sdk_without_ar_ownership_check"
    # Creating (which sends tags on the call itself) does not depend on the read operations.
    plain = w.http.get("/guardrails/automated-reasoning/capability", headers=_auth("tok-viewer")).json()
    assert plain["data"]["capability"]["state"] == "available"


def test_the_exact_bedrock_calls_in_use_are_the_documented_set(ar):
    """The IAM contract: nothing outside this set is called, and in particular no test-case
    authoring (CreateAutomatedReasoningPolicyTestCase and friends) is used."""
    w = ar
    w.bedrock.calls.clear()
    w.http.get("/guardrails/automated-reasoning/capability?tests=true", headers=_auth("tok-viewer"))
    r = w.http.post("/guardrails/automated-reasoning/policies", json={"name": "more"}, headers={**w.h, "Idempotency-Key": "ar-set-0001"})
    approve_and_dispatch(w, r.json()["approval_request_id"])
    b = {"policy_arn": w.arn, "document_text": "rules", "document_name": "p.txt"}
    r = w.http.post("/guardrails/automated-reasoning/builds", json=b, headers={**w.h, "Idempotency-Key": "ar-set-0002"})
    commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), r.json()["approval_request_id"], "approved")
    w.http.post("/guardrails/automated-reasoning/builds", json=b, headers={**w.h, "Idempotency-Key": "ar-set-0002"})
    r = w.http.post("/guardrails/automated-reasoning/tests", json=w.body, headers={**w.h, "Idempotency-Key": "ar-set-0003"})
    approve_and_dispatch(w, r.json()["approval_request_id"])
    w.http.get("/guardrails/automated-reasoning/tests", params={"policy_arn": w.arn, "build_workflow_id": w.build}, headers=_auth("tok-viewer"))
    used = {c[0] for c in w.bedrock.calls}
    assert used <= USED_BEDROCK_CALLS, used - USED_BEDROCK_CALLS
    assert {"create_automated_reasoning_policy", "start_automated_reasoning_policy_build_workflow",
            "start_automated_reasoning_policy_test_workflow", "list_tags_for_resource"} <= used
    assert not [u for u in used if "test_case" in u]
