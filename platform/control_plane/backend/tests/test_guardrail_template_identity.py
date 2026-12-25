"""A guardrail template ID and a Bedrock guardrail ID are different things, and DRAFT is not a
version that can be checked. Offline: Bedrock, the table and the approval store are fakes."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_guardrail_fakes import client_error
from secure_guardrail_world import ACCOUNT, REGION, RICH, TOKENS, _auth, build_world, track

from api.routes import approval_requests, govern_audit, guardrails as route, secure_validation as sv
from core import rbac
from secure import commands, guardrails as sg
from services.govern_guardrail_check_service import GovernGuardrailCheckService
from services.guardrail_service import GuardrailService

BEDROCK_ID = "ab12cd34ef56"
OTHER_ID = "zz99yy88xx77"


class Runtime:
    def __init__(self):
        self.calls = []

    def apply_guardrail(self, **kw):
        self.calls.append(kw)
        return {"action": "NONE", "assessments": [], "outputs": []}


@pytest.fixture
def world(monkeypatch):
    """One tracked template whose guardrail has only a DRAFT."""
    w = build_world(monkeypatch)
    w.bedrock.seed(RICH, gid=BEDROCK_ID)
    w.template = track(w, gid=BEDROCK_ID, name="Payments guard")
    w.apply = Runtime()
    check = GovernGuardrailCheckService.__new__(GovernGuardrailCheckService)
    check.audit, check.guardrails, check.runtime = w.audit, w.svc, w.apply
    monkeypatch.setattr(govern_audit, "get_check_service", lambda: check)
    monkeypatch.setattr(sg, "service_provider", lambda: w.svc)
    monkeypatch.setattr(sv, "_runtime_client", lambda region: w.apply)
    monkeypatch.setattr(approval_requests, "_invalidate_model_spine", lambda *a, **k: None)
    monkeypatch.setitem(TOKENS, "tok-other", {"sub": "o-2", "email": "other@example.com", "cognito:groups": ["operator"]})

    app = FastAPI()
    for r in (route.router, sv.router, govern_audit.router, approval_requests.router):
        app.include_router(r)
    w.http = TestClient(app)
    return w


def check(w, template_id, tok="tok-operator", **body):
    return w.http.post("/govern/audit/check-guardrail", headers=_auth(tok), json={"template_id": template_id, "text": "hello", **body})


def publish(w, key="publish-key-01", tok="tok-operator", template_id=None):
    return w.http.post(f"/guardrails/{template_id or w.template.template_id}/publish",
                       headers={**_auth(tok), "Idempotency-Key": key})


def approve(w, r):
    """The button in the Approval Queue. Unlike `vote`, this also runs the approved publish."""
    return w.http.post(f"/approval-requests/{r.json()['approval_request_id']}/approve", json={}, headers=_auth("tok-admin"))


def vote(intent_id, outcome="approved"):
    """The decision alone, as when the run after it could not start."""
    commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), intent_id, outcome)


# ------------------------------------------------------------------------- which ID is it


def test_a_bedrock_id_is_named_as_one_and_the_template_is_pointed_out_not_used(world):
    r = check(world, BEDROCK_ID)
    d = r.json()["detail"]
    assert (r.status_code, d["code"]) == (404, "bedrock_id_not_template_id")
    assert world.template.template_id in d["message"] and "Payments guard" in d["message"]
    assert "publish" not in d["message"].lower()
    assert d["templates"] == [{"template_id": world.template.template_id, "name": "Payments guard"}]
    assert world.apply.calls == []


def test_an_arn_is_recognised_without_echoing_the_account(world):
    d = check(world, f"arn:aws:bedrock:{REGION}:{ACCOUNT}:guardrail/{BEDROCK_ID}").json()["detail"]
    assert d["code"] == "bedrock_id_not_template_id" and ACCOUNT not in d["message"]


@pytest.mark.parametrize("given,hint", [(OTHER_ID, True), ("30000000-0000-4000-8000-000000000000", False)])
def test_an_unknown_id_is_not_found_never_unpublished(world, given, hint):
    r = check(world, given)
    d = r.json()["detail"]
    assert (r.status_code, d["code"]) == (404, "template_not_found")
    assert ("looks like a Bedrock guardrail ID" in d["message"]) is hint
    assert "publish" not in d["message"].lower()


def test_an_untracked_aws_guardrail_is_not_turned_into_a_template(world):
    world.bedrock.seed(RICH, gid=OTHER_ID, versions=["1"])
    calls, puts = len(world.bedrock.calls), world.table.puts
    assert check(world, OTHER_ID, version="1").status_code == 404
    assert len(world.bedrock.calls) == calls and world.table.puts == puts and world.apply.calls == []


def test_a_deleted_template_is_not_suggested(world):
    gone = world.template.model_copy(update={"status": "deleted"})
    world.table.put_item(Item=world.svc._to_item(gone))
    assert check(world, BEDROCK_ID).json()["detail"]["code"] == "template_not_found"


@pytest.mark.parametrize("call", [
    lambda w, i: w.http.get(f"/guardrails/{i}", headers=_auth("tok-viewer")),
    lambda w, i: w.http.get(f"/guardrails/{i}/versions", headers=_auth("tok-viewer")),
    lambda w, i: publish(w, template_id=i),
    lambda w, i: w.http.post("/secure/guardrails/evaluate", headers=_auth("tok-operator"),
                             json={"template_id": i, "version": "1", "text": "x"}),
])
def test_every_route_that_takes_a_template_id_says_the_same(world, call):
    r = call(world, BEDROCK_ID)
    assert r.status_code == 404 and r.json()["detail"]["code"] == "bedrock_id_not_template_id"
    assert world.gate.table.rows == {} and world.bedrock.writes() == []


def test_a_failed_search_for_the_template_is_still_not_found(world, monkeypatch):
    def denied(**_kw):
        raise client_error("AccessDeniedException", "Scan")
    monkeypatch.setattr(world.svc.table, "scan", denied)
    assert check(world, BEDROCK_ID).json()["detail"]["code"] == "template_not_found"


def test_an_unreadable_store_is_neither(world, monkeypatch):
    def absent(**_kw):
        raise client_error("ResourceNotFoundException", "GetItem")
    monkeypatch.setattr(world.svc.table, "get_item", absent)
    r = check(world, BEDROCK_ID)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "template_store_unreadable"


# ----------------------------------------------------------------------------- DRAFT only


def test_a_draft_only_template_exists_and_needs_a_published_version(world):
    r = check(world, world.template.template_id)
    d = r.json()["detail"]
    assert (r.status_code, d["code"]) == (409, "numeric_version_required")
    assert "exists" in d["message"] and "only DRAFT" in d["message"] and "Publish a version" in d["message"]
    assert (d["template_id"], d["guardrail_id"]) == (world.template.template_id, BEDROCK_ID)
    assert world.apply.calls == [] and world.bedrock.writes() == []


def test_a_template_never_created_in_bedrock_says_so(world):
    t = track(world, gid=None, name="Not created")
    r = check(world, t.template_id)
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "no_bedrock_guardrail")


@pytest.mark.parametrize("version", ["DRAFT", "latest", "0", "01", ""])
def test_a_check_accepts_only_a_number(world, version):
    assert check(world, world.template.template_id, version=version).status_code == 422
    assert world.apply.calls == []


def test_a_chosen_version_is_pinned_and_must_be_ready_in_aws(world):
    tid = world.template.template_id
    r = check(world, tid, version="1")
    assert (r.status_code, r.json()["detail"]["code"]) == (404, "version_not_found")
    world.bedrock.seed(RICH, gid=BEDROCK_ID, versions=["1", "2"])
    world.bedrock.guardrails[BEDROCK_ID]["2"]["status"] = "CREATING"
    r = check(world, tid, version="2")
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "version_not_ready")
    assert world.apply.calls == []
    r = check(world, tid, version="1")
    assert r.status_code == 200 and r.json()["guardrail_version"] == "1"
    assert [c["guardrailVersion"] for c in world.apply.calls] == ["1"]
    assert world.svc.get_template(tid).guardrail_version == "DRAFT"  # choosing one does not rewrite the row


# -------------------------------------------------------------------- publish, end to end


def test_draft_to_published_to_checked(world):
    tid = world.template.template_id
    r = publish(world)
    assert r.status_code == 202 and r.json()["status"] == "pending"
    assert publish(world).json()["approval_request_id"] == r.json()["approval_request_id"]  # still the one request
    assert world.bedrock.writes() == [] and check(world, tid).status_code == 409
    vote(r.json()["approval_request_id"])
    assert world.bedrock.writes() == []  # only the decision was recorded: the requester's next call runs it
    done = publish(world)
    assert done.status_code == 200 and done.json()["result"]["guardrail_version"] == "1"
    versions = world.http.get(f"/guardrails/{tid}/versions", headers=_auth("tok-viewer")).json()["data"]["versions"]
    assert [v["version"] for v in versions] == ["DRAFT", "1"]
    assert check(world, tid).json()["guardrail_version"] == "1"
    assert_replayed(world, publish(world), done.json()["approval_request_id"])  # that answer was lost: ask again


def assert_replayed(w, r, request_id):
    """The stored result, with one version and one request however often it is asked."""
    assert r.status_code == 200, r.text
    assert (r.json()["approval_request_id"], r.json()["replayed"]) == (request_id, True)
    assert r.json()["result"]["guardrail_version"] == "1"
    assert [c[0] for c in w.bedrock.writes()] == ["create_guardrail_version"]
    assert list(w.gate.table.rows) == [request_id]


def test_approving_in_the_queue_publishes_and_the_requester_gets_that_version(world):
    asked = publish(world)
    approved = approve(world, asked)
    assert approved.status_code == 200 and approved.json()["execution_state"] == "succeeded"
    assert [c[0] for c in world.bedrock.writes()] == ["create_guardrail_version"]
    for _ in range(2):
        assert_replayed(world, publish(world), asked.json()["approval_request_id"])
    world.bedrock.guardrails[BEDROCK_ID]["DRAFT"]["description"] = "edited later"
    assert_replayed(world, publish(world), asked.json()["approval_request_id"])


def test_an_unknown_outcome_in_the_queue_stays_unknown_until_it_is_reconciled(world):
    asked = publish(world)
    rid = asked.json()["approval_request_id"]
    world.bedrock.fail["create_guardrail_version"] = client_error("InternalServerException", "CreateGuardrailVersion")
    assert approve(world, asked).status_code == 502
    del world.bedrock.fail["create_guardrail_version"]
    world.bedrock.guardrails[BEDROCK_ID]["DRAFT"]["description"] = "edited later"
    for _ in range(2):
        r = publish(world)
        d = r.json()["detail"]
        assert (r.status_code, d["code"], d["status"], d["execution_state"], d["approval_request_id"]) == (
            409, "intent_not_executable", "approved", "unknown", rid)
    commands.reconcile_execution(commands.Actor("admin@example.com", rbac.Role.ADMIN), rid, "failed", detail="not in AWS")
    assert publish(world).json()["detail"]["execution_state"] == "failed"
    assert len(world.bedrock.writes()) == 1 and list(world.gate.table.rows) == [rid]


def test_a_publish_that_is_still_running_is_reported_and_not_started_again(world):
    rid = publish(world).json()["approval_request_id"]
    vote(rid)
    world.gate.table.rows[rid]["execution_state"] = "claimed"
    world.bedrock.guardrails[BEDROCK_ID]["DRAFT"]["description"] = "the run is changing it"
    d = publish(world).json()["detail"]
    assert (d["code"], d["execution_state"]) == ("intent_not_executable", "claimed")
    assert world.bedrock.writes() == []


def test_an_approval_that_runs_during_the_call_is_replayed(world, monkeypatch):
    asked = publish(world)
    real, ran = sg.legacy_revision, []

    def approved_meanwhile(payload):
        if not ran:
            ran.append(1)
            assert approve(world, asked).status_code == 200
        return real(payload)
    monkeypatch.setattr(sg, "legacy_revision", approved_meanwhile)
    assert_replayed(world, publish(world), asked.json()["approval_request_id"])


def test_another_caller_with_the_same_key_gets_a_request_of_their_own(world):
    asked = publish(world)
    approve(world, asked)
    r = publish(world, tok="tok-other")
    assert r.status_code == 202 and r.json()["approval_request_id"] != asked.json()["approval_request_id"]
    assert "result" not in r.json() and len(world.bedrock.writes()) == 1


def test_another_template_with_the_same_key_gets_a_request_of_its_own(world):
    asked = publish(world)
    approve(world, asked)
    world.bedrock.seed(RICH, gid=OTHER_ID)
    other = track(world, gid=OTHER_ID, name="Second guard")
    r = publish(world, template_id=other.template_id)
    assert r.status_code == 202 and r.json()["approval_request_id"] != asked.json()["approval_request_id"]


def test_a_key_used_for_an_update_never_answers_for_a_publish(world):
    """Same caller, action, template and key, so the same stored request, but another payload."""
    asked = world.http.put(f"/guardrails/{world.template.template_id}", json={"description": "new text"},
                           headers={**_auth("tok-operator"), "Idempotency-Key": "publish-key-01"})
    assert asked.status_code == 202, asked.text
    approve(world, asked)
    assert commands.get_intent(asked.json()["approval_request_id"]).execution_state == "unknown"  # it ran
    writes = len(world.bedrock.writes())
    r = publish(world)
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "idempotency_conflict")
    assert r.json()["detail"]["intent_id"] == asked.json()["approval_request_id"]
    assert len(world.bedrock.writes()) == writes


def test_an_approval_that_claims_the_run_during_the_call_is_replayed(world, monkeypatch):
    """Approved but not run when read, taken by the other caller before this one can claim it."""
    rid = publish(world).json()["approval_request_id"]
    vote(rid)
    real = commands.dispatch

    def taken(intent_id, **kw):
        real(intent_id, **kw)
        return real(intent_id, **kw)
    monkeypatch.setattr(commands, "dispatch", taken)
    assert_replayed(world, publish(world), rid)


@pytest.mark.parametrize("field,value", [
    ("requested_by", "other@example.com"), ("command_action", "guardrail:delete"), ("resource_id", "another-template")])
def test_a_stored_row_that_is_not_this_callers_publish_is_not_replayed(world, field, value):
    asked = publish(world)
    approve(world, asked)
    world.gate.table.rows[asked.json()["approval_request_id"]][field] = value
    r = publish(world)
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "idempotency_conflict")


def test_a_pending_request_for_an_older_draft_is_refused_and_its_approval_publishes_nothing(world):
    asked = publish(world)
    world.bedrock.guardrails[BEDROCK_ID]["DRAFT"]["description"] = "edited in the AWS console"
    assert publish(world).json()["detail"]["code"] == "idempotency_conflict"
    assert approve(world, asked).status_code == 502
    r = publish(world)
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "idempotency_conflict")
    assert world.bedrock.writes() == []


def test_a_denied_publish_says_denied_and_publishes_nothing(world):
    vote(publish(world).json()["approval_request_id"], "denied")
    r = publish(world)
    d = r.json()["detail"]
    assert (r.status_code, d["code"], d["status"], d["execution_state"]) == (409, "intent_not_executable", "denied", "none")
    assert world.bedrock.writes() == [] and check(world, world.template.template_id).status_code == 409


def test_a_draft_edited_while_waiting_is_not_published(world):
    vote(publish(world).json()["approval_request_id"])
    world.bedrock.guardrails[BEDROCK_ID]["DRAFT"]["description"] = "edited in the AWS console"
    r = publish(world)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "idempotency_conflict"
    assert world.bedrock.writes() == []


def test_a_publish_with_an_unknown_outcome_is_never_repeated(world):
    vote(publish(world).json()["approval_request_id"])
    world.bedrock.fail["create_guardrail_version"] = client_error("InternalServerException", "CreateGuardrailVersion")
    r = publish(world)
    assert r.status_code == 502 and r.json()["detail"]["code"] == "command_outcome_unknown"
    del world.bedrock.fail["create_guardrail_version"]
    d = publish(world).json()["detail"]
    assert (d["code"], d["execution_state"]) == ("intent_not_executable", "unknown")
    assert len(world.bedrock.writes()) == 1


def test_a_viewer_can_neither_check_nor_publish(world):
    assert check(world, world.template.template_id, tok="tok-viewer").status_code == 403
    assert publish(world, tok="tok-viewer").status_code == 403
    assert world.gate.table.rows == {}


def test_the_service_never_calls_aws_to_explain_an_id(world):
    assert isinstance(world.svc, GuardrailService)
    before = len(world.bedrock.calls)
    world.svc.explain_missing_template(BEDROCK_ID)
    world.svc.explain_missing_template(OTHER_ID)
    assert len(world.bedrock.calls) == before
