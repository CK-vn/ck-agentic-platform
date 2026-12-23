"""Secure T09 routes: 202 admission, persisted reads as SourceResult, owner-only access, no client authority."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_jobs_world import GUARDRAIL, world  # noqa: F401 - `world` is the fixture

from api.routes import guardrails as gr_route, secure_validation as route
from core import rbac
from secure import access, jobs

TOKENS = {
    "tok-viewer": {"sub": "v-1", "email": "vera@example.com", "cognito:groups": []},
    "tok-alice": {"sub": "o-1", "email": "alice@example.com", "cognito:groups": ["operator"]},
    "tok-bob": {"sub": "o-2", "email": "bob@example.com", "cognito:groups": ["operator"]},
    "tok-admin": {"sub": "a-1", "email": "root@example.com", "cognito:groups": ["admin"]},
}


def hdr(tok, key=None):
    h = {"Authorization": f"Bearer {tok}", "x-test-principal": TOKENS[tok]["email"]}  # the gate fake reads the principal from here
    if key:
        h["Idempotency-Key"] = key
    return h


@pytest.fixture
def api(world, monkeypatch):
    monkeypatch.setattr(rbac, "_decode_jwt", lambda t: TOKENS[t] if t in TOKENS else (_ for _ in ()).throw(ValueError("bad")))
    monkeypatch.setattr(access, "_decode_jwt", rbac._decode_jwt)
    monkeypatch.setattr(rbac, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(rbac.settings, "COGNITO_USER_POOL_ID", "pool", raising=False)
    monkeypatch.setattr(gr_route, "get_service", lambda: SimpleNamespace())
    monkeypatch.setattr(gr_route, "_tracked", lambda svc, tid: SimpleNamespace(guardrail_id=GUARDRAIL))
    app = FastAPI()
    app.include_router(route.router)
    world.http = TestClient(app)
    return world


DECL = {"name": "corpus", "evaluation_kind": "offline_labeled", "label_origin": "human_annotated", "case_kind": "content",
        "cases": [{"id": "c1", "text": "hello there", "expected": "allowed"}, {"id": "c2", "text": "BLOCKME please", "expected": "blocked"}]}


def mk_dataset(api, tok="tok-alice", key="ds-route-0001"):
    r = api.http.post("/secure/datasets", json=DECL, headers=hdr(tok, key))
    assert r.status_code == 201, r.text
    return r.json()


def body(ds, **over):
    return {"template_id": "tpl", "version": "3", "dataset_id": ds["dataset_id"], "dataset_version": ds["dataset_version"],
            "integration_id": None, **over}


def test_post_validation_run_is_202_quick_and_runs_nothing(api):
    ds = mk_dataset(api)
    assert "BLOCKME" not in json.dumps(ds) and "key" not in ds
    api.runtime.script[1] = lambda n: time.sleep(5)
    t = time.monotonic()
    r = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0001"))
    assert time.monotonic() - t < 2.0
    assert r.status_code == 202 and r.json()["state"] == "queued"
    assert r.headers["Location"] == f"/api/v1/secure/validation-runs/{r.json()['id']}"
    assert api.runtime.calls == []


def test_the_client_cannot_choose_the_actor_team_kind_key_or_budget(api):
    ds = mk_dataset(api)
    for extra in ({"team_id": "t-1"}, {"actor": "root@example.com"}, {"kind": "validation:model_judge"}, {"max_cases": 9999}, {"virtual_key": "sk-x"}):
        r = api.http.post("/secure/validation-runs", json=body(ds, **extra), headers=hdr("tok-alice", "run-route-0002"))
        assert r.status_code == 422, extra
    r = api.http.post("/secure/validation-runs", json=body(ds), headers={**hdr("tok-alice"), "x-user-email": "root@example.com"})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "idempotency_key_required"
    r = api.http.post("/secure/validation-runs", json=body(ds), headers={**hdr("tok-alice", "run-route-0003"), "x-user-email": "root@example.com"})
    assert r.json()["requested_by"] == "alice@example.com"  # from the verified token, never the header


def test_a_viewer_cannot_write_and_an_anonymous_caller_cannot_read(api):
    assert api.http.post("/secure/datasets", json=DECL, headers=hdr("tok-viewer", "ds-route-0004")).status_code == 403
    assert api.http.post("/secure/jobs/job-" + "a" * 24 + "/cancel", headers=hdr("tok-viewer")).status_code == 403
    assert api.http.get("/secure/validation-runs").status_code in (401, 403)


def test_replaying_a_run_returns_the_same_job_and_a_changed_request_conflicts(api):
    ds = mk_dataset(api)
    a = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0005"))
    b = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0005"))
    assert a.status_code == b.status_code == 202 and a.json()["id"] == b.json()["id"] and b.json()["replayed"] is True
    c = api.http.post("/secure/validation-runs", json=body(ds, version="DRAFT"), headers=hdr("tok-alice", "run-route-0005"))
    assert c.status_code == 409 and c.json()["detail"]["code"] == "idempotency_conflict"


def test_get_returns_the_persisted_run_as_a_source_result(api):
    ds = mk_dataset(api)
    job = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0006")).json()
    queued = api.http.get(f"/secure/validation-runs/{job['id']}", headers=hdr("tok-alice")).json()
    assert queued["state"] == "live" and queued["data"]["job"]["state"] == "queued" and queued["data"]["cases"] == []
    api.run(job["id"])
    for _ in range(2):  # refresh: identical
        done = api.http.get(f"/secure/validation-runs/{job['id']}", headers=hdr("tok-alice")).json()
        assert done["state"] == "live" and done["data"]["job"]["state"] == "succeeded"
        assert [c["outcome"] for c in done["data"]["cases"]] == ["allowed", "blocked"]
        assert done["data"]["job"]["summary"]["metrics"]["precision"] == 1.0
        assert "hello there" not in json.dumps(done) and "BLOCKME" not in json.dumps(done)
    alone = api.http.get(f"/secure/jobs/{job['id']}", headers=hdr("tok-alice")).json()
    assert alone["data"]["state"] == "succeeded" and "cases" not in alone["data"]
    listing = api.http.get("/secure/validation-runs", headers=hdr("tok-alice")).json()
    assert [j["id"] for j in listing["data"]] == [job["id"]]


def test_a_partial_run_is_a_partial_source_result_not_live(api):
    ds = mk_dataset(api)
    job = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0007")).json()
    api.runtime.script[1] = ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "ApplyGuardrail")
    api.run(job["id"])
    r = api.http.get(f"/secure/validation-runs/{job['id']}", headers=hdr("tok-alice")).json()
    assert r["state"] == "partial" and r["source"]["complete"] is False and r["source"]["reason"] == "run_incomplete"
    assert r["data"]["job"]["state"] == "partial" and r["data"]["job"]["summary"]["metrics"] is None


def test_someone_elses_job_is_a_404_for_every_route(api):
    ds = mk_dataset(api)
    job = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0008")).json()
    for method, path in (("get", f"/secure/validation-runs/{job['id']}"), ("get", f"/secure/jobs/{job['id']}"),
                         ("post", f"/secure/jobs/{job['id']}/cancel"), ("post", f"/secure/jobs/{job['id']}/retry"),
                         ("post", f"/secure/jobs/{job['id']}/reconcile"), ("get", f"/secure/datasets/{ds['dataset_id']}/versions/1")):
        assert getattr(api.http, method)(path, headers=hdr("tok-bob")).status_code == 404, path
        assert getattr(api.http, method)(path, headers=hdr("tok-alice")).status_code != 404, path  # the owner may get a 409, never a 404
    assert api.http.get(f"/secure/jobs/{job['id']}", headers=hdr("tok-admin")).status_code == 200
    r = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-bob", "run-route-0009"))
    assert r.status_code == 404 and r.json()["detail"]["code"] == "dataset_not_found"


def test_cancel_over_http_is_idempotent(api):
    ds = mk_dataset(api)
    job = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0010")).json()
    first = api.http.post(f"/secure/jobs/{job['id']}/cancel", headers=hdr("tok-alice"))
    second = api.http.post(f"/secure/jobs/{job['id']}/cancel", headers=hdr("tok-alice"))
    assert first.status_code == second.status_code == 200 and first.json()["state"] == second.json()["state"] == "cancelled"
    assert api.runtime.calls == []


def test_an_unreadable_store_is_unavailable_with_no_data_never_an_empty_list(api, monkeypatch):
    class Broken:
        def query(self, **kw):
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "Query")

        def get_item(self, **kw):
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetItem")

    api.deps.store._t = Broken()
    for path in ("/secure/validation-runs", "/secure/datasets", "/secure/validation-runs/job-" + "a" * 24, "/secure/jobs/job-" + "a" * 24):
        r = api.http.get(path, headers=hdr("tok-alice")).json()
        assert r["state"] == "unavailable" and r["data"] is None and r["source"]["reason"].startswith("ops_store_"), path


def test_audit_down_makes_the_post_a_503_and_leaves_nothing(api):
    ds = mk_dataset(api)
    api.audit.raise_on = {"requested"}
    r = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0011"))
    assert r.status_code == 503 and r.json()["detail"]["code"] == "audit_unavailable"
    assert api.queued_bodies() == []


# ---------------------------------------------------------------------------------------- approval and gateway mode over HTTP


def test_a_pending_approval_is_a_202_that_says_nothing_was_queued(api):
    api.require_approval()
    ds = mk_dataset(api)
    r = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0020"))
    assert r.status_code == 202 and r.json()["status"] == "pending" and r.json()["approval_request_id"].startswith("cmd-")
    assert "id" not in r.json() and "Nothing has been queued, reserved or sent" in r.json()["message"]
    assert api.queued_bodies() == [] and not [x for x in api.all_rows() if x["pk"].startswith(("JOB#", "BUDGET#"))]
    api.approve(r.json()["approval_request_id"])
    again = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0020"))
    assert again.status_code == 202 and again.json()["state"] == "queued" and again.json()["approval_request_id"] == r.json()["approval_request_id"]
    assert len(api.queued_bodies()) == 1


def test_a_deny_policy_or_unreadable_policy_is_a_gate_error_over_http(api):
    from secure_gate_fakes import policy

    ds = mk_dataset(api)
    api.gate.policies.policies = [policy(policy_id="p", resource_kind="guardrail", action_pattern="invoke", mode="deny")]
    r = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0021"))
    assert r.status_code == 403 and r.json()["detail"]["code"] == "policy_denied"
    api.gate.policies.policies = []
    api.gate.policies.read_ok = False
    r = api.http.post("/secure/validation-runs", json=body(ds), headers=hdr("tok-alice", "run-route-0022"))
    assert r.status_code == 503 and r.json()["detail"]["code"] == "policy_unavailable"
    assert api.queued_bodies() == []


def test_gateway_fields_on_a_standalone_run_are_refused_not_ignored(api):
    ds = mk_dataset(api)
    r = api.http.post("/secure/validation-runs", json=body(ds, model="nova-micro"), headers=hdr("tok-alice", "run-route-0023"))
    assert r.status_code == 400 and r.json()["detail"]["code"] == "gateway_fields_on_standalone_run"


def test_a_gateway_run_over_http_needs_a_staged_reference_and_never_echoes_the_key(api):
    api.issue_key("sk-alice-scoped-0001")
    staged = api.http.post("/secure/gateway-inference-keys", json={"virtual_key": "sk-alice-scoped-0001"}, headers=hdr("tok-alice"))
    assert staged.status_code == 201 and "sk-alice-scoped-0001" not in staged.text and staged.json()["key_reference"].startswith("arn:aws:secretsmanager:")
    gw_decl = {**DECL, "cases": [{"id": "c1", "text": "hello there", "expected": "allowed"}, {"id": "c2", "text": "BLOCKME please", "expected": "blocked"}]}
    ds = api.http.post("/secure/datasets", json=gw_decl, headers=hdr("tok-alice", "ds-route-gw01")).json()
    req = body(ds, mode="gateway_inference", model="nova-micro", key_reference=staged.json()["key_reference"], integration_id=api.binding.id)
    r = api.http.post("/secure/validation-runs", json=req, headers=hdr("tok-alice", "run-route-0024"))
    assert r.status_code == 202, r.text
    assert r.json()["kind"] == "validation:gateway_inference" and "sk-alice-scoped-0001" not in r.text and r.json()["target"]["key_id"]
    api.run(r.json()["id"])
    detail = api.http.get(f"/secure/validation-runs/{r.json()['id']}", headers=hdr("tok-alice")).json()
    assert detail["data"]["job"]["summary"]["path"] == "gateway_inference" and [c["outcome"] for c in detail["data"]["cases"]] == ["forwarded", "blocked"]
    assert "sk-alice-scoped-0001" not in json.dumps(detail)


def test_key_staging_is_operator_only_opt_in_and_extra_fields_are_refused(api):
    import dataclasses

    assert api.http.post("/secure/gateway-inference-keys", json={"virtual_key": "sk-alice-scoped-0001"}, headers=hdr("tok-viewer")).status_code == 403
    assert api.http.post("/secure/gateway-inference-keys", json={"virtual_key": "sk-alice-scoped-0001", "team_id": "t"}, headers=hdr("tok-alice")).status_code == 422
    assert api.http.post("/secure/gateway-inference-keys", json={"virtual_key": "short"}, headers=hdr("tok-alice")).status_code == 422
    api.deps.config = dataclasses.replace(api.cfg, gateway_inference=False)
    r = api.http.post("/secure/gateway-inference-keys", json={"virtual_key": "sk-alice-scoped-0001"}, headers=hdr("tok-alice"))
    assert r.status_code == 409 and r.json()["detail"]["code"] == "gateway_inference_not_enabled"
    assert api.deps.store.query("KEYREF", "") == []  # nothing was staged
