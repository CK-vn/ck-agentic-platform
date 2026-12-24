"""Secure independent review F2 + F6: the real audit wrappers and read-only Guardrail GETs.

F2. Every audit call below goes through the PRODUCTION wrapper (`secure.audit.record`,
`secure.guardrail_audit.record`, the gateway key wrapper) into a REAL `GovernAuditService`.
Only its DynamoDB table is replaced (`DdbTable`): nothing stands in for the wrapper, so a
signature mismatch would be a TypeError here, and "audit store down" is a real failed
`put_item` that the service buffers and `append_strict` refuses.

F6. Every Guardrail GET runs on the real route service (`api.routes.guardrails.get_service`)
over a fake DynamoDB table and a fake Bedrock that holds one guardrail the table does not
track. A GET must not discover it: zero table writes and zero Bedrock writes. Discovery stays
the explicit, authenticated and audited POST.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from secure_gate_fakes import DdbTable
from secure_guardrail_fakes import FakeBedrock, FakeRuntime, FakeSts, FakeTable
from secure_guardrail_world import RICH
from services.govern_audit_service import GovernAuditService

from core import aws_clients


@pytest.fixture
def ddb(monkeypatch):
    from secure import audit

    table = DdbTable()
    svc = GovernAuditService.__new__(GovernAuditService)  # real service, only storage replaced
    svc.table_name, svc.region, svc.table = "audit", "us-east-1", table
    monkeypatch.setattr(GovernAuditService, "_table_ok", None)
    monkeypatch.setattr(GovernAuditService, "_table_failed_at", None)
    monkeypatch.setattr(audit, "service_provider", lambda: svc)
    return table


# ============================================================================ F2: wrapper contract


def test_registry_wrapper_takes_is_test_and_defaults_to_production(ddb):
    from secure import audit

    audit.record(audit.REQUESTED, actor="a@example.com", intent_id="i-1", action="integration:verify", target="int-1")
    audit.record(audit.REQUESTED, actor="a@example.com", intent_id="i-2", action="integration:verify", target="int-1", is_test=True)
    assert [c["is_test"] for c in ddb.contexts()] == [False, True]
    with pytest.raises(TypeError):
        audit.record(audit.REQUESTED, actor="a", intent_id="i-3", action="x:verify", target="t", is_test="yes")


WRAPPERS = {
    "secure.audit": "ck-integration-registry",
    "secure.guardrail_audit": "ck-guardrail-tools",
    "gateway_key": "ck-llm-gateway",
    "secure.policy_gate": "ck-approval-policy",
}
#: Wrappers whose callers choose the traffic class. The others record production changes only.
TAKES_IS_TEST = ("secure.audit", "secure.guardrail_audit")


def _record(wrapper, **kw):
    """Call the production wrapper exactly as given: no argument is added or dropped."""
    import importlib

    if wrapper == "gateway_key":
        from api.routes import llm_gateway

        return llm_gateway._key_audit(llm_gateway.KEY_REQUESTED, **kw)
    mod = importlib.import_module(wrapper)
    return mod.record(mod.REQUESTED, **kw)


CALL = dict(actor="a@example.com", intent_id="i-1", action="guardrail:update", target="t-1")


@pytest.mark.parametrize("wrapper,source", list(WRAPPERS.items()))
def test_details_cannot_override_the_immutable_context(ddb, wrapper, source):
    forged = {"source": "forged", "intent_id": "forged", "command": "forged", "target": "forged", "is_test": "forged", "n": 1}
    _record(wrapper, details=forged, **CALL)
    (ctx,) = ddb.contexts()
    assert (ctx["source"], ctx["intent_id"], ctx["command"], ctx["target"]) == (source, "i-1", "guardrail:update", "t-1")
    assert ctx["is_test"] is False
    assert ctx["n"] == 1  # other details are kept


@pytest.mark.parametrize("value", ["false", "true", "", 0, 1, None])
@pytest.mark.parametrize("wrapper", list(WRAPPERS))
def test_no_wrapper_records_a_non_bool_is_test(ddb, wrapper, value):
    """Refused, never coerced: `bool("false")` is True and would file production as test."""
    with pytest.raises(TypeError):
        _record(wrapper, details={}, is_test=value, **CALL)
    assert ddb.items == []


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("wrapper", TAKES_IS_TEST)
def test_a_real_bool_is_stored_unchanged(ddb, wrapper, value):
    _record(wrapper, details={}, is_test=value, **CALL)
    (ctx,) = ddb.contexts()
    assert ctx["is_test"] is value


# ---------------------------------------------------------------------------- T07 evaluation


class Runtime:
    def __init__(self):
        self.calls = []

    def apply_guardrail(self, **kw):
        self.calls.append(kw)
        return {"action": "NONE", "assessments": [], "outputs": []}


def _evaluate(is_test, runtime):
    from secure import guardrails as sg

    actor = type("A", (), {"principal": "operator@example.com"})()
    return sg.evaluate_guardrail(actor, None, "gr1abc", "3", "INPUT", "hello", is_test, runtime=runtime,
                                 now=lambda: datetime(2026, 12, 24, tzinfo=timezone.utc))


def test_t07_evaluation_records_test_and_production_durably(ddb):
    rt = Runtime()
    _evaluate(True, rt)
    _evaluate(False, rt)
    assert [c["is_test"] for c in ddb.contexts("requested")] == [True, False]
    assert len(rt.calls) == 2


def test_t07_audit_store_down_blocks_before_bedrock(ddb):
    from secure import guardrails as sg

    ddb.down = True
    rt = Runtime()
    with pytest.raises(sg.GuardrailError) as e:
        _evaluate(True, rt)
    assert (e.value.status, e.value.code) == (503, "audit_unavailable")
    assert rt.calls == []


# ---------------------------------------------------------------------------- T08 gated executor


def _lease():
    from secure import commands

    return commands.ExecutionLease(intent_id="cmd-1", lease_id="l-1", action="guardrail:invoke", target="draft-test:x",
                                   revision="r", requested_by="operator@example.com", payload={}, claimed_at="t")


def test_t08_executor_started_event_is_durable_and_marked_test(ddb):
    from secure import guardrail_gate as gate

    out = gate.run(_lease(), is_test=True, details={"op": "draft_test"}, work=lambda: {"code": "evaluated"})
    assert out["audit"] == "recorded"
    started, succeeded = ddb.contexts("started"), ddb.contexts("succeeded")
    assert started[0]["is_test"] is True and succeeded[0]["is_test"] is True


def test_t08_audit_store_down_is_a_definite_failure_before_any_work(ddb):
    from secure import commands, guardrail_gate as gate

    ddb.down = True
    ran = []
    with pytest.raises(commands.DefinitiveFailure) as e:
        gate.run(_lease(), is_test=True, details={}, work=lambda: ran.append(1) or {})
    assert e.value.result["code"] == "audit_unavailable" and ran == []


# ---------------------------------------------------------------------------- T09 admission + worker


@pytest.fixture
def jobs_world(monkeypatch, ddb):
    """The T09 world (moto for its ops table/S3/SQS), with the real audit service put back."""
    from moto import mock_aws

    from secure import audit
    from secure_jobs_world import REGION, World

    for k, v in (("AWS_ACCESS_KEY_ID", "testing"), ("AWS_SECRET_ACCESS_KEY", "testing"), ("AWS_DEFAULT_REGION", REGION)):
        monkeypatch.setenv(k, v)
    with mock_aws():
        w = World(monkeypatch)  # installs a fake audit service; replace it with the real one
        svc = GovernAuditService.__new__(GovernAuditService)
        svc.table_name, svc.region, svc.table = "audit", "us-east-1", ddb
        monkeypatch.setattr(audit, "service_provider", lambda: svc)
        yield w


def test_t09_admission_and_worker_audit_through_the_real_wrapper(jobs_world, ddb):
    job = jobs_world.submit()
    assert ddb.contexts("requested") and all(c["is_test"] is True for c in ddb.contexts("requested"))
    result = jobs_world.run(job.id)
    assert result.job.state in ("succeeded", "partial")
    assert ddb.contexts("started")[0]["is_test"] is True
    assert ddb.contexts("succeeded") or ddb.contexts("failed")


def test_t09_admission_with_the_audit_store_down_queues_nothing(jobs_world, ddb):
    from secure import jobs

    ds = jobs_world.dataset()
    ddb.down = True
    with pytest.raises(jobs.JobError) as e:
        jobs_world.submit(dataset=ds)
    assert (e.value.status, e.value.code) == (503, "audit_unavailable")
    assert jobs_world.queued_bodies() == []


def test_t09_worker_with_the_audit_store_down_calls_no_provider(jobs_world, ddb):
    job = jobs_world.submit()
    ddb.down = True
    result = jobs_world.run(job.id)
    assert result.job.state == "failed" and result.job.failure_code == "audit_unavailable"
    assert jobs_world.runtime.calls == []


# ============================================================================ F6: read-only Guardrail GETs


TOKENS = {
    "tok-viewer": {"sub": "v-1", "email": "viewer@example.com", "cognito:groups": []},
    "tok-operator": {"sub": "o-1", "email": "operator@example.com", "cognito:groups": ["operator"]},
}


@pytest.fixture
def gr(monkeypatch, ddb):
    """The real route service over fake storage, with sync eligible (last sync long ago)."""
    import api.routes.guardrails as route
    from core import rbac
    from secure import access
    from services.guardrail_service import GuardrailService

    bedrock, table = FakeBedrock(), FakeTable()
    bedrock.seed(RICH, gid="untracked1")  # exists in Bedrock only
    monkeypatch.setattr(aws_clients, "client", lambda name, region=None, **kw: {
        "bedrock": bedrock, "bedrock-runtime": FakeRuntime(), "cloudwatch": _NoMetrics(), "sts": FakeSts()}[name])
    monkeypatch.setattr(aws_clients, "resource", lambda name, region=None, **kw: type("R", (), {"Table": lambda s, n: table})())
    monkeypatch.setattr(aws_clients, "process_cached", lambda key, build: build())
    monkeypatch.setattr(GuardrailService, "_last_sync_time", 0)
    monkeypatch.setattr(rbac, "_decode_jwt", lambda t: TOKENS[t])
    monkeypatch.setattr(access, "_decode_jwt", rbac._decode_jwt)
    monkeypatch.setattr(rbac, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(rbac.settings, "COGNITO_USER_POOL_ID", "pool", raising=False)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.include_router(route.router)
    return type("G", (), dict(bedrock=bedrock, table=table, route=route, http=TestClient(app)))


class _NoMetrics:
    def get_metric_statistics(self, **kw):
        return {"Datapoints": []}

    def get_metric_data(self, **kw):
        return {"MetricDataResults": []}


def _get_paths(route):
    paths = []
    for r in route.router.routes:
        if "GET" in getattr(r, "methods", set()):
            p = r.path.replace("{template_id}", "tpl-missing").replace("{version}", "1").replace("{build_id}", "b1")
            paths.append(p + ("?policy_arn=arn:aws:bedrock:us-east-1:123456789012:automated-reasoning-policy/abcdef000001"
                              "&build_workflow_id=b1&left=1&right=DRAFT" if "{" not in p else ""))
    return paths


def test_service_and_list_default_to_no_sync():
    import inspect

    from services.guardrail_service import GuardrailService

    assert inspect.signature(GuardrailService.__init__).parameters["auto_sync"].default is False
    assert inspect.signature(GuardrailService.list_templates).parameters["auto_sync"].default is False


def test_every_guardrail_get_discovers_and_writes_nothing(gr):
    paths = _get_paths(gr.route)
    assert any(p.split("?")[0] == "/guardrails" for p in paths) and len(paths) >= 10
    codes = {p.split("?")[0]: gr.http.get(p, headers={"Authorization": "Bearer tok-viewer"}).status_code for p in paths}
    assert codes["/guardrails"] == 200  # the list read really ran (with sync eligible before this fix)
    assert gr.table.puts == 0, "a GET wrote a template row"
    assert gr.bedrock.writes() == []
    assert gr.table.items == {}  # the Bedrock-only guardrail was not imported


def test_explicit_discovery_is_operator_only_and_audited_before_bedrock(gr, ddb):
    viewer = gr.http.post("/guardrails/discover", headers={"Authorization": "Bearer tok-viewer"})
    assert viewer.status_code == 403 and gr.table.puts == 0

    ddb.down = True
    down = gr.http.post("/guardrails/discover", headers={"Authorization": "Bearer tok-operator"})
    assert down.status_code == 503 and gr.table.puts == 0
    assert not any(c[0] == "list_guardrails" for c in gr.bedrock.calls)

    ddb.down = False
    GovernAuditService._table_ok, GovernAuditService._table_failed_at = None, None
    ok = gr.http.post("/guardrails/discover", headers={"Authorization": "Bearer tok-operator"})
    assert ok.status_code == 200 and ok.json()["synced"] == 1 and ok.json()["audit"] == "recorded"
    assert gr.table.puts == 1
    req = ddb.contexts("requested")
    assert req[-1]["command"] == "guardrail:discover" and req[-1]["is_test"] is False
    assert json.loads(ddb.items[-2]["data"])["actor"] == "operator@example.com"
