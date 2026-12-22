"""HTTP contract of /secure/integrations: RBAC, read-only GETs, explicit states."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.routes import secure_integrations as route
from core import rbac
from core.rbac import Role
from secure.registry import IntegrationRegistry, NotConfiguredStore, StoreError
from secure_fixtures import ACCOUNT, NOW, FakeStore, make_binding
from test_secure_registry import FakeDeployments, FakeInventory, FakeLangfuse, LF, ecs_match, record

A, B = make_binding("gw-alpha"), make_binding("gw-beta", "us-west-2")


@pytest.fixture
def make_client(monkeypatch):
    """TestClient whose role comes from the x-test-role header; registries are injected."""
    monkeypatch.setattr(rbac, "_extract_role", lambda request: {"viewer": Role.VIEWER, "operator": Role.OPERATOR, "admin": Role.ADMIN}[request.headers["x-test-role"]])

    def build(read_registry, discovery_registry=None):
        app = FastAPI()
        app.include_router(route.router, prefix="/api/v1")
        app.dependency_overrides[route.get_registry] = lambda: read_registry
        built = []

        def factory():
            built.append(1)
            return discovery_registry or read_registry

        app.dependency_overrides[route.get_discovery_registry_factory] = lambda: factory
        client = TestClient(app)
        client.registries_built = built  # type: ignore[attr-defined]
        return client

    return build


def reg(store, **kw):
    return IntegrationRegistry(store, now=lambda: NOW, **kw)


def H(role):
    return {"x-test-role": role}


def test_viewer_lists_sanitised_integrations_in_the_source_result_shape(make_client):
    c = make_client(reg(FakeStore(A, B)))
    r = c.get("/api/v1/secure/integrations", headers=H("viewer"))
    body = r.json()
    assert r.status_code == 200 and body["state"] == "live"
    assert [i["id"] for i in body["data"]] == sorted([A.id, B.id])
    assert set(body) >= {"state", "data", "source"} and body["source"]["system"] == "ck-integration-registry"
    assert A.master_secret_arn not in r.text and ACCOUNT not in r.text and "secretsmanager" not in r.text


def test_get_with_a_failing_store_is_http_200_unavailable_with_null_data_and_writes_nothing(make_client):
    store = FakeStore(fail=StoreError("store_throttled"))
    body = make_client(reg(store)).get("/api/v1/secure/integrations", headers=H("viewer")).json()
    assert body["state"] == "unavailable" and body["data"] is None and body["source"]["reason"] == "store_throttled"
    assert store.puts == []


def test_unconfigured_table_is_not_configured_never_empty(make_client):
    body = make_client(reg(NotConfiguredStore())).get("/api/v1/secure/integrations", headers=H("viewer")).json()
    assert body["state"] == "not_configured" and body["data"] is None


def test_get_of_an_empty_registry_is_empty_and_creates_nothing(make_client):
    store = FakeStore()
    body = make_client(reg(store)).get("/api/v1/secure/integrations", headers=H("viewer")).json()
    assert body["state"] == "empty" and body["data"] == [] and store.puts == []


def test_pagination_parameters_are_bounded_by_the_route(make_client):
    c = make_client(reg(FakeStore(A)))
    assert c.get("/api/v1/secure/integrations?limit=0", headers=H("viewer")).status_code == 422
    assert c.get("/api/v1/secure/integrations?limit=101", headers=H("viewer")).status_code == 422
    assert c.get("/api/v1/secure/integrations?cursor=bad", headers=H("viewer")).json()["source"]["reason"] == "bad_cursor"


def test_only_admin_sees_references_for_one_binding(make_client):
    c = make_client(reg(FakeStore(A)))
    viewer = c.get(f"/api/v1/secure/integrations/{A.id}", headers=H("viewer")).json()
    admin = c.get(f"/api/v1/secure/integrations/{A.id}", headers=H("admin")).json()
    assert "references" not in viewer and A.master_secret_arn not in str(viewer)
    assert admin["references"]["master_secret_arn"] == A.master_secret_arn
    assert "secret_value" not in str(admin) and "sk-" not in str(admin)


def test_unknown_or_malformed_id_is_404_and_store_failure_is_503_with_a_code(make_client):
    c = make_client(reg(FakeStore(A)))
    assert c.get("/api/v1/secure/integrations/sec-0000000000000000", headers=H("viewer")).status_code == 404
    assert c.get("/api/v1/secure/integrations/not-an-id", headers=H("viewer")).status_code == 404
    down = make_client(reg(FakeStore(fail=StoreError("store_access_denied"))))
    r = down.get(f"/api/v1/secure/integrations/{A.id}", headers=H("viewer"))
    assert r.status_code == 503 and r.json()["detail"] == "store_access_denied"


@pytest.mark.parametrize("role", ["viewer", "operator"])
@pytest.mark.parametrize("path", ["/discover", f"/{A.id}/verify", f"/{A.id}/reconcile"])
def test_commands_require_admin_and_do_nothing_otherwise(make_client, role, path):
    store = FakeStore(A)
    c = make_client(reg(store))
    r = c.post(f"/api/v1/secure/integrations{path}", headers=H(role), json={} if path == "/discover" else None)
    assert r.status_code == 403 and store.puts == [] and c.registries_built == []


def test_discover_dry_run_still_works_reads_only_and_never_writes(make_client):
    store = FakeStore()
    discovery = reg(store, deployments=FakeDeployments(record("gw-alpha")), inventory=FakeInventory({"gw-alpha": ecs_match("gw-alpha")}), langfuse=FakeLangfuse(LF))
    c = make_client(reg(FakeStore()), discovery)
    for body in ({}, {"apply": False}):
        r = c.post("/api/v1/secure/integrations/discover", headers=H("admin"), json=body)
        out = r.json()
        assert r.status_code == 200 and out["applied"] is False and out["written"] == []
        assert [x["status"] for x in out["candidates"]] == ["resolved"] and out["candidates"][0]["action"] == "create"
    assert store.puts == [] and len(c.registries_built) == 2


def test_discover_without_inputs_is_503_not_an_empty_success(make_client):
    r = make_client(reg(FakeStore())).post("/api/v1/secure/integrations/discover", headers=H("admin"), json={})
    assert r.status_code == 503 and r.json()["detail"] == "discovery_not_configured"


BLOCKED = [
    ("/discover", {"apply": True}, "secure.integration.discover.apply"),
    (f"/{A.id}/verify", None, "secure.integration.verify"),
    (f"/{A.id}/reconcile", None, "secure.integration.reconcile"),
]


@pytest.mark.parametrize("path,body,action", BLOCKED)
def test_mutations_are_503_approval_gate_not_configured_with_zero_side_effects(make_client, path, body, action):
    """Every dependency that could touch AWS, a vendor or the store is a tripwire."""
    store = FakeStore(A)
    probes = []
    discovery = reg(store, client_factory=lambda b: probes.append(b),
                    deployments=FakeDeployments(record("gw-alpha")), inventory=FakeInventory({"gw-alpha": ecs_match("gw-alpha")}))
    c = make_client(reg(store), discovery)
    r = c.post(f"/api/v1/secure/integrations{path}", headers=H("admin"), json=body)
    assert r.status_code == 503
    assert r.json()["detail"]["code"] == "approval_gate_not_configured" and r.json()["detail"]["action"] == action
    assert store.puts == [] and store.reads == 0 and probes == []
    assert c.registries_built == []  # the discovery registry was never even constructed


@pytest.mark.parametrize("path,body,action", BLOCKED)
def test_blocked_mutations_construct_no_aws_client_through_the_real_dependency(make_client, monkeypatch, path, body, action):
    """No dependency override: the real builder is replaced by a tripwire, and the AWS client
    modules and vendor clients are made to fail loudly if anything reaches for them."""
    from core import aws_clients
    from secure.clients.langfuse import LangfuseClient
    from secure.clients.litellm import LiteLLMClient

    def tripwire(*a, **k):
        raise AssertionError("a blocked command reached AWS or a vendor")

    monkeypatch.setattr(route, "build_discovery_registry", tripwire)
    monkeypatch.setattr(aws_clients, "client", tripwire)
    monkeypatch.setattr(aws_clients, "resource", tripwire)
    monkeypatch.setattr(LiteLLMClient, "capabilities", tripwire)
    monkeypatch.setattr(LangfuseClient, "capabilities", tripwire)
    monkeypatch.setenv(route.TABLE_ENV, "some-table")
    monkeypatch.setattr(rbac, "_extract_role", lambda request: Role.ADMIN)
    app = FastAPI()
    app.include_router(route.router, prefix="/api/v1")
    r = TestClient(app).post(f"/api/v1/secure/integrations{path}", json=body)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "approval_gate_not_configured"


def test_there_is_no_client_or_environment_bypass(make_client, monkeypatch):
    for name in ("SECURE_INTEGRATION_COMMANDS_ENABLED", "SECURE_APPROVAL_GATE_DISABLED", "APPROVAL_BYPASS"):
        monkeypatch.setenv(name, "true")
    store = FakeStore(A)
    c = make_client(reg(store))
    hdr = {**H("admin"), "x-approval-id": "approved", "x-approved": "true"}
    assert c.post("/api/v1/secure/integrations/discover", headers=hdr, json={"apply": True}).status_code == 503
    assert c.post("/api/v1/secure/integrations/discover", headers=hdr, json={"apply": True, "approved": True}).status_code == 422
    assert c.post(f"/api/v1/secure/integrations/{A.id}/verify?approved=true", headers=hdr).status_code == 503
    assert c.post(f"/api/v1/secure/integrations/{A.id}/reconcile", headers=hdr, json={"approved": True}).status_code == 503
    assert store.puts == [] and c.registries_built == []


def test_reads_stay_functional_while_mutations_are_blocked(make_client):
    c = make_client(reg(FakeStore(A, B)))
    assert c.get("/api/v1/secure/integrations", headers=H("viewer")).json()["state"] == "live"
    assert c.get(f"/api/v1/secure/integrations/{A.id}", headers=H("admin")).status_code == 200


def test_router_is_mounted_in_the_application():
    import main

    paths = {(m, r.path) for r in main.app.routes for m in getattr(r, "methods", set())}
    base = f"{main.settings.API_PREFIX}/secure/integrations"
    assert ("GET", base) in paths and ("GET", base + "/{integration_id}") in paths
    assert {("POST", base + "/discover"), ("POST", base + "/{integration_id}/verify"), ("POST", base + "/{integration_id}/reconcile")} <= paths
