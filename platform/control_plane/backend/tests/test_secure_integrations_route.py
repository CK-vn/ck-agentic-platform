"""HTTP contract of /secure/integrations: RBAC, read-only GETs, explicit states."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.routes import secure_integrations as route
from core import rbac
from core.rbac import Role
from secure.contracts import CapabilityState
from secure.registry import IntegrationRegistry, NotConfiguredStore, StoreError
from secure_fixtures import ACCOUNT, NOW, FakeStore, make_binding
from test_secure_registry import FakeClient, FakeDeployments, FakeInventory, FakeLangfuse, LF, ecs_match, record

A, B = make_binding("gw-alpha"), make_binding("gw-beta", "us-west-2")


@pytest.fixture
def make_client(monkeypatch):
    """TestClient whose role comes from the x-test-role header; registries are injected."""
    monkeypatch.setattr(rbac, "_extract_role", lambda request: {"viewer": Role.VIEWER, "operator": Role.OPERATOR, "admin": Role.ADMIN}[request.headers["x-test-role"]])

    def build(read_registry, admin_registry=None):
        app = FastAPI()
        app.include_router(route.router, prefix="/api/v1")
        app.dependency_overrides[route.get_registry] = lambda: read_registry
        app.dependency_overrides[route.get_admin_registry] = lambda: admin_registry or read_registry
        return TestClient(app)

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
    r = make_client(reg(store)).post(f"/api/v1/secure/integrations{path}", headers=H(role), json={} if path == "/discover" else None)
    assert r.status_code == 403 and store.puts == []


def test_discover_defaults_to_dry_run_and_apply_is_explicit(make_client):
    store = FakeStore()
    admin = reg(store, deployments=FakeDeployments(record("gw-alpha")), inventory=FakeInventory({"gw-alpha": ecs_match("gw-alpha")}), langfuse=FakeLangfuse(LF))
    c = make_client(reg(FakeStore()), admin)
    dry = c.post("/api/v1/secure/integrations/discover", headers=H("admin"), json={}).json()
    assert dry["applied"] is False and store.puts == []
    done = c.post("/api/v1/secure/integrations/discover", headers=H("admin"), json={"apply": True}).json()
    assert done["written"] == [A.id] and store.puts == [A.id]
    assert c.post("/api/v1/secure/integrations/discover", headers=H("admin"), json={"apply": "yes please", "x": 1}).status_code == 422


def test_discover_without_inputs_is_503_not_an_empty_success(make_client):
    r = make_client(reg(FakeStore())).post("/api/v1/secure/integrations/discover", headers=H("admin"), json={})
    assert r.status_code == 503 and r.json()["detail"] == "discovery_not_configured"


def test_verify_returns_the_public_view_with_probe_results_only(make_client):
    admin = reg(FakeStore(A), client_factory=lambda b: (FakeClient({"litellm.version": CapabilityState.AVAILABLE}), None))
    r = make_client(reg(FakeStore(A)), admin).post(f"/api/v1/secure/integrations/{A.id}/verify", headers=H("admin"))
    body = r.json()
    assert r.status_code == 200 and body["capabilities"]["litellm.version"] == "available"
    assert body["capabilities"]["enforcement"] == "unverified" and "references" not in body


def test_router_is_mounted_in_the_application():
    import main

    paths = {(m, r.path) for r in main.app.routes for m in getattr(r, "methods", set())}
    base = f"{main.settings.API_PREFIX}/secure/integrations"
    assert ("GET", base) in paths and ("GET", base + "/{integration_id}") in paths
    assert {("POST", base + "/discover"), ("POST", base + "/{integration_id}/verify"), ("POST", base + "/{integration_id}/reconcile")} <= paths
