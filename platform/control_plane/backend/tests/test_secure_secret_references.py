"""T02 / SEC-03: secret inputs become backend-created references.

Covers: deployment business row and source archive carry only the ARN; the raw value
reaches Secrets Manager's SecretString and nowhere else (rows, archive, logs, browser
serializers); conflicting/missing/foreign references fail; non-Secure templates are
untouched; IdP client secrets are ADMIN-only and never read back; legacy migration is a
dry run by default. Every AWS call is a recorded fake: no live secret is written.
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from pathlib import Path

import pytest

from secure_gate_fakes import admit_deploy, end_admission
from fastapi import HTTPException
from starlette.requests import Request

from core import aws_clients
from models.deployment import DeploymentCreate
from secure import secrets as sec
from secure.secrets import (
    SECRET_NAME_PREFIX,
    SecretInputError,
    SecretReference,
    externalize_secret_parameters,
    plan_legacy_secret_migration,
    resolve_secret_reference,
)

RAW = "sk-raw-value-that-must-not-leak-7f3a"
ACCOUNT = "123456789012"
_HERE = Path(__file__).resolve()
TEMPLATES = next(p / "templates" for p in (_HERE.parents[2], _HERE.parents[1]) if (p / "templates").is_dir())


def _arn(name: str = "deployment/x/y/abc") -> str:
    return f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:{SECRET_NAME_PREFIX}{name}-AbCdEf"


class FakeSM:
    def __init__(self):
        self.created: list[dict] = []
        self.store: dict[str, str] = {}
        self.tags: dict[str, list] = {}

    def create_secret(self, **kw):
        self.created.append(kw)
        arn = _arn(kw["Name"][len(SECRET_NAME_PREFIX):])
        self.store[arn] = kw["SecretString"]
        self.tags[arn] = kw["Tags"]
        return {"ARN": arn, "Name": kw["Name"]}

    def describe_secret(self, SecretId):  # noqa: N803
        if SecretId not in self.tags:
            raise RuntimeError("ResourceNotFoundException")
        return {"ARN": SecretId, "Tags": self.tags[SecretId]}

    def stage(self, kind: str, owner: str) -> str:
        """A reference created earlier by the control plane for `owner` (test setup only)."""
        return sec._create_secret(kind, "staged-value", owner=owner, json_field="x", client=self)

    def get_secret_value(self, SecretId):  # noqa: N803
        return {"SecretString": self.store[SecretId]}


class FakeS3:
    def __init__(self):
        self.objects: dict[str, bytes] = {}

    def create_bucket(self, **kw):
        return {}

    def put_object(self, Bucket, Key, Body):  # noqa: N803
        self.objects[Key] = Body


class FakeTable:
    def __init__(self):
        self.items: list[dict] = []

    def put_item(self, Item):  # noqa: N803
        self.items.append(json.loads(json.dumps(Item, default=str)))
        return {}


@pytest.fixture
def aws(monkeypatch):
    sm, s3, table = FakeSM(), FakeS3(), FakeTable()

    class _STS:
        def get_caller_identity(self):
            return {"Account": ACCOUNT}

    def client(service, region, **kw):
        return {"secretsmanager": sm, "s3": s3, "sts": _STS()}[service]

    class _DDB:
        def Table(self, name):  # noqa: N802
            return table

    monkeypatch.setattr(aws_clients, "client", client)
    monkeypatch.setattr(aws_clients, "resource", lambda *a, **k: _DDB())
    return sm, s3, table


def _no_raw(blob) -> None:
    text = blob if isinstance(blob, str) else json.dumps(blob, default=str)
    assert RAW not in text


# --- externalize ---------------------------------------------------------------

def test_raw_input_becomes_a_reference_and_only_secretsmanager_sees_the_value(aws, caplog):
    sm, _, _ = aws
    caplog.set_level(logging.DEBUG)
    ext = externalize_secret_parameters("llm-gateway", {"master_key": RAW, "environment": "dev"}, owner="op@example.com")

    assert "master_key" not in ext.parameters
    assert ext.parameters["master_key_secret_arn"] == ext.references["master_key"].secret_arn
    assert ext.parameters["environment"] == "dev"
    assert ext.revision.startswith("sha256:")
    assert json.loads(sm.created[0]["SecretString"]) == {"master_key": RAW}
    assert sm.created[0]["Name"].startswith(SECRET_NAME_PREFIX)
    _no_raw(ext.parameters)
    _no_raw(caplog.text)


def _own_ref(sm, owner="op", kind="deployment/llm-gateway/master_key") -> str:
    arn = sm.stage(kind, owner).secret_arn
    sm.created.clear()
    return arn


def test_reference_only_input_is_idempotent_and_writes_nothing(aws):
    sm, _, _ = aws
    params = {"master_key_secret_arn": _own_ref(sm), "environment": "dev"}
    ext = externalize_secret_parameters("llm-gateway", dict(params), owner="op")
    assert ext.parameters == params and sm.created == []
    assert ext.revision == externalize_secret_parameters("llm-gateway", dict(params), owner="op").revision


@pytest.mark.parametrize(
    "owner,kind",
    [
        ("other-operator", "deployment/llm-gateway/master_key"),  # another actor's staged secret
        ("op", "deployment/foundation-stack/langfuse_admin_password"),  # right actor, wrong input
        ("op", "identity/client_secret"),
    ],
)
def test_supplied_reference_must_be_scoped_to_the_executing_actor_and_input(aws, owner, kind):
    sm, _, _ = aws
    ref = _own_ref(sm, owner=owner, kind=kind)
    with pytest.raises(SecretInputError, match="scoped"):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="op")
    assert sm.created == []


@pytest.mark.parametrize(
    "kwargs,match",
    [
        ({"region": "us-west-2"}, "partition or region"),
        ({"region": "cn-north-1"}, "partition or region"),
        ({"account": "999999999999"}, "another account"),
    ],
)
def test_supplied_reference_must_be_in_the_deployment_region_and_account(aws, kwargs, match):
    sm, _, _ = aws
    ref = _own_ref(sm)
    with pytest.raises(SecretInputError, match=match):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="op", **kwargs)
    # Same reference, matching region and account: accepted.
    externalize_secret_parameters(
        "llm-gateway", {"master_key_secret_arn": ref}, owner="op", region="us-east-1", account=ACCOUNT
    )


def test_reference_metadata_must_describe_the_same_arn(aws, monkeypatch):
    sm, _, _ = aws
    ref = _own_ref(sm)
    real = sm.describe_secret
    monkeypatch.setattr(sm, "describe_secret", lambda SecretId: {**real(SecretId), "ARN": _arn("other")})
    with pytest.raises(SecretInputError, match="scoped"):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="op")


def test_unreadable_reference_metadata_is_a_rejection(aws, monkeypatch):
    sm, _, _ = aws
    ref = _own_ref(sm)

    def denied(SecretId):  # noqa: N803
        raise RuntimeError("AccessDeniedException")

    monkeypatch.setattr(sm, "describe_secret", denied)
    with pytest.raises(SecretInputError, match="could not be verified"):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="op")


@pytest.mark.parametrize("params", [{"master_key": RAW, "db_password": "x"}, {"db_password": "x"}])
def test_unsupported_raw_secret_is_rejected_before_any_write(aws, params):
    """Includes the generate-when-omitted path: no master key is minted first."""
    sm, _, _ = aws
    with pytest.raises(SecretInputError, match="unsupported"):
        externalize_secret_parameters("llm-gateway", params, owner="op")
    assert sm.created == []


def test_all_fields_are_validated_before_the_first_create(aws, monkeypatch):
    """A later invalid field must not leave an earlier field's secret behind."""
    sm, _, _ = aws
    monkeypatch.setitem(sec.TEMPLATE_SECRET_INPUTS, "two-secrets", {"alpha_password": True, "beta_password": True})
    params = {"alpha_password": RAW, "beta_password_secret_arn": _arn("not-ours")}
    with pytest.raises(SecretInputError):
        externalize_secret_parameters("two-secrets", params, owner="op")
    assert sm.created == []


def test_a_failed_write_is_an_unknown_outcome_not_a_definitive_rejection(aws, monkeypatch):
    sm, _, _ = aws
    monkeypatch.setitem(sec.TEMPLATE_SECRET_INPUTS, "two-secrets", {"alpha_password": True, "beta_password": True})
    real = sm.create_secret

    def second_fails(**kw):
        if sm.created:
            raise RuntimeError("ThrottlingException")
        return real(**kw)

    monkeypatch.setattr(sm, "create_secret", second_fails)
    with pytest.raises(sec.SecretStoreError) as excinfo:
        externalize_secret_parameters("two-secrets", {"alpha_password": RAW, "beta_password": RAW}, owner="op")
    assert not isinstance(excinfo.value, SecretInputError)
    assert len(sm.created) == 1  # the first secret exists: caller must reconcile, not retry blind


def test_well_formed_but_unknown_reference_is_rejected(aws):
    with pytest.raises(SecretInputError, match="could not be verified"):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": _arn()}, owner="op")


@pytest.mark.parametrize(
    "template_id,params,match",
    [
        ("llm-gateway", {"master_key": RAW, "master_key_secret_arn": _arn()}, "not both"),
        ("foundation-stack", {}, "required"),
        ("foundation-stack", {"langfuse_admin_password": ""}, "required"),
        ("llm-gateway", {"master_key_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:ck-gw-pilot-secrets-x"}, "backend-created"),
    ],
)
def test_ambiguous_missing_or_foreign_secret_sources_are_rejected(aws, template_id, params, match):
    sm, _, _ = aws
    with pytest.raises(SecretInputError, match=match):
        externalize_secret_parameters(template_id, params, owner="op")
    assert sm.created == []


def test_omitted_master_key_is_generated_server_side_and_never_returned(aws):
    """The deploy form no longer asks a person for the master key at all."""
    sm, _, _ = aws
    ext = externalize_secret_parameters("llm-gateway", {"environment": "dev"}, owner="op")
    generated = json.loads(sm.created[0]["SecretString"])["master_key"]
    assert generated.startswith("sk-") and len(generated) >= 40
    assert generated not in json.dumps(ext.parameters)
    assert set(ext.parameters) == {"environment", "master_key_secret_arn"}


def test_non_secure_template_parameters_are_untouched(aws):
    sm, _, _ = aws
    params = {"api_key": "legacy-app-value", "x": 1}
    ext = externalize_secret_parameters("some-fsi-app", dict(params), owner="op")
    assert ext.parameters == params and sm.created == []


def test_fingerprint_refuses_raw_secrets():
    with pytest.raises(SecretInputError):
        sec.parameters_revision({"master_key": RAW})


def test_references_resolve_server_side_only(aws):
    sm, _, _ = aws
    ref = externalize_secret_parameters("llm-gateway", {"master_key": RAW}, owner="op").references["master_key"]
    assert resolve_secret_reference(ref) == RAW
    assert isinstance(ref, SecretReference) and RAW not in repr(ref)


# --- deployment row + archive ------------------------------------------------------

def _create_and_deliver(aws, template_id, params):
    from services.deployment_service import DeploymentService
    from services.s3_delivery_service import S3DeliveryService

    _, s3, table = aws
    req = DeploymentCreate(deployment_name="d", template_id=template_id, iac_type="terraform", parameters=params)
    dep = DeploymentService(table_name="t", region="us-east-1").create_deployment(req, created_by="op@example.com")
    key = S3DeliveryService(region="us-east-1").deliver_template(
        template_path=str(TEMPLATES / template_id), template_id=template_id, deployment_id=dep.deployment_id,
        iac_path="iac/terraform", parameters=req.parameters, s3_bucket=dep.s3_bucket,
    )
    archive = zipfile.ZipFile(io.BytesIO(s3.objects[key]))
    files = {n: archive.read(n) for n in archive.namelist()}
    return dep, table.items[0], files


@pytest.mark.parametrize(
    "template_id,secret_name,extra",
    [
        ("llm-gateway", "master_key", {"environment": "dev"}),
        ("foundation-stack", "langfuse_admin_password", {"langfuse_admin_email": "a@example.com"}),
    ],
)
def test_business_row_and_archive_hold_only_the_reference(aws, caplog, template_id, secret_name, extra):
    caplog.set_level(logging.DEBUG)
    dep, row, files = _create_and_deliver(aws, template_id, {secret_name: RAW, **extra})

    ref_key = f"{secret_name}_secret_arn"
    assert row["parameters"][ref_key].startswith("arn:aws:secretsmanager:")
    assert secret_name not in row["parameters"]
    _no_raw(row)
    tfvars = json.loads(files["deploy.auto.tfvars.json"])
    assert tfvars[ref_key] == row["parameters"][ref_key] and secret_name not in tfvars
    for name, body in files.items():
        assert RAW.encode() not in body, f"raw secret packaged in {name}"
    _no_raw(caplog.text)


def test_llm_gateway_terraform_reads_the_reference_at_runtime_not_in_terraform():
    mod = TEMPLATES / "llm-gateway/iac/terraform/modules/litellm"
    ecs = (mod / "ecs.tf").read_text()
    assert 'valueFrom = local.master_key_value_from' in ecs
    assert "var.master_key_secret_arn" in ecs  # execution role may read exactly that ARN
    assert "aws_secretsmanager_secret_version" not in (TEMPLATES / "llm-gateway/iac/terraform/main.tf").read_text()
    assert "exactly one of master_key" in (mod / "secrets.tf").read_text()


def test_cross_account_target_is_refused_rather_than_silently_unreadable(aws):
    from services.deployment_service import DeploymentService

    req = DeploymentCreate(
        deployment_name="d", template_id="llm-gateway", iac_type="terraform",
        parameters={"master_key": RAW}, target_account_id="210987654321",
    )
    with pytest.raises(SecretInputError, match="cross-account"):
        DeploymentService(table_name="t", region="us-east-1").create_deployment(req)
    assert aws[0].created == [] and aws[2].items == []


def test_reference_only_deployment_is_unchanged(aws):
    ref = _own_ref(aws[0], owner="op@example.com")
    dep, row, files = _create_and_deliver(aws, "llm-gateway", {"master_key_secret_arn": ref, "environment": "dev"})
    assert aws[0].created == []
    assert row["parameters"] == {"master_key_secret_arn": ref, "environment": "dev"}


def test_non_secure_template_deployment_is_unchanged_and_writes_no_secret(aws):
    from services.deployment_service import DeploymentService

    req = DeploymentCreate(deployment_name="d", template_id="some-fsi-app", iac_type="terraform",
                           parameters={"api_key": "legacy-app-value", "x": "1"})
    DeploymentService(table_name="t", region="us-east-1").create_deployment(req, created_by="op")
    assert aws[0].created == [] and aws[2].items[0]["parameters"] == {"api_key": "legacy-app-value", "x": "1"}


# --- browser serializers ------------------------------------------------------------

def test_gateway_instance_response_never_carries_the_master_secret_arn():
    from api.routes.llm_gateway import GatewayInstance

    inst = GatewayInstance(
        id="g", name="g", endpoint="", admin_ui_url="", status="DEPLOYED", region="us-east-1",
        environment="dev", master_key_secret_arn=_arn(),
    )
    assert inst.master_key_secret_arn == _arn()  # still usable server-side
    assert "master_key_secret_arn" not in inst.model_dump()
    assert "secret" not in inst.model_dump_json()


def test_config_read_redacts_literal_secrets_and_keeps_env_references(monkeypatch):
    from api.routes import llm_gateway as routes

    cfg = "general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\nlitellm_settings:\n  api_key: " + RAW + "\n"
    monkeypatch.setattr(routes, "_read_config", lambda gid: {"config_yaml": cfg, "version": 3})
    out = routes.get_config("g")
    assert RAW not in out["config_yaml"] and out["redacted"] is True
    assert "os.environ/LITELLM_MASTER_KEY" in out["config_yaml"]

    clean = "general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\n"
    monkeypatch.setattr(routes, "_read_config", lambda gid: {"config_yaml": clean, "version": 3})
    assert routes.get_config("g") == {"config_yaml": clean, "version": 3, "redacted": False}

    with pytest.raises(HTTPException) as excinfo:
        routes.update_config("g", routes.ConfigUpdate(config_yaml="api_key: " + sec.REDACTED))
    # The legacy write is closed outright (503 before any SSM/ECS call), which also covers
    # writing the redaction marker back.
    assert excinfo.value.status_code == 503


def test_virtual_key_list_carries_no_key_material(monkeypatch):
    from api.routes import llm_gateway as routes

    rows = [{"key_alias": "team-a", "token": "a" * 58 + "c0ffee", "key": RAW, "metadata": {"api_key": RAW}}]
    monkeypatch.setattr(routes, "_list_virtual_keys_raw", lambda gid: rows)
    out = routes.list_virtual_keys("g")
    assert out == [{"key_alias": "team-a", "token_suffix": "c0ffee", "metadata": {"api_key": sec.REDACTED}}]


# --- identity provider client secrets -------------------------------------------

@pytest.fixture
def idp(monkeypatch, aws):
    from api.routes import identity_providers as routes
    from services import approval_policy_engine as policy

    table = FakeTable()
    table.update_item = lambda **kw: table.items.append(kw) or {"Attributes": {"provider_id": "p", "client_secret_arn": "x"}}
    monkeypatch.setattr(routes, "_table", lambda: table)
    monkeypatch.setattr(routes.settings, "IDENTITY_PROVIDERS_TABLE_NAME", "idp", raising=False)
    monkeypatch.setattr(routes.settings, "USE_DEV_AUTH", True, raising=False)
    monkeypatch.setattr(policy, "evaluate", lambda **kw: policy.PolicyVerdict(mode=policy.MODE_AUTO_APPROVE))
    return routes, table, aws[0]


def _r(email):
    return Request({"type": "http", "method": "POST", "path": "/", "headers": [(b"x-user-email", email.encode())]})


def _create(routes):
    return routes.ProviderCreate(
        name="okta", provider_type="okta", discovery_url="https://x.okta.com", client_id="c",
        client_secret=RAW, is_confidential=True,
    )


def test_admin_idp_secret_goes_to_secretsmanager_and_is_never_read_back(idp):
    routes, table, sm = idp
    out = routes.register_provider(_create(routes), _r("admin@example.com"), None)
    row = table.items[0]
    assert row["client_secret_arn"].startswith("arn:aws:secretsmanager:") and "client_secret" not in row
    _no_raw(row)
    assert out["client_secret_configured"] is True and "client_secret_arn" not in out
    _no_raw(out)
    assert json.loads(sm.created[0]["SecretString"]) == {"client_secret": RAW}


def test_viewer_cannot_store_an_idp_secret(idp):
    routes, table, sm = idp
    with pytest.raises(HTTPException) as excinfo:
        routes.register_provider(_create(routes), _r("demo@example.com"), None)
    assert excinfo.value.status_code == 403
    assert table.items == [] and sm.created == []


def test_idp_update_swaps_legacy_raw_secret_for_reference(idp):
    routes, table, sm = idp
    out = routes.update_provider("p", routes.ProviderUpdate(client_secret=RAW), _r("admin@example.com"))
    call = table.items[0]
    assert "REMOVE #legacy_cs" in call["UpdateExpression"]
    _no_raw(call)
    assert out == {"provider_id": "p", "client_secret_configured": True}


def test_list_hides_legacy_raw_secret_and_reference(idp):
    routes, _, _ = idp
    item = {"provider_id": "p", "client_secret": RAW, "client_secret_arn": _arn()}
    assert routes._public(dict(item)) == {"provider_id": "p", "client_secret_configured": True}


# --- legacy migration --------------------------------------------------------------

def test_migration_is_a_dry_run_by_default_and_names_no_values():
    rows = [
        {"pk": "DEPLOY#1", "sk": "META", "template_id": "llm-gateway", "parameters": {"master_key": RAW}},
        {"pk": "DEPLOY#2", "sk": "META", "template_id": "other", "parameters": {"db_password": RAW}},
        {"pk": "DEPLOY#3", "sk": "META", "template_id": "llm-gateway", "parameters": {"master_key_secret_arn": _arn()}},
    ]
    idps = [{"provider_id": "p1", "client_secret": RAW}, {"provider_id": "p2"}]
    calls = []
    steps = plan_legacy_secret_migration(rows, idps, store=lambda *a: calls.append(a))

    assert calls == []
    assert [(s.row_key.get("pk") or s.row_key["provider_id"], s.action) for s in steps] == [
        ("DEPLOY#1", "externalize"),
        ("DEPLOY#2", "manual_reconcile"),
        ("p1", "externalize"),
    ]
    _no_raw(repr(steps))
    with pytest.raises(ValueError):
        plan_legacy_secret_migration(rows, idps, apply=True)


def test_migration_apply_uses_only_the_injected_writers():
    rows = [{"pk": "DEPLOY#1", "sk": "META", "template_id": "llm-gateway", "parameters": {"master_key": RAW}}]
    stored, dep_updates, idp_updates = [], [], []

    def store(kind, value, field):
        stored.append((kind, field))
        return SecretReference(_arn(), field)

    plan_legacy_secret_migration(
        rows, [{"provider_id": "p1", "client_secret": RAW}], apply=True, store=store,
        update_deployment=lambda k, n, a: dep_updates.append((k, n, a)),
        update_identity=lambda k, a: idp_updates.append((k, a)),
    )
    assert stored == [("deployment/llm-gateway/master_key", "master_key"), ("identity/client_secret", "client_secret")]
    assert dep_updates == [({"pk": "DEPLOY#1", "sk": "META"}, "master_key", _arn())]
    assert idp_updates == [({"provider_id": "p1"}, _arn())]


# --- canonical principal -------------------------------------------------------

def test_canonical_principal_normalizes_email_and_preserves_opaque_subjects():
    from secure.access import canonical_principal, same_principal

    assert canonical_principal("  Op@Example.COM ") == "op@example.com"
    assert canonical_principal("Op@Example.com (dev-auth, unverified)") == "op@example.com (dev-auth, unverified)"
    assert canonical_principal("8f1c-AbC-Sub") == "8f1c-AbC-Sub"
    assert canonical_principal("   ") is None and canonical_principal(None) is None
    assert not same_principal("Sub-ABC", "sub-abc")
    assert not same_principal(None, None)


def test_mixed_case_email_owner_reuses_its_reference(aws):
    sm, _, _ = aws
    ref = _own_ref(sm, owner="Op@Example.com")
    assert sm.tags[ref][1] == {"Key": "ck-secure:owner", "Value": "op@example.com"}  # written canonical
    externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner=" op@EXAMPLE.com ")


def test_legacy_mixed_case_owner_tag_still_matches_without_a_tag_write(aws):
    sm, _, _ = aws
    ref = _own_ref(sm, owner="op@example.com")
    sm.tags[ref] = [t if t["Key"] != "ck-secure:owner" else {**t, "Value": "Op@Example.COM"} for t in sm.tags[ref]]
    externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="op@example.com")
    assert sm.created == []


def test_foreign_email_owner_is_denied(aws):
    sm, _, _ = aws
    ref = _own_ref(sm, owner="Other@Example.com")
    with pytest.raises(SecretInputError, match="scoped"):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="op@example.com")


def test_opaque_subjects_differing_only_by_case_stay_distinct(aws):
    sm, _, _ = aws
    ref = _own_ref(sm, owner="sub-AbC123")
    externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="sub-AbC123")
    with pytest.raises(SecretInputError, match="scoped"):
        externalize_secret_parameters("llm-gateway", {"master_key_secret_arn": ref}, owner="sub-abc123")


def test_store_secret_input_tags_the_canonical_actor(aws):
    from core.rbac import Role
    from secure.access import AuthorizedActor

    sm, _, _ = aws
    actor = AuthorizedActor(sub="Sub-1", email="Admin@Example.com", role=Role.ADMIN, verified=True)
    assert actor.principal == "admin@example.com"
    sec.store_secret_input(actor, "identity/client_secret", RAW, client=sm)
    assert {"Key": "ck-secure:owner", "Value": "admin@example.com"} in sm.created[0]["Tags"]
    no_email = AuthorizedActor(sub="Sub-1", email=None, role=Role.ADMIN, verified=True)
    assert no_email.principal == "Sub-1"



@pytest.fixture(autouse=True)
def _admitted_deploy(monkeypatch):
    """Secure F1: these exercise the deploy EXECUTION (DeploymentService / gateway key
    provisioning), which now runs only under a claimed approval lease."""
    admit_deploy(monkeypatch)
    yield
    end_admission()
