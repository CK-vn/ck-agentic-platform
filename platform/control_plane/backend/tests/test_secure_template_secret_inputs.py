"""Ordinary `/deployments`: sensitive template inputs without a Secrets Manager contract.

What is sensitive comes from the template itself (a `password` parameter in template.json,
`sensitive = true` in its Terraform, `NoEcho` in its CloudFormation) as well as from names
and values. Only the inputs in `secure.secrets.TEMPLATE_SECRET_INPUTS` have somewhere safe
to go; any other one is refused before the approval row, the deployment row, the archive or
the pipeline input exists. The templates here are the shipped ones, through the real
catalog, packager and approval code.
"""

from __future__ import annotations

import json
import logging

import boto3
import pytest
from moto import mock_aws

from secure_alt_deploy_world import ACCOUNT, APPROVER, REGION, REQUESTER, World, policy

from api.routes import deployments
from secure import commands
from services.template_catalog import TemplateCatalog

pytestmark = pytest.mark.usefixtures("released_gateway_image", "every_template_builds")

#: Looks like nothing in particular: only the template's own declaration gives it away.
PLAIN = "Marble Ferret Otter"
RAW = "Granite7TypedByOperator"


@pytest.fixture
def world(monkeypatch, caplog):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    caplog.set_level(logging.DEBUG)
    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform(projects=())
        yield w


def _params(template_id, **extra):
    # market-surveillance takes no other project_name than its own, so none is sent.
    name = {} if template_id == "market-surveillance" else {"project_name": "p1"}
    return {**name, **({"langfuse_admin_email": "ops@example.com"} if template_id == "foundation-stack" else {}), **extra}


def _create(world, template_id, params=None, **over):
    return world.post("create", _params(template_id, **(params or {})), template_id=template_id, **over)


UNSUPPORTED = [
    ("payments-fraud", "langfuse_secret_key"),                  # sensitive variable, absent from template.json
    ("market-surveillance", "certificate_body"),                # sensitive variable, innocent name
    ("market-surveillance", "certificate_chain"),
    ("market-surveillance", "CERTIFICATE_BODY"),                # `${VAR}` substitution upper-cases names
    ("market-surveillance", "secure_string_values"),            # declared in a nested module
    ("shopping-concierge-agent", "serp_api_key"),               # `password` in template.json
    ("sales-recommend", "basic_auth_password"),
    ("secure-agentcore-app", "CognitoM2MClientSecret"),         # CloudFormation NoEcho
    ("secure-agentcore-app", "cognito_m2m_client_secret"),
    ("merchant-onboarding", "sanctions_api_key"),               # declared nowhere, read by deploy.sh
    ("llm-gateway", "fsi_app_signing_secret"),                  # supported template, unsupported input
    ("foundation-stack", "fsi_app_signing_secret"),
]


@pytest.mark.parametrize("mode", ["require_approval", "auto_approve"])
@pytest.mark.parametrize("template_id, field", UNSUPPORTED)
def test_an_unsupported_sensitive_input_is_refused_before_any_write(world, caplog, template_id, field, mode):
    world.policies.policies = [policy(mode=mode)]
    r = _create(world, template_id, {field: PLAIN})
    if r.status_code == 202:  # the old flow: approve, then re-type the value
        world.approve()
        _create(world, template_id, {field: PLAIN})
    assert PLAIN not in world.persisted(caplog)
    assert r.status_code == 400, r.text
    assert field in r.text and PLAIN not in r.text
    assert world.writes() == []


@pytest.mark.parametrize("params", [
    {"config": {"nested": [{"certificate_body": PLAIN}]}},
    {"config": json.dumps({"certificateBody": PLAIN})},
    {"notes": "token ghp_abcdefghijklmnopqrstuvwxyz0123"},
])
def test_a_hidden_sensitive_input_is_refused(world, params):
    assert _create(world, "market-surveillance", params).status_code == 400
    assert world.writes() == []


# --- what counts as declared -----------------------------------------------------------------


def _catalog(monkeypatch, tmp_path, files, parameters=(), dependencies=()):
    root = tmp_path / "catalog" / "t1"
    for name, text in {**files, "template.json": json.dumps({
        "id": "t1", "name": "T", "description": "d", "parameters": list(parameters), "dependencies": list(dependencies),
        "deployment_patterns": [{"id": "terraform", "path": "iac/terraform"}],
    })}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    catalog = TemplateCatalog(templates_dir=str(root.parent))
    monkeypatch.setattr(deployments, "get_catalog", lambda: catalog)
    return root


@pytest.mark.parametrize("files, parameters", [
    ({"iac/terraform/v.tf": 'variable "widget_hint" {\n  sensitive = true\n}\n'}, ()),
    ({"iac/terraform/v.tf": 'variable "widget_hint" { sensitive=true }'}, ()),
    ({"iac/terraform/v.tf": 'variable widget_hint {\n  description = "a } brace"\n  sensitive   =   "true"\n}\n'}, ()),
    ({"iac/terraform/v.tf": 'variable "a" {}\nvariable "widget_hint" {\n default = <<EOT\n}\nEOT\n sensitive = true\n}\n'}, ()),
    ({"iac/terraform/modules/x/v.tf": 'variable "widget_hint" {\r\n  sensitive = true\r\n}\r\n'}, ()),
    ({"iac/terraform/v.tf.json": '{"variable": {"widget_hint": {"sensitive": true}}}'}, ()),
    ({"cfn/template.yaml": "Parameters:\n  WidgetHint:\n    Type: String\n    NoEcho: 'true'\nResources:\n  B: !Sub x\n"}, ()),
    ({"cfn/template.json": '{"Parameters": {"WidgetHint": {"Type": "String", "NoEcho": true}}}'}, ()),
    ({"x.txt": ""}, ({"name": "widget_hint", "type": "string", "input_type": "password"},)),
])
def test_every_way_a_template_declares_a_secret(world, monkeypatch, tmp_path, files, parameters):
    _catalog(monkeypatch, tmp_path, files, parameters)
    r = _create(world, "t1", {"widget_hint": PLAIN})
    assert r.status_code == 400 and "widget_hint" in r.text and world.writes() == []


@pytest.mark.parametrize("files", [
    {"iac/terraform/v.tf": 'variable "widget_hint" {\n  sensitive = false\n}\n'},
    {"iac/terraform/v.tf": 'variable "other" {\n  sensitive = true\n}\nvariable "widget_hint" {}\noutput "o" {\n  value = 1\n  sensitive = true\n}\n'},
    {"cfn/template.yaml": "Parameters:\n  WidgetHint:\n    Type: String\n    NoEcho: false\n"},
])
def test_an_input_the_template_does_not_mark_sensitive_is_accepted(world, monkeypatch, tmp_path, files):
    _catalog(monkeypatch, tmp_path, files)
    r = _create(world, "t1", {"widget_hint": PLAIN})
    assert r.status_code == 202, r.text
    assert world.approve().status_code == 200
    assert world.deployed_rows()[0]["parameters"]["widget_hint"] == PLAIN


@pytest.mark.parametrize("files", [
    {"cfn/template.yaml": "Parameters: [\n NoEcho: true"},
    {"iac/terraform/v.tf.json": '{"variable": '},
    {"iac/terraform/v.tf": b"\xff\xfe variable".decode("latin-1")},
])
def test_iac_that_cannot_be_read_blocks_the_deploy(world, monkeypatch, tmp_path, files):
    root = _catalog(monkeypatch, tmp_path, {k: v for k, v in files.items()})
    if "iac/terraform/v.tf" in files:
        (root / "iac/terraform/v.tf").write_bytes(b"\xff\xfe variable")
    r = _create(world, "t1", {"widget_hint": PLAIN})
    assert r.status_code == 503 and PLAIN not in r.text and world.writes() == []


def test_a_number_the_template_declares_is_not_a_secret(world):
    """`password_min_length` only sounds like one; the template types it as a number."""
    r = _create(world, "auth-cognito", {"password_min_length": 14, "aws_region": REGION})
    assert r.status_code == 202, r.text
    assert r.json()["write_only_fields"] == []
    assert _create(world, "auth-cognito", {"password_min_length": PLAIN, "aws_region": REGION}, key="idem-other-1").status_code == 400


# --- supported behaviour is unchanged ----------------------------------------------------------


@pytest.mark.parametrize("template_id", ["payments-fraud", "market-surveillance", "shopping-concierge-agent",
                                         "sales-recommend", "secure-agentcore-app", "merchant-onboarding"])
def test_the_same_templates_still_deploy_without_the_secret(world, template_id):
    assert _create(world, template_id).status_code == 202
    assert world.effects() == []
    r = world.approve()
    assert r.status_code == 200, r.text
    (row,) = world.deployed_rows()
    name = _params(template_id).get("project_name")  # None where the template fixes it
    assert row["parameters"].get("project_name") == name
    assert name is None or f'"project_name": "{name}"' in world.persisted()  # the tfvars in the real archive


@pytest.mark.parametrize("mode", ["require_approval", "auto_approve"])
@pytest.mark.parametrize("template_id, field", [("llm-gateway", "master_key"), ("foundation-stack", "langfuse_admin_password")])
def test_a_supported_secret_is_externalized_on_an_approved_resume(world, caplog, template_id, field, mode):
    world.policies.policies = [policy(mode=mode)]
    r = _create(world, template_id, {field: RAW})
    if mode == "require_approval":
        assert r.status_code == 202 and r.json()["write_only_fields"] == [f"parameters.{field}"]
        assert world.approve().json()["execution_state"] == "awaiting_write_only_inputs"
        assert world.effects() == []
        r = _create(world, template_id, {field: RAW})
    assert r.status_code == 201, r.text
    (row,) = world.deployed_rows()
    arn = row["parameters"][f"{field}_secret_arn"]
    assert ":secret:ck-secure-input/" in arn and field not in row["parameters"]
    everything = world.persisted(caplog)
    assert arn in everything and RAW not in everything
    assert len(world.sfn.inputs) == 1


def _staged(world, template_id, field, owner=REQUESTER):
    kind = f"deployment/{template_id}/{field}"
    arn = world.seed_secret(f"ck-secure-input/{kind}/1", {field: "x"}, {
        "ck-secure:managed-by": "control-plane", "ck-secure:kind": kind, "ck-secure:owner": owner})
    world.ops.clear()
    return arn


@pytest.mark.parametrize("template_id, field", [("llm-gateway", "master_key"), ("foundation-stack", "langfuse_admin_password")])
def test_a_supported_reference_is_approved_by_value_and_scoped_before_any_write(world, template_id, field):
    ref = f"{field}_secret_arn"
    mine = _staged(world, template_id, field)
    r = _create(world, template_id, {ref: mine})
    assert r.status_code == 202 and r.json()["write_only_fields"] == []
    assert world.approve().status_code == 200
    assert world.deployed_rows()[0]["parameters"][ref] == mine
    world.ops.clear(), world.sfn.inputs.clear()
    for bad in ({ref: mine.replace(ACCOUNT, "999999999999")}, {ref: mine, field: RAW}, {ref: RAW}):
        r = _create(world, template_id, bad, key="idem-bad-ref-1")
        assert r.status_code == 400 and RAW not in r.text and world.writes() == []


def test_someone_elses_reference_is_refused_before_any_write(world):
    arn = _staged(world, "llm-gateway", "master_key", owner=APPROVER)
    assert _create(world, "llm-gateway", {"master_key_secret_arn": arn}).status_code == 400
    assert world.writes() == []


LF = {"managed_by": "fsi-agent-kit", "use_case": "kyc_banking"}


def _langfuse_refs(arn):
    return {"langfuse_public_key_secret_arn": arn, "langfuse_secret_key_secret_arn": arn}


def test_gateway_langfuse_references_must_be_platform_project_secrets(world):
    """The gateway's execution role is granted read on whatever these name."""
    good = world.seed_secret("langfuse-kyc_banking-keys", {"langfuse_public_key": "x"}, LF)
    others = [world.seed_secret("prod-db", {"p": "x"}, LF), world.seed_secret("langfuse-other-keys", {"p": "x"}, LF),
              world.seed_secret("langfuse-kyb-keys", {"p": "x"}), good.replace(ACCOUNT, "999999999999"), RAW]
    world.ops.clear()
    for arn in others:
        r = _create(world, "llm-gateway", _langfuse_refs(arn))
        assert r.status_code == 400 and RAW not in r.text and world.writes() == []
    r = _create(world, "llm-gateway", _langfuse_refs(good))
    assert r.status_code == 202 and r.json()["write_only_fields"] == []
    assert world.approve().status_code == 200
    assert world.deployed_rows()[0]["parameters"]["langfuse_secret_key_secret_arn"] == good


def test_a_replaced_langfuse_secret_needs_a_new_approval(world):
    arn = world.seed_secret("langfuse-kyc_banking-keys", {"langfuse_public_key": "x"}, LF)
    assert _create(world, "llm-gateway", _langfuse_refs(arn)).status_code == 202
    boto3.client("secretsmanager", region_name=REGION).delete_secret(
        SecretId="langfuse-kyc_banking-keys", ForceDeleteWithoutRecovery=True)
    world.ops.clear()
    assert world.approve().status_code == 502
    assert world.effects() == [] and world.deployed_rows() == []


# --- rows written before this contract ------------------------------------------------------------


def test_an_old_approval_with_an_unsupported_field_cannot_run(world, caplog):
    assert _create(world, "market-surveillance").status_code == 202
    (row,) = world.approval_rows()
    payload = json.loads(row["command_payload"])
    payload["request"]["parameters"]["certificate_body"] = "__write_only__"
    payload["write_only_fields"] = ["parameters.certificate_body"]
    row["command_payload"] = json.dumps(payload)
    world.approvals.put_item(Item=row)
    world.approve()
    world.ops.clear()
    with pytest.raises(commands.CommandError):
        commands.dispatch(row["request_id"], transient={"parameters.certificate_body": PLAIN})
    assert world.effects() == [] and PLAIN not in world.persisted(caplog)


def _legacy_deployment(world):
    from models.deployment import Deployment, DeploymentStatus
    from services.deployment_service import DeploymentService

    boto3.client("s3", region_name=REGION).create_bucket(Bucket="legacy-bucket")
    d = Deployment(deployment_id="old-1", deployment_name="old", template_id="market-surveillance", iac_type="terraform",
                   status=DeploymentStatus.DEPLOYED, s3_bucket="legacy-bucket", s3_key="old.zip", aws_region=REGION,
                   parameters={"project_name": "p1", "certificate_body": PLAIN}, created_at="2026-01-01T00:00:00")
    world.deployments.put_item(Item=DeploymentService("deployments", REGION)._to_item(d))
    world.ops.clear()


def test_a_legacy_row_with_an_unsupported_secret_is_not_archived_again(world):
    _legacy_deployment(world)
    headers = {"x-test-principal": REQUESTER, "Idempotency-Key": "idem-legacy-1"}
    r = world.http.post("/deployments/old-1/redeploy", headers=headers)
    assert r.status_code == 409 and r.json()["detail"]["fields"] == ["certificate_body"]
    assert world.writes() == []
    # It has no destroy.sh: the old "teardown" ran deploy.sh from the stored bundle. Refused,
    # still without archiving or storing the value again.
    r = world.http.post("/deployments/old-1/destroy", headers=headers)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "destroy_unsupported" and PLAIN not in r.text
    assert world.approval_rows() == [] and world.writes() == []
    assert world.s3.list_objects_v2(Bucket="legacy-bucket").get("Contents", []) == []
