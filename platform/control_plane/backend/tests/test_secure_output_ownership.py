"""L5: a build writes `outputs`; the backend must not act on another deployment's resources with them.

Real routes and service methods against moto. The only fakes are the calls that would leave the
process (log read, runtime invoke, tag, runtime update).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from moto import mock_aws

from core import aws_clients
from secure_alt_deploy_world import ACCOUNT, REGION, World
from test_secure_destroy_teardown import seed_record

FW = "langchain_langgraph"
VICTIM_ID, OWN_ID = "ava_kyc_lg-Victim0001", "ava_fraud_lg-Attack0002"
VICTIM_BUCKET = "ava-kyc-langgraph-data-agentcore-aaaaaaaa"
OWN_BUCKET = "ava-fraud-langgraph-data-agentcore-bbbbbbbb"
OWN_SOURCE_BUCKET = "fsi-src-attacker"


def arn(runtime_id, region=REGION, account=ACCOUNT):
    return f"arn:aws:bedrock-agentcore:{region}:{account}:runtime/{runtime_id}"


def log_group(runtime_id, infix="runtimes/"):
    return f"/aws/vendedlogs/bedrock-agentcore/{infix}{runtime_id}"


@pytest.fixture
def world(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform()
        seed(w, "vic", use_case="kyc_banking", outputs={
            "agentcore_runtime_id": VICTIM_ID, "agent_runtime_arn": arn(VICTIM_ID),
            "agentcore_log_group_name": log_group(VICTIM_ID), "s3_data_bucket": VICTIM_BUCKET})
        yield w


def seed(world, deployment_id, use_case="fraud_detection", outputs=None, template_id=None, **over):
    over.setdefault("aws_account", ACCOUNT)
    over.setdefault("s3_bucket", OWN_SOURCE_BUCKET)
    seed_record(world, deployment_id, template_id or f"foundry-{use_case}",
                parameters={"USE_CASE_ID": use_case, "FRAMEWORK": FW}, outputs=outputs or {}, **over)


@pytest.fixture
def logs(monkeypatch):
    from api.routes import deployments

    read = []
    pipeline = MagicMock()
    pipeline.get_runtime_logs.side_effect = lambda group, *a, **k: read.append(group) or "line"
    monkeypatch.setattr(deployments, "get_pipeline_svc", lambda: pipeline)
    return read


@pytest.fixture
def invoked(monkeypatch):
    from api.routes import deployments

    calls = []
    monkeypatch.setattr(deployments._executor, "submit", lambda fn, *args: calls.append(args))
    return calls


@pytest.fixture
def puts(world, monkeypatch):
    """Every S3 PutObject the backend makes, as sent."""
    sent, make = [], aws_clients.client

    def client(service, region=None, *a, **k):
        c = make(service, region, *a, **k)
        if service == "s3":
            c.meta.events.register("provide-client-params.s3.PutObject",
                                   lambda params, **kw: sent.append(dict(params)))
        return c

    monkeypatch.setattr(aws_clients, "client", client)
    for bucket in (VICTIM_BUCKET, OWN_BUCKET, OWN_SOURCE_BUCKET, "platform-tfstate"):
        world.s3.create_bucket(Bucket=bucket)
    return sent


def refused(response, code="output_not_owned"):
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == code, response.text
    assert VICTIM_ID not in response.text and VICTIM_BUCKET not in response.text


# --- runtime logs ----------------------------------------------------------------------


@pytest.mark.parametrize("outputs", [
    {"agentcore_log_group_name": log_group(VICTIM_ID)},
    {"agentcore_log_group_name": log_group(VICTIM_ID), "agentcore_runtime_id": OWN_ID},
    {"agentcore_log_group_name": log_group(VICTIM_ID), "agentcore_runtime_id": VICTIM_ID},
    {"agentcore_log_group_name": log_group(VICTIM_ID), "agent_runtime_arn": arn(VICTIM_ID)},
    {"agentcore_log_group_name": "/aws/codebuild/platform-build", "agentcore_runtime_id": OWN_ID},
    {"agentcore_log_group_name": log_group(OWN_ID) + "/../" + VICTIM_ID, "agentcore_runtime_id": OWN_ID},
], ids=["no-runtime", "own-runtime-other-group", "claims-their-runtime", "claims-their-arn", "platform-group", "suffix"])
def test_logs_of_another_deployment_are_not_read(world, logs, outputs):
    seed(world, "att", outputs=outputs)

    refused(world.http.get("/deployments/att/runtime-logs"))
    assert logs == []


@pytest.mark.parametrize("infix", ["runtimes/", ""], ids=["foundry", "market-surveillance"])
def test_a_deployment_reads_its_own_logs(world, logs, infix):
    seed(world, "att", outputs={"agentcore_runtime_id": OWN_ID, "agentcore_log_group_name": log_group(OWN_ID, infix)})

    r = world.http.get("/deployments/att/runtime-logs")

    assert r.status_code == 200, r.text
    assert logs == [log_group(OWN_ID, infix)]


def test_a_redeploy_of_the_same_state_shares_its_resources(world, logs):
    seed(world, "vic-again", use_case="kyc_banking", outputs={
        "agentcore_runtime_id": VICTIM_ID, "agentcore_log_group_name": log_group(VICTIM_ID)})

    assert world.http.get("/deployments/vic-again/runtime-logs").status_code == 200
    assert world.http.get("/deployments/vic/runtime-logs").status_code == 200


def test_only_a_confirmed_destroy_gives_up_a_claim(world, logs):
    from models.deployment import DeploymentStatus

    for confirmed, expected in ((None, 409), ("2026-02-01T00:00:00Z", 200)):
        seed(world, "old", use_case="claims_management", outputs={"agentcore_runtime_id": OWN_ID},
             status=DeploymentStatus.DESTROYED, destroy_confirmed_at=confirmed)
        seed(world, "att", outputs={"agentcore_runtime_id": OWN_ID, "agentcore_log_group_name": log_group(OWN_ID)})

        assert world.http.get("/deployments/att/runtime-logs").status_code == expected, confirmed


def test_two_deployments_of_a_shared_bucket_template_do_not_share_resources(world, logs):
    """`secure-agentcore-app` keys its lease by region; its stacks are per deployment."""
    for dep in ("one", "two"):
        seed(world, dep, template_id="secure-agentcore-app", outputs={
            "agentcore_runtime_id": OWN_ID, "agentcore_log_group_name": log_group(OWN_ID)})

    refused(world.http.get("/deployments/two/runtime-logs"))


# --- invoking a runtime ----------------------------------------------------------------


FOREIGN = [
    arn(VICTIM_ID),
    arn(OWN_ID, account="999999999999"),
    arn(OWN_ID, region="eu-west-1"),
    f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:platform",
    arn(OWN_ID) + "/runtime-endpoint/x",
    "not-an-arn",
]


@pytest.mark.parametrize("key", ["agentcore_runtime_arn", "runtime_arn"])
@pytest.mark.parametrize("value", FOREIGN, ids=["theirs", "account", "region", "service", "suffix", "text"])
def test_a_foreign_runtime_is_not_invoked(world, invoked, key, value):
    seed(world, "att", outputs={key: value})

    refused(world.http.post("/deployments/att/test", json={"payload": {"q": "hi"}}))
    refused(world.http.post("/deployments/att/run-script", json={"script_type": "agentcore"}))
    assert invoked == []


def test_a_deployment_invokes_its_own_runtime(world, invoked):
    seed(world, "att", outputs={"runtime_arn": arn(OWN_ID)})

    r = world.http.post("/deployments/att/test", json={"payload": {"q": "hi"}})

    assert r.status_code == 202, r.text
    assert invoked[0][1:3] == (arn(OWN_ID), REGION)


def test_a_target_account_runtime_belongs_to_the_target_account(world, invoked):
    seed(world, "att", outputs={"runtime_arn": arn(OWN_ID, account="999999999999")}, target_account_id="999999999999")

    assert world.http.post("/deployments/att/test", json={"payload": {}}).status_code == 202


# --- uploading test data ---------------------------------------------------------------


def upload(world, deployment_id):
    return world.http.post(f"/deployments/{deployment_id}/upload-test-data", files={"file": ("a.json", b"{}")})


@pytest.mark.parametrize("key", ["s3_data_bucket", "s3_bucket"])
@pytest.mark.parametrize("bucket", [VICTIM_BUCKET, "platform-tfstate"], ids=["theirs", "platform"])
def test_test_data_is_not_written_to_a_foreign_bucket(world, puts, key, bucket):
    seed(world, "att", outputs={key: bucket})

    refused(upload(world, "att"))
    assert puts == []


@pytest.mark.parametrize("outputs, bucket", [
    ({"s3_data_bucket": OWN_BUCKET}, OWN_BUCKET),
    ({}, OWN_SOURCE_BUCKET),
    ({"s3_bucket": OWN_SOURCE_BUCKET}, OWN_SOURCE_BUCKET),
], ids=["data-bucket", "no-output", "source-bucket"])
def test_test_data_goes_to_the_deployments_own_bucket(world, puts, outputs, bucket):
    seed(world, "att", outputs=outputs)

    r = upload(world, "att")

    assert r.status_code == 200, r.text
    assert [(p["Bucket"], p["Key"], p["ExpectedBucketOwner"]) for p in puts] == [
        (bucket, "test-data/att/a.json", ACCOUNT)]


def test_only_a_foundry_build_names_a_data_bucket(world, puts):
    seed(world, "att", template_id="market-surveillance", outputs={"s3_data_bucket": OWN_BUCKET})

    refused(upload(world, "att"))
    assert puts == []


# --- the generated source zip ----------------------------------------------------------


def source_zip(world, **outputs):
    seed(world, "att", template_id="app-factory-generated", outputs=outputs)
    return world.http.get("/deployments/att/source-zip")


@pytest.mark.parametrize("outputs", [
    {"source_zip_bucket": "platform-tfstate", "source_zip_key": "deployments/att/generated-source.zip"},
    {"source_zip_bucket": OWN_SOURCE_BUCKET, "source_zip_key": "deployments/vic/generated-source.zip"},
    {"source_zip_bucket": OWN_SOURCE_BUCKET, "source_zip_key": "deployments/att/../vic/generated-source.zip"},
    {"source_zip_key": "foundry/kyc_banking/langchain_langgraph/infra/terraform.tfstate"},
], ids=["other-bucket", "other-deployment", "traversal", "state"])
def test_only_the_deployments_own_source_is_presigned(world, outputs):
    r = source_zip(world, **outputs)

    refused(r)
    assert "download_url" not in r.text


def test_a_deployment_downloads_its_own_source(world):
    r = source_zip(world, source_zip_bucket=OWN_SOURCE_BUCKET,
                   source_zip_key="deployments/att/generated-source.zip")

    assert r.status_code == 200, r.text
    assert r.json()["s3_bucket"] == OWN_SOURCE_BUCKET


# --- acting after a build: tag, gateway rewrite, evaluations ---------------------------


def service(monkeypatch, control):
    from services.deployment_service import DeploymentService

    make = aws_clients.client
    monkeypatch.setattr(aws_clients, "client", lambda s, region=None, *a, **k:
                        control if s == "bedrock-agentcore-control" else make(s, region, *a, **k))
    return DeploymentService("deployments", REGION)


@pytest.mark.parametrize("value", FOREIGN[:3], ids=["theirs", "account", "region"])
def test_a_foreign_runtime_is_not_tagged(world, monkeypatch, value):
    seed(world, "att", outputs={"runtime_arn": value}, scope_use_case_id="uc-a1b2c3d4e5")
    control = MagicMock()
    svc = service(monkeypatch, control)

    svc._tag_runtime_with_use_case(svc.get_deployment("att"))

    control.tag_resource.assert_not_called()


def test_its_own_runtime_is_tagged(world, monkeypatch):
    seed(world, "att", outputs={"runtime_arn": arn(OWN_ID)}, scope_use_case_id="uc-a1b2c3d4e5")
    control = MagicMock()
    svc = service(monkeypatch, control)

    svc._tag_runtime_with_use_case(svc.get_deployment("att"))

    assert control.tag_resource.call_args.kwargs["resourceArn"] == arn(OWN_ID)


@pytest.mark.parametrize("outputs", [{"runtime_arn": arn(VICTIM_ID)}, {"agentcore_runtime_id": VICTIM_ID}],
                         ids=["arn", "id"])
def test_the_registry_record_does_not_claim_a_foreign_runtime(world, monkeypatch, outputs):
    from services import agent_registry_client

    published = []
    monkeypatch.setattr(agent_registry_client, "publish_deployed_app_as_agent", lambda **kw: published.append(kw))
    seed(world, "att", outputs=outputs)
    svc = service(monkeypatch, MagicMock())

    svc._auto_publish_as_agent(svc.get_deployment("att"))

    assert (published[0]["runtime"], published[0]["runtime_ref"]) == ("deployment", "att")


def gateway_control(monkeypatch):
    from core.config import settings

    monkeypatch.setattr(settings, "GATEWAY_ARN",
                        f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:gateway/p-gw-1", raising=False)
    control = MagicMock()
    control.list_gateways.return_value = {"items": []}
    control.create_gateway.return_value = {"gatewayId": "gw-new", "gatewayUrl": "https://gw.example/mcp"}
    control.get_gateway.return_value = {"status": "READY", "roleArn": "arn:aws:iam::123456789012:role/g"}
    control.get_agent_runtime.return_value = {
        "roleArn": "r", "agentRuntimeArtifact": {"x": 1}, "environmentVariables": {}}
    return control


@pytest.mark.parametrize("outputs", [
    {"agentcore_runtime_id": VICTIM_ID},
    {"agentcore_runtime_id": VICTIM_ID, "agent_runtime_arn": arn(VICTIM_ID)},
    {"agentcore_runtime_id": VICTIM_ID, "agent_runtime_arn": arn(OWN_ID)},
], ids=["id", "id-and-arn", "disagrees-with-own-arn"])
def test_another_deployments_runtime_is_not_repointed(world, monkeypatch, outputs):
    seed(world, "att", outputs=outputs)
    control = gateway_control(monkeypatch)
    svc = service(monkeypatch, control)

    svc._provision_gateway(svc.get_deployment("att"))

    control.update_agent_runtime.assert_not_called()
    assert "does not belong" in svc.get_deployment("att").outputs["gateway_url_rewrite_error"]


def test_its_own_runtime_is_repointed(world, monkeypatch):
    seed(world, "att", outputs={"agentcore_runtime_id": OWN_ID})
    control = gateway_control(monkeypatch)
    svc = service(monkeypatch, control)

    svc._provision_gateway(svc.get_deployment("att"))

    assert control.update_agent_runtime.call_args.kwargs["agentRuntimeId"] == OWN_ID


def test_evaluations_do_not_offer_another_deployments_runtime(world, monkeypatch):
    from api.routes import evaluations

    monkeypatch.setattr(evaluations.settings, "DEPLOYMENTS_TABLE_NAME", "deployments", raising=False)
    monkeypatch.setitem(evaluations._inventory_cache, "data", None)
    seed(world, "att", outputs={"SomeRuntimeThing": arn(VICTIM_ID)})
    seed(world, "far", use_case="claims_management", outputs={"runtime_arn": arn(OWN_ID, account="999999999999")})
    seed(world, "ok", use_case="email_triage", outputs={"runtime_arn": arn("ava_email_lg-Own0000003")})

    offered = {a["deploymentId"]: a["runtimeArn"] for a in evaluations._deployed_apps()}

    # `vic` too: two records name its runtime.
    assert {k: offered[k] for k in ("vic", "att", "far", "ok")} == {
        "vic": "", "att": "", "far": "", "ok": arn("ava_email_lg-Own0000003")}


# --- the control plane's own resources ---------------------------------------------------

CONTROL = "ava-cp-dev-223333"
SERVICE_RUNTIME = "approval_agent-Ctrl000001"
CONTROL_RUNTIMES = ["ava_cp_dev_223333_sa-Ctrl000002", f"{CONTROL}-internal-Ctrl000003", SERVICE_RUNTIME]


@pytest.fixture
def control_plane(monkeypatch):
    from services import output_ownership

    monkeypatch.setattr(output_ownership, "settings", SimpleNamespace(
        DEPLOYMENTS_TABLE_NAME=f"{CONTROL}-deployments", AWS_REGION=REGION,
        SERVICE_APPROVAL_AGENT_RUNTIME_ARN=arn(SERVICE_RUNTIME)))


@pytest.mark.parametrize("runtime_id", CONTROL_RUNTIMES, ids=["underscore", "hyphen", "approval-agent"])
def test_a_control_plane_runtime_is_no_deployments_even_unrecorded(world, control_plane, logs, invoked, runtime_id):
    seed(world, "att", outputs={"runtime_arn": arn(runtime_id), "agentcore_runtime_id": runtime_id,
                                "agentcore_log_group_name": log_group(runtime_id)})

    refused(world.http.get("/deployments/att/runtime-logs"))
    refused(world.http.post("/deployments/att/test", json={"payload": {}}))
    assert logs == [] and invoked == []


def test_a_control_plane_bucket_is_no_data_bucket(world, control_plane, puts):
    seed(world, "att", outputs={"s3_data_bucket": f"{CONTROL}-x-data-agentcore-cccccccc"})

    refused(upload(world, "att"))
    assert puts == []


def test_the_success_hook_leaves_control_plane_runtimes_alone(world, monkeypatch):
    seed(world, "att", outputs={"runtime_arn": arn(CONTROL_RUNTIMES[0])}, scope_use_case_id="uc-a1b2c3d4e5")
    hook = load_hook(monkeypatch)
    monkeypatch.setattr(hook, "DEPLOYMENTS_TABLE", f"{CONTROL}-deployments")
    record = world.deployments.get_item(Key={"pk": "DEPLOY#att", "sk": "META"})["Item"]

    assert hook._owns_runtime(record, arn(CONTROL_RUNTIMES[0])) is False
    assert hook._owns_runtime(record, arn(OWN_ID)) is True


# --- the success hook, which runs outside the backend ----------------------------------


HOOK = Path(__file__).resolve().parents[2] / "infrastructure/modules/deployment_success_hook/lambda_src/index.py"


def load_hook(monkeypatch):
    monkeypatch.setenv("AGENT_REGISTRY_ID", "r-1")
    monkeypatch.setenv("DEPLOYMENTS_TABLE_NAME", "deployments")
    monkeypatch.setenv("AWS_REGION", REGION)
    spec = importlib.util.spec_from_file_location("success_hook_ownership_under_test", HOOK)
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    return hook


def hook_tags(world, monkeypatch, record):
    hook = load_hook(monkeypatch)
    control = MagicMock()
    make = hook.boto3.client
    monkeypatch.setattr(hook.boto3, "client",
                        lambda s, **kw: control if s == "bedrock-agentcore-control" else make(s, **kw))
    item = world.deployments.get_item(Key={"pk": f"DEPLOY#{record}", "sk": "META"})["Item"]
    hook._tag_runtime_with_use_case(item)
    return [c.kwargs["resourceArn"] for c in control.tag_resource.call_args_list]


@pytest.mark.parametrize("value", FOREIGN[:3], ids=["theirs", "account", "region"])
def test_the_success_hook_does_not_tag_a_foreign_runtime(world, monkeypatch, value):
    seed(world, "att", outputs={"runtime_arn": value}, scope_use_case_id="uc-a1b2c3d4e5")

    assert hook_tags(world, monkeypatch, "att") == []


def test_the_success_hook_tags_its_own_runtime(world, monkeypatch):
    seed(world, "att", outputs={"runtime_arn": arn(OWN_ID)}, scope_use_case_id="uc-a1b2c3d4e5")

    assert hook_tags(world, monkeypatch, "att") == [arn(OWN_ID)]


@pytest.mark.parametrize("outputs", [{"runtime_arn": arn(VICTIM_ID)}, {"agentcore_runtime_id": VICTIM_ID}],
                         ids=["arn", "id"])
def test_the_success_hook_does_not_publish_a_foreign_runtime(world, monkeypatch, outputs):
    seed(world, "att", outputs=outputs)
    hook = load_hook(monkeypatch)
    published = []
    monkeypatch.setattr(hook, "_reg", SimpleNamespace(
        create_registry_record=lambda **kw: published.append(kw) or {}))

    hook._publish(world.deployments.get_item(Key={"pk": "DEPLOY#att", "sk": "META"})["Item"])

    data = json.loads(published[0]["descriptors"]["custom"]["data"])
    assert (data["runtime"], data["runtime_ref"]) == ("deployment", "att")
