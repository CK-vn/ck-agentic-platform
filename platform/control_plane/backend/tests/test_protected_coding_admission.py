"""Synthetic approval, authenticated readback and running-fleet regressions."""

import json
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
from api.routes import llm_gateway, secure_integrations
from botocore.exceptions import ClientError
from core import aws_clients, rbac
from core.rbac import Role
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from moto import mock_aws
from secure import approval_review, commands, registry_gate
from secure import protected_routes as protected
from secure.clients import HttpResponse, litellm
from secure.contracts import IntegrationBinding
from secure.registry import (
    PARTITION_KEY,
    DynamoIntegrationStore,
    IntegrationRegistry,
    StoreError,
)
from secure_gate_fakes import fake_request, policy
from services import govern_coding_gateway as cg
from services import govern_coding_service as coding
from test_govern_coding_gateway import _gateway, _generated, _register, _request, pilot  # noqa: F401
from test_secure_discovery_inputs import OTHER_TG, TG, private_aws, private_record  # noqa: F401
from test_secure_key_lifecycle import AUTO, MASTER, NOW, OTHER, OWNER, _json, env  # noqa: F401

DIGEST = "sha256:" + "a" * 64
VERSION = "0.180.0"
GUARDRAIL = {"scope": "global", "scope_id": "gateway", "guardrail_id": "test-guardrail", "numeric_version": 4,
             "revision": 7, "mode": "enforce", "input_enabled": True, "output_enabled": True}
SESSION = "00000000000040008000000000000001"


class Fleet:
    def __init__(self, binding):
        self.binding = binding
        self.service_name = binding.service_arn.rsplit("/", 1)[-1]
        ecs_arn = binding.cluster_arn.split(":cluster/")[0]
        cluster_name = binding.cluster_arn.split("/")[-1]
        self.arns = [f"{ecs_arn}:task/{cluster_name}/{'0' * 31}{i}" for i in (1, 2)]
        self.definition = f"{ecs_arn}:task-definition/proxy:3"
        self.group = "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/proxy/abc123"
        self.deployment = "ecs-svc/test-deployment"
        self.config_version = 9
        self.config_text = "model_list: []\n"
        self.calls = []
        self.marker = {}
        self.image_digests = [DIGEST, DIGEST]
        self.sticky = False
        self.extra_target = False
        self.on_readback = lambda: None
        self.http_status = 200

    def client(self, service, region):
        assert service in {"ecs", "elbv2", "ssm", "secretsmanager"} and region == self.binding.region
        return self

    def get_secret_value(self, *, SecretId):
        assert SecretId == self.binding.master_secret_arn
        return {"SecretString": MASTER}

    def get_parameter(self, *, Name):
        assert Name == self.binding.config_parameter_arn
        return {"Parameter": {"Version": self.config_version, "Value": self.config_text}}

    def describe_services(self, *, cluster, services):
        assert cluster == self.binding.cluster_arn and services == [self.binding.service_arn]
        return {"services": [{"clusterArn": cluster, "serviceArn": services[0], "serviceName": self.service_name,
                              "status": "ACTIVE", "desiredCount": 2, "runningCount": 2, "pendingCount": 0,
                              "taskDefinition": self.definition, "deployments": [
                                  {"id": self.deployment, "status": "PRIMARY", "rolloutState": "COMPLETED"}],
                              "loadBalancers": [{"targetGroupArn": self.group, "containerPort": 4000,
                                                 "containerName": "litellm"}]}]}

    def list_tasks(self, *, cluster, serviceName, desiredStatus):
        assert cluster == self.binding.cluster_arn and serviceName == self.service_name and desiredStatus == "RUNNING"
        return {"taskArns": self.arns}

    def describe_tasks(self, *, cluster, tasks):
        assert cluster == self.binding.cluster_arn and tasks == self.arns
        return {"tasks": [
            {"taskArn": arn, "clusterArn": cluster, "group": f"service:{self.service_name}",
             "taskDefinitionArn": self.definition, "lastStatus": "RUNNING", "desiredStatus": "RUNNING",
             "containers": [{"name": "litellm", "lastStatus": "RUNNING", "imageDigest": digest,
                             "networkInterfaces": [{"privateIpv4Address": f"10.2.0.{index}"}]}]}
            for index, (arn, digest) in enumerate(zip(tasks, self.image_digests), start=1)
        ]}

    def describe_target_health(self, *, TargetGroupArn):
        assert TargetGroupArn == self.group
        targets = [{"Target": {"Id": f"10.2.0.{i}", "Port": 4000}, "TargetHealth": {"State": "healthy"}}
                   for i in (1, 2)]
        if self.extra_target:
            targets.append({"Target": {"Id": "10.2.0.3", "Port": 4000}, "TargetHealth": {"State": "draining"}})
        return {"TargetHealthDescriptions": targets}

    def readback(self, method, url, *, headers, **_limits):
        endpoint = urlsplit(url)
        assert method == "GET" and endpoint.netloc == urlsplit(self.binding.gateway_endpoint).netloc
        assert endpoint.path == "/ck/protected-readiness" and headers["Authorization"] == f"Bearer {MASTER}"
        assert headers["Cache-Control"] == "no-store" and endpoint.scheme == "https"
        nonce, = parse_qs(endpoint.query)["nonce"]
        task = self.arns[0 if self.sticky else len(self.calls) % 2]
        assert nonce not in self.calls
        self.calls.append(nonce)
        self.on_readback()
        if self.http_status != 200:
            return HttpResponse(self.http_status)
        return _json({"nonce": nonce, "task_arn": task, "guardrail_id": GUARDRAIL["guardrail_id"],
                      "guardrail_version": 4, "guardrail_revision": 7, "mode": "enforce",
                      "protocols": ["openai_responses", "anthropic_messages"],
                      "config_sha256": sha256(self.config_text.encode()).hexdigest(), **self.marker})


@pytest.fixture
def bank(pilot, monkeypatch, private_aws):  # noqa: F811 - imported pytest fixtures
    pilot.fleet = Fleet(pilot.a)
    pilot.fleet.group = TG
    pilot.qualification = protected.Qualification(
        integration_id=pilot.a.id, protocol="openai_responses", model_alias="nova-lite", client_version=VERSION,
        image_digest=DIGEST, guardrail_id=GUARDRAIL["guardrail_id"], guardrail_version=4, guardrail_revision=7,
        config_version=9, config_sha256=sha256(pilot.fleet.config_text.encode()).hexdigest(),
        task_definition_arn=pilot.fleet.definition, rehearsed_at=NOW, rehearsal_result="passed",
    )
    pilot.a = pilot.a.updated(verified_at=NOW, guardrail_bindings=[GUARDRAIL])
    pilot.gateway = _gateway(pilot, now=lambda: pilot.clock[0], CK_CODING_REQUIRE_PROTECTED_GATEWAY="true")
    _register(pilot, pilot.a)
    monkeypatch.setattr(cg, "get_coding_gateway", lambda: pilot.gateway)
    pilot.private_ingress = private_aws
    pilot.deployment = private_record(True)
    pilot.deployment["outputs"].update(
        gateway_endpoint=pilot.a.gateway_endpoint, cluster_arn=pilot.a.cluster_arn,
        service_arn=pilot.a.service_arn, config_parameter_arn=pilot.a.config_parameter_arn,
        master_key_secret_arn=pilot.a.master_secret_arn,
    )
    private_aws.alias["Name"] = urlsplit(pilot.a.gateway_endpoint).hostname + "."
    pilot.deployment_table = Mock(spec=["get_item"])
    pilot.deployment_table.get_item.side_effect = lambda **kw: {"Item": pilot.deployment} if pilot.deployment else {}
    dynamodb = Mock(spec=["Table"])
    dynamodb.Table.return_value = pilot.deployment_table
    monkeypatch.setattr(aws_clients, "resource", lambda service, region: dynamodb)
    private_aws.clients["elbv2"].describe_target_health.side_effect = lambda **kw: pilot.fleet.describe_target_health(**kw)

    def aws_client(service, region):
        if service in ("elbv2", "route53"):
            return private_aws.clients[service]
        return pilot.fleet.client(service, region)

    monkeypatch.setattr(aws_clients, "client", aws_client)
    pilot.session_rows = {}

    def session(session_id):
        if session_id not in pilot.session_rows:
            raise coding.CodingError(404, "session_not_found")
        return pilot.session_rows[session_id]

    monkeypatch.setattr(coding.CodingService, "from_env", lambda: SimpleNamespace(session=session))
    monkeypatch.setattr(litellm, "default_transport", pilot.fleet.readback)
    return pilot


def _approved(bank, **changes):
    evidence = bank.qualification.model_copy(update=changes)
    approved = protected.ApprovedQualification(evidence=evidence, binding_identity=protected.binding_identity(bank.a),
                                                approval_id="cmd-" + "1" * 32)
    _register(bank, bank.a.updated(protected_qualifications={"openai_responses": approved}))
    return approved


def _issue(bank, *, harness="codex-cli", client_version=VERSION, row_fields=None, binding_fields=None):
    request = replace(_request(session=SESSION, harness=harness), client_version=client_version)
    binding = bank.gateway.reserve(request)
    bank.session_rows[SESSION] = {
        "session_id": SESSION, "state": "issuing", "issue_open": True, "model_route": "gateway",
        "owner": request.developer, "harness": harness, "version": client_version,
        "binding": {**binding.to_dict(), **(binding_fields or {})},
        **(row_fields or {}),
    }
    return bank.gateway.issue(request, binding)


def test_bank_exact_tuple_all_serving_tasks_and_recheck_after_claim(bank):
    _approved(bank)
    assert bank.gateway.readiness("codex-cli", VERSION).ready
    assert len(bank.fleet.calls) == 2

    def assert_claimed():
        row, = bank.gate.table.rows.values()
        assert row["execution_state"] == commands.EXEC_CLAIMED and not _generated(bank)

    bank.fleet.on_readback = assert_claimed
    grant = _issue(bank)
    assert len(bank.fleet.calls) == 4 and len(_generated(bank)) == 1
    reads = bank.deployment_table.get_item.call_args_list
    assert len(reads) == 4  # Before and after both readiness and claimed issuance.
    for call in reads:
        assert call.kwargs["Key"] == {"pk": f"DEPLOY#{bank.a.gateway_id}", "sk": "META"}
        assert call.kwargs["ConsistentRead"] is True
        assert call.kwargs["ProjectionExpression"]
    assert bank.private_ingress.clients["elbv2"].describe_rules.call_count == 4
    assert grant.binding.guardrail_revision == GUARDRAIL["revision"]
    metadata = _generated(bank)[0]["body"]["metadata"]
    assert metadata["ck_coding_session_id"] == SESSION
    assert metadata["ck_coding_model_alias"] == grant.binding.model
    assert metadata["ck_managed"] is True and metadata["ck_integration_id"] == bank.a.id
    bank.fleet.http_status = 503
    bank.deployment = None
    assert bank.gateway.revoke(grant.binding).state == "Confirmed"
    assert bank.deployment_table.get_item.call_count == len(reads)


@pytest.mark.parametrize("drift", ["missing_row", "wrong_deployment", "wrong_endpoint", "wrong_service",
                                   "public_ingress", "wrong_target_group", "wrong_dns"])
def test_bank_key_issuance_rejects_missing_or_drifted_provenance(bank, drift):
    _approved(bank)
    assert bank.gateway.readiness("codex-cli", VERSION).ready

    if drift == "missing_row":
        bank.deployment = None
    elif drift == "wrong_deployment":
        bank.deployment["deployment_id"] = "gw-other"
    elif drift == "wrong_endpoint":
        bank.deployment["outputs"]["gateway_endpoint"] = "https://other.example.test"
    elif drift == "wrong_service":
        bank.deployment["outputs"]["service_arn"] = bank.a.service_arn + "-other"
    elif drift == "public_ingress":
        bank.deployment["outputs"]["ingress_mode"] = "cloudfront"
    elif drift == "wrong_target_group":
        bank.private_ingress.rules[1]["Actions"][0]["TargetGroupArn"] = OTHER_TG
    else:
        bank.private_ingress.alias["AliasTarget"]["DNSName"] = "wrong.example.test."

    with pytest.raises(cg.CodingGatewayError, match="protected_ingress_unconfirmed"):
        _issue(bank)
    assert len(bank.fleet.calls) == 2 and not _generated(bank)
    assert bank.lite.paths() == ["/v1/models"]  # Readiness only, before the route drifted.


@pytest.mark.parametrize("drift", ["listener", "deployment"])
def test_drift_during_readback_prevents_bank_key_issuance(bank, drift):
    _approved(bank)

    def change_route():
        if drift == "listener":
            bank.private_ingress.rules[1]["Actions"][0]["TargetGroupArn"] = OTHER_TG
        else:
            bank.deployment = None

    bank.fleet.on_readback = change_route
    with pytest.raises(cg.CodingGatewayError, match="protected_ingress_unconfirmed"):
        _issue(bank)
    assert len(bank.fleet.calls) == 2 and not _generated(bank)
    assert not bank.lite.paths()


def test_bank_uses_the_target_group_of_the_sampled_ecs_service(bank):
    _approved(bank)
    bank.fleet.group = OTHER_TG
    assert bank.gateway.readiness("codex-cli", VERSION).code == "protected_ingress_unconfirmed"
    bank.private_ingress.clients["elbv2"].describe_target_groups.assert_called_once_with(TargetGroupArns=[OTHER_TG])
    assert not bank.fleet.calls and not _generated(bank)


@pytest.mark.parametrize("row_fields,binding_fields", [
    ({"state": "revoke_pending"}, {}),
    ({"owner": OTHER}, {}),
    ({"version": "wrong-version"}, {}),
    ({"session_id": "00000000000040008000000000000002"}, {}),
    ({}, {"model": "nova-micro"}),
    ({}, {"reserved_at": "2026-01-01T00:00:00Z"}),
    ({}, {"guardrail_revision": 99}),
])
def test_protected_executor_checks_persisted_session_before_writing(bank, row_fields, binding_fields):
    _approved(bank)
    with pytest.raises(cg.CodingGatewayError, match="protected_session_mismatch"):
        _issue(bank, row_fields=row_fields, binding_fields=binding_fields)
    assert not _generated(bank)


def test_protected_executor_refuses_a_missing_session(bank):
    _approved(bank)
    request = replace(_request(session=SESSION, harness="codex-cli"), client_version=VERSION)
    with pytest.raises(cg.CodingGatewayError, match="protected_session_mismatch"):
        bank.gateway.issue(request, bank.gateway.reserve(request))
    assert not _generated(bank)


def test_protected_executor_does_not_write_if_its_lease_cannot_be_verified(bank, monkeypatch):
    _approved(bank)

    def lost_lease(*args):
        raise commands.AlreadyClaimed("lease lost")

    monkeypatch.setattr(commands, "verify_executed", lost_lease)
    with pytest.raises(cg.CodingGatewayError, match="already_claimed"):
        _issue(bank)
    assert not _generated(bank)


def test_protected_open_session_persists_only_the_verified_revision(bank, monkeypatch):
    _approved(bank)
    monkeypatch.setenv("CODING_PILOT_SUBJECTS", OWNER)
    monkeypatch.delenv("CK_CODING_PAUSE_ISSUANCE", raising=False)
    with mock_aws():
        table = boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="protected-sessions", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
        )
        service = coding.CodingService(table, "bank")
        monkeypatch.setattr(coding.CodingService, "from_env", lambda: service)
        service.publish("pilot", {
            "expected_version": 0, "harnesses": ["codex-cli"], "models": ["nova-lite"], "mcp_enabled": False,
        }, OTHER)
        code = service.create_enrollment(OWNER, "synthetic laptop")["code"]
        device = service.exchange(code, service.pending_enrollment(code))
        result = service.open_session(service.authenticate_device(device["device_token"]), "codex-cli", VERSION)

        row = service.session(result["session_id"], OWNER)
        sent = _generated(bank)[0]["body"]["metadata"]
        assert row["state"] == "active" and row["binding"]["guardrail_revision"] == GUARDRAIL["revision"]
        assert sent["ck_coding_session_id"] == row["session_id"] == row["binding"]["session_id"]
        assert sent["ck_coding_model_alias"] == row["binding"]["model"]
        assert result["model_gateway"]["api_key"] not in json.dumps(row)
        assert "guardrail_revision" not in result


@pytest.mark.parametrize("field,value,reason", [
    ("integration_id", "sec-0000000000000000", "protected_qualification_missing"),
    ("client_version", "other version", "protected_qualification_mismatch"),
    ("model_alias", "other-alias", "protected_qualification_mismatch"),
    ("protocol", "anthropic_messages", "protected_qualification_missing"),
    ("image_digest", "sha256:" + "b" * 64, "protected_image_mismatch"),
    ("guardrail_revision", 8, "protected_guardrail_mismatch"),
    ("guardrail_version", 5, "protected_guardrail_mismatch"),
    ("config_version", 10, "protected_config_mismatch"),
    ("config_sha256", "b" * 64, "protected_config_mismatch"),
])
def test_rehearsal_tuple_mismatch_denies_readiness_and_issuance(bank, field, value, reason):
    _approved(bank, **{field: value})
    assert bank.gateway.readiness("codex-cli", VERSION).code == reason
    with pytest.raises(cg.CodingGatewayError, match=reason):
        _issue(bank)
    assert not _generated(bank)


@pytest.mark.parametrize("field,value,reason", [
    ("mode", "observe", "protected_mode_not_enforcing"),
    ("guardrail_revision", 8, "protected_observation_mismatch"),
    ("guardrail_version", 5, "protected_observation_mismatch"),
    ("protocols", ["anthropic_messages"], "protected_observation_mismatch"),
    ("config_sha256", "b" * 64, "protected_config_mismatch"),
    ("nonce", "replayed", "protected_observation_mismatch"),
    ("task_arn", "other-task", "protected_observation_mismatch"),
    ("status", "healthy", "protected_observation_unavailable"),
])
def test_readback_must_show_effective_protection_on_the_bound_task(bank, field, value, reason):
    _approved(bank)
    bank.fleet.marker[field] = value
    assert bank.gateway.readiness("codex-cli", VERSION).code == reason
    with pytest.raises(cg.CodingGatewayError, match=reason):
        _issue(bank)
    assert not _generated(bank)


@pytest.mark.parametrize("field,value,reason", [
    ("http_status", 404, "protected_observation_unavailable"),
    ("http_status", 403, "protected_observation_unavailable"),
    ("image_digests", [DIGEST, "sha256:" + "b" * 64], "protected_image_mismatch"),
    ("extra_target", True, "protected_fleet_unsettled"),
    ("sticky", True, "protected_observation_incomplete"),
])
def test_partial_or_unauthenticated_fleet_denies_issuance(bank, field, value, reason):
    _approved(bank)
    setattr(bank.fleet, field, value)
    assert bank.gateway.readiness("codex-cli", VERSION).code == reason
    with pytest.raises(cg.CodingGatewayError, match=reason):
        _issue(bank)
    assert "/v1/models" not in bank.lite.paths()
    assert not _generated(bank)


def test_protected_readiness_and_issuance_list_models_only_after_observation(bank):
    _approved(bank)
    paths_during_readback = []
    bank.fleet.on_readback = lambda: paths_during_readback.append(bank.lite.paths())

    assert bank.gateway.readiness("codex-cli", VERSION).ready
    assert paths_during_readback == [[], []]
    assert bank.lite.paths() == ["/v1/models"]
    assert bank.lite.calls[0]["auth"] == f"Bearer {MASTER}"

    paths_during_readback.clear()
    _issue(bank)

    assert paths_during_readback == [["/v1/models"], ["/v1/models"]]
    assert bank.lite.paths() == ["/v1/models", "/v1/models", "/key/generate"]
    assert bank.lite.calls[1]["auth"] == f"Bearer {MASTER}"


def test_protected_issuance_rechecks_freshness_after_model_lookup(bank, monkeypatch):
    _approved(bank)
    runtime = cg.routes._runtime()
    original_client = runtime.litellm

    def slow_models(binding):
        client = original_client(binding)
        original_list = client.list_models

        def list_models():
            result = original_list()
            bank.clock[0] = NOW + protected.OBSERVATION_TTL
            return result

        monkeypatch.setattr(client, "list_models", list_models)
        return client

    monkeypatch.setattr(runtime, "litellm", slow_models)

    with pytest.raises(cg.CodingGatewayError, match="protected_observation_stale"):
        _issue(bank)

    assert len(bank.fleet.calls) == 2
    assert bank.lite.paths() == ["/v1/models"]


def test_protected_issuance_refuses_a_model_withdrawn_after_readiness(bank):
    _approved(bank)
    assert bank.gateway.readiness("codex-cli", VERSION).ready
    bank.lite.served = ["nova-micro"]

    with pytest.raises(cg.CodingGatewayError, match="model_not_served"):
        _issue(bank)

    assert len(bank.fleet.calls) == 4
    assert bank.lite.paths() == ["/v1/models", "/v1/models"]


def test_qualification_required_for_both_clients_but_legacy_records_and_kiro_still_work(bank):
    for harness in ("claude-code", "codex-cli"):
        assert bank.gateway.readiness(harness, VERSION).code == "protected_qualification_missing"
        with pytest.raises(cg.CodingGatewayError, match="protected_qualification_missing"):
            _issue(bank, harness=harness)
    assert bank.gateway.readiness("kiro-cli", VERSION).model_route == "native"
    legacy = _gateway(bank)
    assert legacy.readiness("claude-code").ready and not bank.fleet.calls
    assert legacy.readiness("codex-cli").code == "route_refused_by_guardrail"
    assert not bank.deployment_table.get_item.called


def test_claude_can_issue_with_its_own_messages_qualification(bank):
    evidence = bank.qualification.model_copy(update={"protocol": "anthropic_messages", "model_alias": "nova-micro",
                                                      "client_version": "2.1.0"})
    approval = protected.ApprovedQualification(evidence=evidence, binding_identity=protected.binding_identity(bank.a),
                                                approval_id="cmd-" + "2" * 32)
    _register(bank, bank.a.updated(protected_qualifications={"anthropic_messages": approval}))
    assert _issue(bank, harness="claude-code", client_version=evidence.client_version).model == "nova-micro"
    assert not bank.gateway.readiness("codex-cli", VERSION).ready


def test_runtime_snapshot_expires_at_the_ttl_boundary(bank):
    _approved(bank)
    bank.fleet.on_readback = lambda: bank.clock.__setitem__(0, NOW + protected.OBSERVATION_TTL)
    assert bank.gateway.readiness("codex-cli", VERSION).code == "protected_observation_stale"


def test_serving_fleet_changes_during_readback(bank):
    _approved(bank)
    bank.fleet.on_readback = lambda: setattr(bank.fleet, "deployment", "ecs-svc/replaced")
    with pytest.raises(cg.CodingGatewayError, match="protected_fleet_unsettled"):
        _issue(bank)
    assert not _generated(bank)


def test_denied_aws_fleet_reads_cannot_be_replaced_by_runtime_success(bank, monkeypatch):
    _approved(bank)

    def deny(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeTargetHealth")

    monkeypatch.setattr(bank.fleet, "describe_target_health", deny)
    assert bank.gateway.readiness("codex-cli", VERSION).code == "protected_fleet_unavailable"
    assert not bank.fleet.calls and not _generated(bank)


def test_same_scope_policy_change_after_claim_denies_key_generation(bank):
    _approved(bank)
    create = bank.gate.policies.policies[0]
    bank.fleet.on_readback = lambda: create.update(updated_at=(NOW + timedelta(hours=1)).isoformat())
    with pytest.raises(cg.CodingGatewayError, match="policy_changed"):
        _issue(bank)
    assert not _generated(bank)


@pytest.fixture
def qualify(bank, monkeypatch):
    app = FastAPI()
    app.include_router(secure_integrations.router)
    registry = cg.routes._registry()
    app.dependency_overrides[secure_integrations.get_registry] = lambda: registry
    monkeypatch.setattr(registry_gate, "registry_provider", lambda: registry)
    monkeypatch.setattr(rbac, "_extract_role", lambda _: Role.ADMIN)
    client = TestClient(app)

    def submit(**extra):
        return client.post(f"/secure/integrations/{bank.a.id}/verify-protected-route",
                           headers={"x-test-principal": OWNER}, json={"expected_version": 1,
                               "qualification": bank.qualification.model_dump(mode="json"), **extra})

    return submit


def test_secure_verify_publishes_only_with_independent_approval_and_live_evidence(bank, qualify):
    response = qualify()
    assert response.status_code == 202, response.text
    intent_id = response.json()["approval_request_id"]
    assert not bank.fleet.calls and not bank.store.put_calls
    row = commands.get_intent(intent_id).row
    assert "review" not in approval_review.row_for(row, Role.VIEWER)
    review = approval_review.row_for(row, Role.ADMIN)["review"]
    assert DIGEST in str(review["fields"]) and bank.qualification.task_definition_arn not in str(review)
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(commands.Actor(OWNER, Role.ADMIN), intent_id, "approve")
    commands.cast_vote(commands.Actor(OTHER, Role.ADMIN), intent_id, "approve")
    commands.dispatch(intent_id)
    stored = cg.routes._registry().get_binding(bank.a.id)
    assert stored.binding_version == 2
    approved = stored.protected_qualifications["openai_responses"]
    assert approved.approval_id == intent_id and approved.evidence == bank.qualification
    assert len(bank.fleet.calls) == 2


def test_secure_verify_refuses_operator_observations_and_stale_targets(bank, qualify):
    assert qualify(runtime_observation={"mode": "enforce"}).status_code == 422
    assert qualify(expected_version=99).status_code == 409
    assert not bank.gate.table.rows and not bank.store.put_calls and not bank.fleet.calls


def test_secure_verify_cannot_publish_when_runtime_is_unavailable(bank, qualify):
    response = qualify()
    intent_id = response.json()["approval_request_id"]
    commands.cast_vote(commands.Actor(OTHER, Role.ADMIN), intent_id, "approve")
    bank.fleet.http_status = 404
    with pytest.raises(commands.DefinitiveFailure, match="protected_observation_unavailable"):
        commands.dispatch(intent_id)
    assert not bank.store.put_calls


def test_secure_verify_denies_autoapproval_even_through_command_dispatch(bank, qualify):
    bank.gate.policies.policies.append(policy(resource_kind="integration", action_pattern="qualify_protected_route",
                                              mode="auto_approve"))
    response = qualify()
    assert response.status_code == 409 and response.json()["detail"]["code"] == "protected_approval_required"
    intent_id, = bank.gate.table.rows
    with pytest.raises(commands.DefinitiveFailure, match="protected_approval_required"):
        commands.dispatch(intent_id)
    assert not bank.store.put_calls and not bank.fleet.calls


def test_secure_verify_cannot_publish_when_binding_moves_during_readback(bank, qualify):
    response = qualify()
    intent_id = response.json()["approval_request_id"]
    commands.cast_vote(commands.Actor(OTHER, Role.ADMIN), intent_id, "approve")
    changed = bank.a.updated(binding_version=2, desired_revision=10)
    bank.fleet.on_readback = lambda: _register(bank, changed)
    with pytest.raises(commands.DefinitiveFailure, match="requires_new_approval"):
        commands.dispatch(intent_id)
    assert not bank.store.put_calls


def test_dynamo_qualification_is_a_versioned_sibling_and_legacy_binding_can_revoke(bank, monkeypatch):
    import boto3
    from moto import mock_aws

    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name=bank.a.region)
        table = ddb.create_table(
            TableName="secure-integrations", BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        )
        store = DynamoIntegrationStore(table)
        registry = IntegrationRegistry(store, now=lambda: NOW)
        key = {"pk": PARTITION_KEY, "sk": bank.a.id}
        store.put(bank.a)
        before = table.get_item(Key=key)["Item"]
        published = registry.publish_protected_qualification(bank.a.id, _approved(bank), expected_version=1)
        after = table.get_item(Key=key)["Item"]

        for item in (before, after):
            legacy = json.loads(item["binding_json"])
            assert set(legacy) == set(IntegrationBinding.model_fields) - {"protected_qualifications"}
            assert legacy["binding_version"] == item["binding_version"]
        assert "protected_qualifications_json" not in before
        envelope = json.loads(after["protected_qualifications_json"])
        assert envelope["schema_version"] == 1 and envelope["binding_version"] == after["binding_version"] == 2
        assert registry.get_binding(bank.a.id) == published

        # A stale concurrent write cannot replace either the binding or its qualification.
        with pytest.raises(StoreError, match="store_conflict"):
            store.put(bank.a.updated(binding_version=2))
        assert table.get_item(Key=key)["Item"] == after

        monkeypatch.setattr(llm_gateway, "_registry", lambda: registry)
        grant = _issue(bank)

        class LegacyStore(DynamoIntegrationStore):
            @staticmethod
            def _record(item):
                return {"id": item["sk"], "binding_json": item["binding_json"]}

        legacy_registry = IntegrationRegistry(LegacyStore(table), now=lambda: NOW)
        assert not legacy_registry.get_binding(bank.a.id).protected_qualifications
        monkeypatch.setattr(llm_gateway, "_registry", lambda: legacy_registry)
        assert _gateway(bank).revoke(grant.binding).state == "Confirmed"


@pytest.mark.parametrize("damage", ["invalid_json", "stale", "unknown_schema", "item_version", "inline_only"])
def test_unusable_qualification_metadata_cannot_authorize_issuance(bank, damage):
    approved = _approved(bank)
    grant = _issue(bank)
    record = bank.store.items[bank.a.id]
    attribute = "protected_qualifications_json"
    envelope = json.loads(record[attribute])
    if damage == "invalid_json":
        record[attribute] = "{"
    elif damage == "stale":
        record["binding_json"] = bank.a.updated(binding_version=2).model_dump_json(exclude={"protected_qualifications"})
        record["binding_version"] = 2
    elif damage == "unknown_schema":
        record[attribute] = json.dumps({**envelope, "schema_version": 2})
    elif damage == "item_version":
        record["binding_version"] = 2
    else:
        del record[attribute]
        record["binding_json"] = bank.a.updated(protected_qualifications={"openai_responses": approved}).model_dump_json()

    bank.fleet.calls.clear()
    assert bank.gateway.readiness("codex-cli", VERSION).code == "protected_qualification_missing"
    request = replace(_request(session="another-session", harness="codex-cli"), client_version=VERSION)
    with pytest.raises(cg.CodingGatewayError, match="protected_qualification_missing"):
        bank.gateway.issue(request, bank.gateway.reserve(request))
    assert len(_generated(bank)) == 1 and not bank.fleet.calls
    assert bank.gateway.revoke(grant.binding).state == "Confirmed"


def test_console_cannot_rotate_a_coding_session_key_even_with_a_preexisting_intent(bank):
    _approved(bank)
    grant = _issue(bank)
    key_id = grant.binding.key_id
    bank.gate.policies.policies.append(AUTO)
    count = len(bank.gate.table.rows)
    with pytest.raises(HTTPException) as denied:
        llm_gateway.rotate_binding_key(bank.a.id, key_id, fake_request(OWNER), "rotate-session-01", Role.OPERATOR)
    assert denied.value.status_code == 403 and denied.value.detail["code"] == "coding_key_rotation_forbidden"
    assert len(bank.gate.table.rows) == count

    payload = {"op": "rotate", "integration_id": bank.a.id, "key_id": key_id, "owner": OWNER,
               "write_only_fields": [llm_gateway.KEY_RECIPIENT]}
    intent = commands.prepare_command(
        commands.Actor(OWNER, Role.OPERATOR), llm_gateway.KEY_ROTATE_ACTION, f"{bank.a.id}/{key_id}",
        llm_gateway._key_revision(payload), "old-rotate-session-01", payload=payload,
    )
    with pytest.raises(commands.DefinitiveFailure) as blocked:
        commands.dispatch(intent.intent_id, transient={llm_gateway.KEY_RECIPIENT: True})
    assert blocked.value.result["code"] == "coding_key_rotation_forbidden"
    assert len(_generated(bank)) == 1 and "/key/delete" not in bank.lite.paths()
    assert bank.gateway.revoke(grant.binding).state == "Confirmed"
