"""The AWS-backed discovery inputs, against stubbed clients. Nothing here reaches AWS."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from botocore.exceptions import ClientError

from secure.clients.langfuse import fetch_project_id
from secure.clients.litellm import LiteLLMClient
from secure.registry import (
    AwsDeploymentSource, AwsInventory, EcsMatch, FoundationLangfuseDirectory, IntegrationRegistry, RegistryError, Rollout,
)
from secure_fixtures import ACCOUNT, NOW, FakeStore, FakeTransport, json_response, make_binding
from test_secure_registry import record

ALPHA = make_binding("gw-alpha")


def svc_arn(name, cluster="gw-alpha-cluster", region="us-east-1"):
    return f"arn:aws:ecs:{region}:{ACCOUNT}:service/{cluster}/{name}"


class Tagging:
    def __init__(self, arns, deny=False):
        self.arns, self.deny, self.filters = arns, deny, None

    def get_paginator(self, op):
        assert op == "get_resources"
        return self

    def paginate(self, **kw):
        self.filters = kw
        if self.deny:
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "GetResources")
        return [{"ResourceTagMappingList": [{"ResourceARN": a} for a in self.arns]}]


def aws(arns, *, lb_dns="alb.internal.example", origin="alb.internal.example", deny=False, host="gw-alpha.gateway.example.com"):
    ecs = SimpleNamespace(describe_services=lambda cluster, services: {"services": [{
        "serviceArn": services[0], "clusterArn": f"arn:aws:ecs:us-east-1:{ACCOUNT}:cluster/{cluster}",
        "loadBalancers": [{"targetGroupArn": "tg-arn"}]}]})
    elb = SimpleNamespace(
        describe_target_groups=lambda TargetGroupArns: {"TargetGroups": [{"LoadBalancerArns": ["lb-arn"]}]},
        describe_load_balancers=lambda LoadBalancerArns: {"LoadBalancers": [{"DNSName": lb_dns}]},
    )
    cf = SimpleNamespace(get_distribution=lambda Id: {"Distribution": {"DomainName": "d1.cloudfront.example", "DistributionConfig": {
        "Aliases": {"Items": [host]}, "Origins": {"Items": [{"DomainName": origin}]}}}})
    tagging = Tagging(arns, deny)
    clients = {"resourcegroupstaggingapi": tagging, "ecs": ecs, "elbv2": elb, "cloudfront": cf}
    return AwsInventory(lambda service, region: clients[service]), tagging


REC = {**record("gw-alpha"), "outputs": {**record("gw-alpha")["outputs"], "alb_dns_name": "alb.internal.example", "cloudfront_distribution_id": "DIST1"}}


def test_inventory_resolves_one_tagged_service_when_the_endpoint_chain_confirms():
    inv, tagging = aws([svc_arn("svc-1")])
    match = inv.find_ecs_service(REC)
    assert isinstance(match, EcsMatch) and match.endpoint_confirmed and match.service_arn == svc_arn("svc-1")
    keys = {f["Key"]: f["Values"] for f in tagging.filters["TagFilters"]}
    assert keys == {"Module": ["llm-gateway"], "Project": ["llm-gateway"], "Environment": ["dev"]}
    assert tagging.filters["ResourceTypeFilters"] == ["ecs:service"]


def test_inventory_does_not_pick_between_two_confirmed_services_or_accept_an_unconfirmed_one():
    two, _ = aws([svc_arn("svc-1"), svc_arn("svc-2")])
    assert two.find_ecs_service(REC) == "ecs_service_ambiguous"
    wrong_alb, _ = aws([svc_arn("svc-1")], lb_dns="another.example")
    assert wrong_alb.find_ecs_service(REC) == "endpoint_unconfirmed"
    wrong_origin, _ = aws([svc_arn("svc-1")], origin="another.example")
    assert wrong_origin.find_ecs_service(REC) == "endpoint_unconfirmed"
    wrong_host, _ = aws([svc_arn("svc-1")], host="someone-else.example.com")
    assert wrong_host.find_ecs_service(REC) == "endpoint_unconfirmed"
    none, _ = aws([])
    assert none.find_ecs_service(REC) == "ecs_service_not_found"


def test_inventory_needs_the_record_outputs_to_confirm_and_maps_denial():
    bare = {**REC, "outputs": {"gateway_endpoint": REC["outputs"]["gateway_endpoint"]}}
    assert aws([svc_arn("svc-1")])[0].find_ecs_service(bare) == "endpoint_unconfirmed"
    assert aws([svc_arn("svc-1")], deny=True)[0].find_ecs_service(REC) == "inventory_denied"
    assert aws([])[0].find_ecs_service({**REC, "parameters": {}, "project_name": None}) == "inventory_tags_missing"


PRIVATE_HOST = "gateway.pilot.example.test"
VPC = "vpc-0123456789abcdef0"
ZONE = "Z0123456789EXAMPLE"
ALB = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/gateway/0123456789abcdef"
LISTENER = ALB.replace(":loadbalancer/", ":listener/") + "/1111111111111111"
TG = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:targetgroup/gateway/0123456789abcdef"
OTHER_TG = TG.replace("targetgroup/gateway/", "targetgroup/unexpected/")
CERT = f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/00000000-0000-0000-0000-000000000001"
OPS_CIDRS = ["10.22.0.0/24", "10.23.0.0/24"]
ARTIFACTS = {
    "ingress_mode": "private_alb",
    "gateway_endpoint": f"https://{PRIVATE_HOST}",
    "private_dns_zone_id": ZONE,
    "alb_arn": ALB,
    "alb_dns_name": "internal-gateway.us-east-1.elb.amazonaws.com",
    "private_certificate_arn": CERT,
    "vpc_id": VPC,
}


@pytest.fixture
def private_aws():
    from unittest.mock import Mock

    svc = {
        "status": "ACTIVE", "serviceArn": svc_arn("gw-alpha-svc"),
        "clusterArn": f"arn:aws:ecs:us-east-1:{ACCOUNT}:cluster/gw-alpha-cluster",
        "loadBalancers": [{"targetGroupArn": TG, "containerName": "litellm", "containerPort": 4000}],
    }
    group = {"TargetGroupArn": TG, "LoadBalancerArns": [ALB], "VpcId": VPC, "TargetType": "ip", "Port": 4000}
    lb = {"LoadBalancerArn": ALB, "DNSName": ARTIFACTS["alb_dns_name"], "VpcId": VPC,
          "Type": "application", "Scheme": "internal", "CanonicalHostedZoneId": "ZELBEXAMPLE"}
    zone = {"HostedZone": {"Config": {"PrivateZone": True}}, "VPCs": [{"VPCId": VPC, "VPCRegion": "us-east-1"}]}
    alias = {"Name": PRIVATE_HOST + ".", "Type": "A", "AliasTarget": {
        "DNSName": "dualstack." + lb["DNSName"] + ".", "HostedZoneId": lb["CanonicalHostedZoneId"]}}
    listener = {"ListenerArn": LISTENER, "Protocol": "HTTPS", "Port": 443, "Certificates": [{"CertificateArn": CERT}],
                "DefaultActions": [{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "403"}}]}
    rules = [
        {"Priority": "default", "IsDefault": True, "Conditions": [], "Actions": listener["DefaultActions"]},
        {"Priority": "10", "IsDefault": False, "Actions": [{"Type": "forward", "TargetGroupArn": TG}],
         "Conditions": [
             {"Field": "http-request-method", "HttpRequestMethodConfig": {"Values": ["GET"]}},
             {"Field": "path-pattern", "Values": ["/v1/models"], "PathPatternConfig": {"Values": ["/v1/models"]}},
         ]},
        {"Priority": "11", "IsDefault": False, "Actions": [{"Type": "forward", "TargetGroupArn": TG,
                                                         "ForwardConfig": {"TargetGroups": [{"TargetGroupArn": TG, "Weight": 1}]}}],
         "Conditions": [
             {"Field": "http-request-method", "HttpRequestMethodConfig": {"Values": ["POST"]}},
             {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/v1/responses", "/v1/messages", "/v1/chat/completions"]}},
         ]},
        *[
            {"Priority": str(100 + index), "IsDefault": False, "Actions": [{"Type": "forward", "TargetGroupArn": TG}],
             "Conditions": [{"Field": "source-ip", "SourceIpConfig": {"Values": [cidr]}}]}
            for index, cidr in enumerate(OPS_CIDRS)
        ],
    ]
    rules_response = {"Rules": rules}
    clients = {
        "ecs": Mock(**{"describe_services.return_value": {"services": [svc]}}),
        "elbv2": Mock(**{"describe_target_groups.return_value": {"TargetGroups": [group]},
                        "describe_load_balancers.return_value": {"LoadBalancers": [lb]},
                        "describe_listeners.return_value": {"Listeners": [listener]},
                        "describe_rules.return_value": rules_response}),
        "route53": Mock(**{"get_hosted_zone.return_value": zone,
                          "list_resource_record_sets.return_value": {"ResourceRecordSets": [alias]}}),
        "resourcegroupstaggingapi": Tagging([svc["serviceArn"]]),
    }
    probe = FakeTransport({"/health/readiness": json_response({"status": "healthy"})})
    inv = AwsInventory(lambda service, region: clients[service], private_transport=probe)
    return SimpleNamespace(inv=inv, probe=probe, clients=clients, svc=svc, group=group, lb=lb, zone=zone,
                           alias=alias, listener=listener, rules=rules, rules_response=rules_response)


def private_record(full):
    rec = record("gw-alpha", full=full)
    rec["aws_account"] = ACCOUNT
    rec["parameters"]["private_ingress"] = {"admin_cidrs": OPS_CIDRS.copy()}
    rec["outputs"].pop("cloudfront_distribution_id")
    rec["outputs"].update(ARTIFACTS)
    return rec


@pytest.mark.parametrize("full", [True, False])
def test_private_discovery_proves_the_same_endpoint_with_exact_arns_or_tagged_inventory(private_aws, full):
    rec = private_record(full)
    reg = IntegrationRegistry(FakeStore(), deployments=AwsDeploymentSource(Table([{"Items": [rec]}])),
                              inventory=private_aws.inv, now=lambda: NOW)
    plan = reg.plan_discovery()
    assert plan.candidates[0].status == "resolved"
    assert next(iter(plan.bindings.values())).gateway_endpoint == ARTIFACTS["gateway_endpoint"]
    assert (private_aws.clients["resourcegroupstaggingapi"].filters is None) == full
    assert private_aws.clients["ecs"].describe_services.call_count == 1
    [call] = private_aws.clients["elbv2"].describe_rules.call_args_list
    assert call.kwargs.get("ListenerArn") == LISTENER
    assert 1 <= call.kwargs.get("PageSize", 0) <= 400
    assert [(call["url"], call["headers"]) for call in private_aws.probe.calls] == [
        (f"https://{PRIVATE_HOST}/health/readiness", {"Accept": "application/json"}),
    ]


def test_private_binding_verifies_admin_api_on_the_proven_origin(private_aws):
    rec = private_record(True)
    private_aws.probe.routes["/key/list"] = json_response({"keys": []})
    reg = IntegrationRegistry(
        FakeStore(), deployments=AwsDeploymentSource(Table([{"Items": [rec]}])),
        inventory=private_aws.inv, now=lambda: NOW,
        client_factory=lambda binding: (
            LiteLLMClient(binding, resolve_secret=lambda arn: "synthetic-master", transport=private_aws.probe), None,
        ),
    )
    plan = reg.plan_discovery()
    binding = next(iter(plan.bindings.values()))
    reg.apply_discovery(expected_digest=plan.plan_digest)
    verified = reg.verify(binding.id, expected_version=1)
    assert verified.capabilities.capabilities["litellm.keys_api"].state == "available"
    admin_call = next(call for call in private_aws.probe.calls if call["path"] == "/key/list")
    assert admin_call["url"].startswith(f"https://{PRIVATE_HOST}/key/list?")
    assert admin_call["headers"]["Authorization"] == "Bearer synthetic-master"


def test_private_outputs_cannot_fall_back_to_legacy_direct_arn_discovery(private_aws):
    rec = private_record(True)
    rec["outputs"].pop("ingress_mode")
    reg = IntegrationRegistry(FakeStore(), deployments=AwsDeploymentSource(Table([{"Items": [rec]}])),
                              inventory=private_aws.inv, now=lambda: NOW)
    result = reg.plan_discovery()
    assert result.candidates[0].reason == "ingress_mode_invalid"
    assert not result.bindings
    assert private_aws.probe.calls == []


@pytest.mark.parametrize(("part", "field", "value"), [
    ("svc", "status", "DRAINING"),
    ("svc", "serviceArn", svc_arn("another-service")),
    ("group", "VpcId", "vpc-foreign"),
    ("group", "LoadBalancerArns", [ALB, ALB + "2"]),
    ("lb", "Scheme", "internet-facing"),
    ("zone", "VPCs", []),
    ("alias", "AliasTarget", {"DNSName": "different.example.test.", "HostedZoneId": "ZELBEXAMPLE"}),
    ("listener", "Protocol", "HTTP"),
    ("listener", "DefaultActions", [{"Type": "forward", "TargetGroupArn": TG}]),
])
def test_private_discovery_rejects_a_mismatched_inventory_link(private_aws, part, field, value):
    getattr(private_aws, part)[field] = value
    assert private_aws.inv.find_ecs_service(private_record(True)) == "endpoint_unconfirmed"


@pytest.mark.parametrize(("index", "field", "value"), [
    (0, "Actions", [{"Type": "forward", "TargetGroupArn": TG}]),
    (1, "Actions", [{"Type": "forward", "TargetGroupArn": OTHER_TG}]),
    (2, "Actions", [{"Type": "forward", "TargetGroupArn": TG,
                     "ForwardConfig": {"TargetGroups": [{"TargetGroupArn": TG}, {"TargetGroupArn": OTHER_TG}]}}]),
    (2, "Actions", [{"Type": "forward", "ForwardConfig": {"TargetGroups": [{"TargetGroupArn": OTHER_TG}]}}]),
    (3, "Actions", [{"Type": "forward", "TargetGroupArn": OTHER_TG}]),
    (3, "Conditions", [{"Field": "source-ip", "SourceIpConfig": {"Values": ["10.0.0.0/8"]}}]),
    (3, "Conditions", []),
    (3, "Transforms", [{"Type": "url-rewrite"}]),
])
def test_private_discovery_rejects_listener_rule_drift_before_tls(private_aws, index, field, value):
    private_aws.rules[index][field] = value
    assert private_aws.inv.find_ecs_service(private_record(True)) == "endpoint_unconfirmed"
    assert private_aws.probe.calls == []


@pytest.mark.parametrize("drift", ["wrong_method", "wildcard_path", "regex_path", "missing_ops", "extra_rule", "truncated"])
def test_private_discovery_requires_complete_unambiguous_route_inventory(private_aws, drift):
    if drift == "wrong_method":
        private_aws.rules[1]["Conditions"][0]["HttpRequestMethodConfig"]["Values"] = ["POST"]
    elif drift == "wildcard_path":
        private_aws.rules[2]["Conditions"][1]["PathPatternConfig"]["Values"] = ["/v1/*"]
    elif drift == "regex_path":
        private_aws.rules[1]["Conditions"][1]["PathPatternConfig"]["RegexValues"] = [".*"]
    elif drift == "missing_ops":
        private_aws.rules.pop()
    elif drift == "extra_rule":
        private_aws.rules.append({**private_aws.rules[1], "Priority": "12"})
    else:
        private_aws.rules_response["NextMarker"] = "truncated"

    assert private_aws.inv.find_ecs_service(private_record(False)) == "endpoint_unconfirmed"


def test_private_discovery_requires_recorded_approved_operations_sources(private_aws):
    rec = private_record(True)
    rec["parameters"].pop("private_ingress")
    assert private_aws.inv.find_ecs_service(rec) == "endpoint_unconfirmed"
    assert private_aws.probe.calls == []


def test_private_discovery_rejects_wrong_account_and_form_endpoints_without_connecting(private_aws):
    rec = private_record(True)
    for patches in ({"gateway_endpoint": "https://different.example.test"}, {"gateway_endpoint": f"https://{PRIVATE_HOST}/other"}):
        assert private_aws.inv.find_ecs_service({**rec, "outputs": {**rec["outputs"], **patches}}) == "endpoint_unconfirmed"
    assert private_aws.inv.find_ecs_service({**rec, "aws_account": "999999999999"}) == "endpoint_unconfirmed"
    assert private_aws.probe.calls == []


@pytest.mark.parametrize("status", [302, 403, 503])
def test_private_discovery_requires_tls_and_admin_network_readiness(private_aws, status):
    from secure.clients import HttpResponse

    private_aws.inv._private_transport = lambda *args, **kwargs: HttpResponse(status)
    assert private_aws.inv.find_ecs_service(private_record(True)) == "private_endpoint_unavailable"


def test_private_discovery_refuses_invalid_tls_without_a_binding(private_aws):
    from secure.clients import TransportError

    private_aws.probe.routes["/health/readiness"] = TransportError("tls_error")
    assert private_aws.inv.find_ecs_service(private_record(True)) == "private_endpoint_unavailable"


def rollout_clients(version, modified, created, state="COMPLETED", running=2, desired=2):
    ssm = SimpleNamespace(get_parameter=lambda Name: {"Parameter": {"Version": version, "LastModifiedDate": modified}})
    ecs = SimpleNamespace(describe_services=lambda cluster, services: {"services": [{"deployments": [
        {"status": "ACTIVE", "createdAt": modified},
        {"status": "PRIMARY", "rolloutState": state, "createdAt": created, "runningCount": running, "desiredCount": desired}]}]})
    return AwsInventory(lambda service, region: {"ssm": ssm, "ecs": ecs}[service])


T0, T1 = datetime(2026, 12, 1, tzinfo=timezone.utc), datetime(2026, 12, 2, tzinfo=timezone.utc)


def test_rollout_is_observed_only_when_the_primary_deployment_started_after_the_last_write():
    assert rollout_clients(7, T0, T1).read_rollout(ALPHA) == Rollout(7, 7)
    assert rollout_clients(7, T1, T0).read_rollout(ALPHA) == Rollout(7, None)  # older deployment: unknown, not in_sync
    assert rollout_clients(7, T0, T1, state="IN_PROGRESS").read_rollout(ALPHA) == Rollout(7, None)
    assert rollout_clients(7, T0, T1, running=1).read_rollout(ALPHA) == Rollout(7, None)


class FakeInv:
    def __init__(self, rollout):
        self.rollout = rollout

    def read_rollout(self, binding):
        return self.rollout


def test_reconcile_records_revisions_and_derives_rollout_state():
    store = FakeStore(ALPHA)
    out = IntegrationRegistry(store, now=lambda: NOW, inventory=FakeInv(Rollout(7, 7))).reconcile(ALPHA.id, expected_version=1)
    assert (out.desired_revision, out.observed_revision, out.rollout_state, out.binding_version) == (7, 7, "in_sync", 2)
    pending = IntegrationRegistry(store, now=lambda: NOW, inventory=FakeInv(Rollout(8, None))).reconcile(ALPHA.id, expected_version=2)
    assert (pending.desired_revision, pending.observed_revision, pending.rollout_state) == (8, 7, "pending")  # keeps last observed


def test_reconcile_with_no_change_writes_nothing():
    store = FakeStore(ALPHA.updated(desired_revision=7, observed_revision=7))
    IntegrationRegistry(store, now=lambda: NOW, inventory=FakeInv(Rollout(7, 7))).reconcile(ALPHA.id, expected_version=1)
    assert store.puts == []


class Table:
    def __init__(self, pages):
        self.pages = list(pages)
        self.filters = []

    def scan(self, **kw):
        self.filters.append(kw["FilterExpression"])
        return self.pages.pop(0) if len(self.pages) > 1 else self.pages[0]


def test_deployment_source_pages_through_the_scan_and_refuses_a_truncated_inventory():
    ok = AwsDeploymentSource(Table([{"Items": [{"deployment_id": "a"}], "LastEvaluatedKey": {"k": 1}}, {"Items": [{"deployment_id": "b"}]}]))
    assert [r["deployment_id"] for r in ok.list_gateway_records()] == ["a", "b"]
    endless = AwsDeploymentSource(Table([{"Items": [], "LastEvaluatedKey": {"k": 1}}]), max_pages=3)
    with pytest.raises(RegistryError) as e:
        endless.list_gateway_records()
    assert e.value.code == "deployments_scan_truncated"


def lf_secret(arn):
    return '{"langfuse_public_key":"pk-lf-x","langfuse_secret_key":"sk-lf-x"}'


def test_project_id_comes_from_the_api_only_when_exactly_one_project_is_returned():
    one = FakeTransport({"/api/public/projects": json_response({"data": [{"id": "proj-1"}]})})
    assert fetch_project_id("https://langfuse.example.com", "arn", resolve_secret=lf_secret, transport=one) == "proj-1"
    two = FakeTransport({"/api/public/projects": json_response({"data": [{"id": "a"}, {"id": "b"}]})})
    assert fetch_project_id("https://langfuse.example.com", "arn", resolve_secret=lf_secret, transport=two) is None
    denied = FakeTransport({"/api/public/projects": json_response({}, status=403)})
    assert fetch_project_id("https://langfuse.example.com", "arn", resolve_secret=lf_secret, transport=denied) is None


def foundation(region="us-east-1", **out):
    return {"template_id": "foundation-stack", "status": "deployed", "region": region,
            "outputs": {"langfuse_host": "https://langfuse.example.com", "langfuse_secret_name": "seed", **out}}


def test_foundation_directory_resolves_exactly_one_deployed_langfuse_per_region():
    arn = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:seed-GhIjKl"
    d = lambda recs, project="proj-1": FoundationLangfuseDirectory(lambda: recs, lambda region, name: arn, lambda e, a: project)  # noqa: E731
    ref = d([foundation()]).resolve("us-east-1")
    assert (ref.endpoint, ref.project_id, ref.secret_arn) == ("https://langfuse.example.com", "proj-1", arn)
    assert d([]).resolve("us-east-1") == "langfuse_not_found"
    assert d([foundation(), foundation()]).resolve("us-east-1") == "langfuse_ambiguous"
    assert d([foundation()]).resolve("us-west-2") == "langfuse_not_found"
    assert d([foundation()], project=None).resolve("us-east-1") == "langfuse_project_unresolved"
