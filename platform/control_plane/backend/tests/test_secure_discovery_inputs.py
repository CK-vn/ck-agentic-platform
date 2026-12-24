"""The AWS-backed discovery inputs, against stubbed clients. Nothing here reaches AWS."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from botocore.exceptions import ClientError

from secure.clients.langfuse import fetch_project_id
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
