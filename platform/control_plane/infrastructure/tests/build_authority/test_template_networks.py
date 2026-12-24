"""Where the supported templates really put things, read from an offline plan of each, and what the
build policies say to exactly those requests. `required_actions.json` is a hand-kept list; this is not.

Mock providers, no credentials and no way out to the network while planning. Only `terraform init`
fetches providers and the public VPC module, like test_supported_templates.
"""

from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from attacks import arn
from policies import HERE, build_decides
from test_supported_templates import APPLICATIONS, CASES, CONTROL_PLANE, offline, pytestmark  # noqa: F401

SURVEILLANCE = APPLICATIONS / "reference_implementations/market-surveillance"
OWN = {"vpc-0own", "subnet-0own1", "sg-0own"}
#: The second market-surveillance root reads what the first one wrote into these parameters.
HANDED_OVER = {"vpc_id": "vpc-0own", "private_subnet_ids": "subnet-0own1", "lambda_sg_id": "sg-0own", "agentcore_sg_id": "sg-0own", "webapp_ec2_sg_id": "sg-0own"}
SECRET = "arn:aws:secretsmanager:us-east-1:111122223333:secret:ck-secure-input/deployment"
FOUNDATION = {"langfuse_admin_email": "admin@example.com", "langfuse_admin_password_secret_arn": f"{SECRET}/foundation-stack/langfuse_admin_password/1-AbCdEf"}

#: {name: (bundle, root, authority, variables, data to override)}
PLANS = {
    "sales-recommend": (APPLICATIONS / "reference_implementations/sales-recommend", "infrastructure", "shared", {}, {}),
    "market-surveillance foundations": (SURVEILLANCE, "infrastructure/foundations", "shared", {}, {}),
    "market-surveillance app": (SURVEILLANCE, "infrastructure/app-infra", "shared", {}, HANDED_OVER),
    "llm-gateway": (CONTROL_PLANE / "templates/llm-gateway", "iac/terraform", "gateway", {"master_key_secret_arn": f"{SECRET}/llm-gateway/master_key/1-AbCdEf"}, {}),
    "foundation-stack": (CONTROL_PLANE / "templates/foundation-stack", "iac/terraform", "foundation", FOUNDATION, {}),
    "foundation-stack in the control network": (CONTROL_PLANE / "templates/foundation-stack", "iac/terraform", "foundation", {**FOUNDATION, "existing_vpc_id": "vpc-0control"}, {}),
}


#: market-surveillance looks its private subnets up again to leave out some zones, which a plan cannot
#: do. test_market_surveillance_hands_its_own_network_to_its_second_part checks where they come from.
FILTERED = ["subnet-0own1"]


def request(action, resource, **context):
    return {"action": action, "resource": resource, "context": context}


def ec2_requests(action, subnets, groups):
    """EC2 asks about every subnet and group of a request."""
    found = []
    for kind, ids in (("subnet", subnets), ("security-group", groups)):
        found += [request(f"ec2:{action}", arn("ec2", f"{kind}/{i}"), **({"aws:ResourceTag/Name": "ava-cp-dev-223333-x", "ec2:Vpc": arn("ec2", "vpc/vpc-0control")} if "control" in i else {}))
                  for i in ids]
    return found


def balancer(v):
    return [request("elasticloadbalancing:CreateLoadBalancer", arn("elasticloadbalancing", "loadbalancer/app/x/1"),
                    **{"elasticloadbalancing:Subnet": v["subnets"], "elasticloadbalancing:SecurityGroup": v["security_groups"]})]


def service(v):
    (network,) = v["network_configuration"]
    own = request("ecs:CreateService", arn("ecs", "service/x/x"), **{"ecs:subnet": network["subnets"]})
    return [own, {**own, "action": "ecs:UpdateService"}]


def function(v):
    return [request(action, arn("lambda", "function:x"), **({"lambda:VpcIds": "vpc-0own", "lambda:SubnetIds": n["subnet_ids"], "lambda:SecurityGroupIds": n["security_group_ids"]} if n else {}))
            for n in (v.get("vpc_config") or [None]) for action in ("lambda:CreateFunction", "lambda:UpdateFunctionConfiguration")]


def agentcore(action, inner):
    def requests(v):
        (network,) = v["network_configuration"]
        assert network["network_mode"] == ("VPC" if network.get(inner) else "PUBLIC")
        return [request(f"bedrock-agentcore:{action}", "*", **{"bedrock-agentcore:subnets": n.get("subnets", FILTERED), "bedrock-agentcore:securityGroups": n["security_groups"]} if n else {})
                for n in (network.get(inner) or [None])]
    return requests


#: Every resource of the templates that puts something into a network, as the requests it makes.
PLACES = {
    "aws_lb": balancer,
    "aws_ecs_service": service,
    "aws_lambda_function": function,
    "aws_autoscaling_group": lambda v: [request("autoscaling:CreateAutoScalingGroup", arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x"), **{"autoscaling:VPCZoneIdentifiers": v["vpc_zone_identifier"]})],
    "aws_bedrockagentcore_agent_runtime": agentcore("CreateAgentRuntime", "network_mode_config"),
    "aws_bedrockagentcore_code_interpreter": agentcore("CreateCodeInterpreter", "vpc_config"),
    "aws_instance": lambda v: ec2_requests("RunInstances", [v["subnet_id"]], v["vpc_security_group_ids"]),
    "aws_launch_template": lambda v: ec2_requests("RunInstances", [], v["vpc_security_group_ids"]),
    "aws_ec2_instance_connect_endpoint": lambda v: ec2_requests("CreateInstanceConnectEndpoint", [v["subnet_id"]], v["security_group_ids"]),
    "aws_vpc_endpoint": lambda v: [request("ec2:CreateVpcEndpoint", arn("ec2", f"vpc/{v['vpc_id']}"))] + ec2_requests("CreateVpcEndpoint", v.get("subnet_ids") or [], v.get("security_group_ids") or []),
    # EFS makes the interface with the caller's rights.
    "aws_efs_mount_target": lambda v: ec2_requests("CreateNetworkInterface", [v["subnet_id"]], v["security_groups"]),
    "aws_security_group": lambda v: [request("ec2:CreateSecurityGroup", arn("ec2", f"vpc/{v['vpc_id']}"), **({"aws:ResourceTag/Name": "ava-cp-dev-223333-vpc"} if "control" in v["vpc_id"] else {}))],
    # Cloud Map makes the private zone with the caller's rights.
    "aws_service_discovery_private_dns_namespace": lambda v: [request("servicediscovery:CreatePrivateDnsNamespace", "*"), request("route53:CreateHostedZone", "*", **{"route53:VPCs": [f"VPCId={v['vpc']},VPCRegion=us-east-1"]})],
    "aws_nat_gateway": lambda v: ec2_requests("CreateNatGateway", [v["subnet_id"]], []),
}
#: These take a subnet or a group too, but no condition key tells IAM which (docs, section 8).
NO_KEY = {"aws_db_subnet_group", "aws_rds_cluster", "aws_elasticache_subnet_group", "aws_elasticache_replication_group"}
#: Only inside the template's own VPC, by reference to it.
INSIDE = {"aws_vpc", "aws_flow_log", "aws_cloudwatch_log_group", "aws_route_table_association", "aws_security_group_rule", "aws_default_network_acl", "aws_default_security_group", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"}
#: Resources that need one of the actions `never` refuses.
REFUSED = re.compile(r"aws_(ecs_(task_set|capacity_provider|express\w*)|launch_configuration|spot_\w+|ec2_(fleet|transit_gateway\w*|client_vpn\w*)|vpc_peering\w*|vpn_\w+"
                     r"|ebs_snapshot\w*|network_interface_permission|db_proxy\w*|rds_global_cluster|lambda_capacity_provider|opensearchserverless_vpc_endpoint"
                     r"|bedrockagentcore_(browser|harness)|(api_gateway|apigatewayv2)_vpc_link)$")


@functools.lru_cache(maxsize=None)
def plan(name: str, target: str) -> list[dict]:
    """The planned resources of a template, from a copy of it."""
    bundle, root, _, variables, overridden = PLANS[name]
    work = Path(target) / name.replace(" ", "-")
    shutil.copytree(bundle, work, ignore=shutil.ignore_patterns(".terraform*", "node_modules", "terraform_eks*", "*.tfstate*", "tests"))
    # The committed record holds no digest until an image is released.
    for record in work.glob("litellm-overlay-release.json"):
        record.write_text(json.dumps({**json.loads(record.read_text()), "digest": "sha256:" + "1a" * 32}))
    (work / root / "backend_override.tf").write_text('terraform {\n  backend "local" {}\n}\n')
    cache = os.environ.get("TF_PLUGIN_CACHE_DIR") or str(Path.home() / ".terraform.d/plugin-cache")
    # Without these two files Terraform would use the default profile of whoever runs the test.
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("AWS_")}, "TF_PLUGIN_CACHE_DIR": cache, "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE": "1",
           "AWS_SHARED_CREDENTIALS_FILE": os.devnull, "AWS_CONFIG_FILE": os.devnull, "AWS_EC2_METADATA_DISABLED": "true",
           "AWS_ACCESS_KEY_ID": "offline", "AWS_SECRET_ACCESS_KEY": "offline"}
    done = subprocess.run(["terraform", "init", "-input=false", "-no-color"], cwd=work / root, capture_output=True, text=True, env=env)
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-3000:]
    providers = set(re.findall(r'^provider "[^"]*/([\w-]+)"', (work / root / ".terraform.lock.hcl").read_text(), re.M))
    assert "aws" in providers
    text = (HERE / "template_plans.tftest.hcl").read_text()
    text += "".join(f'mock_provider "{p}" {{\n  override_during = plan\n}}\n' for p in sorted(providers - {"aws"}))
    text += "".join(f'override_data {{\n  target = data.aws_ssm_parameter.{k}\n  values = {{ value = "{v}" }}\n}}\n' for k, v in overridden.items())
    text += "variables {\n" + "".join(f"  {k} = {json.dumps(v)}\n" for k, v in variables.items()) + '}\nrun "plan" {\n  command = plan\n}\n'
    (work / root / "tests").mkdir()
    (work / root / "tests/plan.tftest.hcl").write_text(text)
    nowhere = {**env, "HTTPS_PROXY": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""}
    done = subprocess.run(["terraform", "test", "-json", "-verbose"], cwd=work / root, capture_output=True, text=True, env=nowhere)
    lines = [json.loads(line) for line in done.stdout.splitlines()]
    assert done.returncode == 0, [line["diagnostic"] for line in lines if "diagnostic" in line][:5]
    (shown,) = [line["test_plan"] for line in lines if "test_plan" in line]
    return [c for c in shown["resource_changes"] if c["mode"] == "managed"]


@pytest.fixture(scope="module")
def target(tmp_path_factory):
    return str(tmp_path_factory.mktemp("plans"))


def placed(value) -> set:
    """Every subnet, security group and network id anywhere in a planned resource."""
    return set(re.findall(r"\b(?:subnet|sg|vpc)-0\w+", json.dumps(value)))


@pytest.mark.parametrize("name", PLANS)
def test_a_template_is_allowed_exactly_where_its_plan_puts_things(name, target):
    authority, changes = PLANS[name][2], plan(name, target)
    mine = OWN | ({"vpc-0control", "subnet-0control1", "subnet-0control2"} if "control" in name else set())
    asked = {}
    for change in changes:
        kind, values = change["type"], change["change"]["after"]
        assert not REFUSED.match(kind), change["address"]
        ids = placed(values)
        assert ids <= mine, (change["address"], ids - mine)
        if kind in PLACES:
            asked.update({(change["address"], i): r for i, r in enumerate(PLACES[kind](values))})
        elif ids and kind != "aws_ssm_parameter":
            # Something else goes into a network: decide here whether IAM can tell where.
            assert kind in NO_KEY | INSIDE or set(values) & {"vpc_id"}, change["address"]
    assert len(asked) >= 4
    answers = build_decides(authority, list(asked.values()))
    assert {k: asked[k] for k, a in zip(asked, answers) if a["decision"] != "Allowed"} == {}


def test_market_surveillance_hands_its_own_network_to_its_second_part(target):
    written = {c["change"]["after"]["name"]: c["change"]["after"].get("value") for c in plan("market-surveillance foundations", target) if c["type"] == "aws_ssm_parameter"}
    source = (SURVEILLANCE / "infrastructure/app-infra/data.tf").read_text()
    for parameter, value in HANDED_OVER.items():
        (path,) = re.findall(r'data "aws_ssm_parameter" "%s" \{\s*name\s*=\s*"([^"]+)"' % parameter, source)
        (found,) = [v for n, v in written.items() if n.endswith("/" + path.rsplit("}/")[-1])]
        assert set(found.split(",")) == {value}, parameter
    agentcore_ = (SURVEILLANCE / "infrastructure/modules/agentcore-runtime/main.tf").read_text()
    assert set(re.findall(r"^\s+subnets\s*=\s*(.+)$", agentcore_, re.M)) == {"local.code_interpreter_subnet_ids"}
    assert re.search(r"code_interpreter_subnet_ids = \[\s*for id, subnet in data\.aws_subnet\.selected :\s*id if ", agentcore_)
    assert re.search(r'data "aws_subnet" "selected" \{\s*for_each = toset\(var\.subnet_ids\)', agentcore_)
    main = (SURVEILLANCE / "infrastructure/app-infra/main.tf").read_text()
    assert set(re.findall(r"subnet_ids\s*=\s*(\S+)", main)) == {"local.f.private_subnet_ids"}


def test_the_other_templates_put_nothing_into_a_network():
    planned_ = {(bundle, root) for bundle, root, *_ in PLANS.values()}
    others = [(bundle, root) for bundle, root, _ in CASES if (bundle, root) not in planned_]
    assert len(others) == 5
    for bundle, root in others:
        for file in [f for f in (bundle / root).rglob("*") if f.suffix in (".tf", ".yaml", ".yml", ".json") and ".terraform" not in f.parts]:
            text = file.read_text()
            assert not re.search(r"\b(vpc_config|subnet_ids?|subnets|security_groups?|vpc_zone_identifier)\s*[={]|\b(VpcConfig|NetworkModeConfig|SubnetIds?|Subnets)\s*:", text), file
            assert set(re.findall(r"\bNetworkMode\b\W+(\w+)", text)) <= {"PUBLIC"}, file
            assert not [t for t in re.findall(r'^resource "(\w+)"', text, re.M) if REFUSED.match(t)], file


def test_no_script_of_a_template_asks_for_a_refused_way_into_a_network():
    refused = re.compile(r"\becs\s+(run-task|start-task|create-task-set|create-capacity-provider)|\bec2\s+(request-spot|create-fleet|create-snapshot|run-scheduled|create-network-interface-permission)")
    files = [f for bundle in {b for b, *_ in CASES} for f in bundle.rglob("*") if f.suffix in (".tf", ".sh", ".py", ".yml", ".yaml") and not {".terraform", "node_modules"} & set(f.parts)
             and not any(p.startswith("terraform_eks") for p in f.parts)]
    assert len(files) > 100
    assert [str(f) for f in files if refused.search(f.read_text(errors="replace"))] == []
