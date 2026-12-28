"""What the platform's own templates leave open to other builds, from an offline plan of each.

The policies of a build cannot close everything: `ecs:DescribeTaskDefinition` has no resource, and a
security group lets in whoever ECS puts into it. So the templates must hold on their own.
Mock providers, plan only, no AWS call. Terraform fetches providers, like test_supported_templates.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from policies import HERE
from test_supported_templates import CONTROL_PLANE, offline, pytestmark  # noqa: F401

TEMPLATES = CONTROL_PLANE / "templates"
LANGFUSE = TEMPLATES / "foundation-stack/iac/terraform/modules/langfuse"
LITELLM = "iac/terraform/modules/litellm"
ECR_STUB = """
resource "null_resource" "push_images" {}
locals {
  image_refs = { for k in ["langfuse", "langfuse_worker", "langfuse-worker", "web", "worker", "clickhouse"] : k => "registry.test/${k}@sha256:0" }
}
"""


# Where a generated secret may be written. The last two are read by the edge, and any build can read a
# listener rule: that value only shows that a request came through some distribution (docs, section 8).
SINKS = {
    ("aws_secretsmanager_secret_version", "secret_string"), ("aws_rds_cluster", "master_password"),
    ("aws_elasticache_replication_group", "auth_token"),
}
EDGE_SINKS = {("aws_cloudfront_distribution", "origin"), ("aws_lb_listener_rule", "condition")}
GENERATED = {"random_password": ("result",), "random_bytes": ("base64", "hex"),
             "aws_cognito_user_pool_client": ("client_secret",)}


def planned(work: Path, env: dict, runs: int) -> list[dict]:
    """Run the module's plan tests; every run must pass. Returns the plan of each run."""
    done = subprocess.run(["terraform", "init", "-backend=false", "-input=false", "-no-color"], cwd=work,
                          capture_output=True, text=True, env=env)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-4000:]
    done = subprocess.run(["terraform", "test", "-json", "-verbose"], cwd=work, capture_output=True, text=True, env=env)
    lines = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    messages = [m["@message"] + str(m.get("diagnostic", "")) for m in lines if "test_plan" not in m]
    assert done.returncode == 0, "\n".join(messages)[-8000:] + done.stderr[-2000:]
    plans = [line["test_plan"] for line in lines if "test_plan" in line]
    assert len(plans) == runs, messages[-1]
    return plans


def leaks(plan: dict, given: tuple[str, ...]) -> list[tuple[str, str]]:
    """The secrets of a plan that are written somewhere else than SINKS, as (secret, resource.attribute)."""
    after = [(c["address"], c["type"], c["change"].get("after") or {}, c["change"].get("after_unknown") or {})
             for c in plan["resource_changes"] if c["mode"] == "managed"]
    secrets = {value: value for value in given}
    for address, kind, values, unknown in after:
        for attribute in GENERATED.get(kind, ()):
            # A value the plan does not know could be anywhere in it without being seen.
            assert isinstance(values.get(attribute), str) and not unknown.get(attribute), f"give {address} a value"
            secrets[values[attribute]] = address
    assert len(secrets) > len(given)
    found = []
    for address, kind, values, _ in after:
        for attribute, value in values.items():
            if kind == "random_string" or attribute in GENERATED.get(kind, ()) or (kind, attribute) in SINKS:
                continue
            text = json.dumps(value)
            found += [(name, f"{address}.{attribute}") for secret, name in secrets.items() if secret in text
                      and not (name.removesuffix("[0]") == "random_password.origin_verify" and (kind, attribute) in EDGE_SINKS)]
    return found


def test_a_foundation_shows_no_secret_and_opens_its_services_to_its_tasks(tmp_path, offline):  # noqa: F811
    work = tmp_path / "langfuse"
    shutil.copytree(LANGFUSE, work, ignore=shutil.ignore_patterns(".terraform*", ".lambda"))
    (work / "ecr.tf").write_text(ECR_STUB)
    (work / "tests").mkdir()
    shutil.copy(HERE / "foundation.tftest.hcl", work / "tests")
    for plan in planned(work, offline, runs=6):
        found = leaks(plan, ("admin-password-value", "projectkeyprojectkey", "signing-key-value"))
        # The edge function verifies sign-ins with this console's own key.
        assert {where for _, where in found} <= {"aws_cloudfront_function.auth[0].code"}, found
        assert {name for name, _ in found} <= {"signing-key-value"}, found


def test_a_gateway_shows_no_secret_and_opens_its_services_to_its_tasks(tmp_path, offline):  # noqa: F811
    # The module hashes files of the template's runtime directory, so the whole template is copied.
    shutil.copytree(TEMPLATES / "llm-gateway", tmp_path / "gateway", ignore=shutil.ignore_patterns(".terraform*"))
    work = tmp_path / "gateway" / LITELLM
    guardrail = work / "tests/mandatory_guardrail.tftest.hcl"
    text = guardrail.read_text()
    guardrail.write_text(text[: text.index('\nrun "')] + "\n" + (HERE / "gateway.tftest.hcl").read_text())
    for plan in planned(work, offline, runs=3):
        found = leaks(plan, ("legacy-master-key-value", "signing-key-value"))
        assert {where for _, where in found} <= {"aws_cloudfront_function.auth[0].code"}, found
        assert {name for name, _ in found} <= {"signing-key-value"}, found


# What redis.tf refers to outside itself. No provisioner: applying a state must run no command.
UPGRADE_STUBS = """
variable "name" { default = "fdn" }
variable "vpc_id" { default = "vpc-1" }
variable "private_subnet_ids" { default = ["subnet-1", "subnet-2"] }
variable "cache_node_type" { default = "cache.t4g.small" }
data "aws_vpc" "vpc" { id = var.vpc_id }
resource "null_resource" "service_linked_roles" {}
resource "random_password" "redis_password" { length = 64 }
resource "aws_security_group" "ecs_tasks" {
  name   = "tasks"
  vpc_id = var.vpc_id
}
"""
UPGRADE = """
mock_provider "aws" {
  mock_data "aws_vpc" {
    defaults = { cidr_block = "10.0.0.0/16" }
  }
}
mock_provider "random" {
  mock_resource "random_password" {
    defaults = { result = "modelledcachepasswordmodelledcachepassword" }
  }
}
mock_provider "null" {}

run "released_before" {
  command   = apply
  state_key = "foundation"
  module {
    source = "./before"
  }
}

run "this_release" {
  command   = plan
  state_key = "foundation"
}
"""


def test_the_first_redeploy_of_an_existing_foundation_deletes_no_security_group(tmp_path, offline):  # noqa: F811
    """A group another group's rule still names cannot be deleted, and Terraform deletes it first."""
    for directory, redis in ((tmp_path, LANGFUSE / "redis.tf"), (tmp_path / "before", HERE / "upgrade/foundation_redis_before.tf")):
        directory.mkdir(exist_ok=True)
        shutil.copy(redis, directory / "redis.tf")
        (directory / "stubs.tf").write_text(UPGRADE_STUBS)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/upgrade.tftest.hcl").write_text(UPGRADE)

    (plan,) = planned(tmp_path, offline, runs=1)

    changes = {c["address"]: c["change"] for c in plan["resource_changes"] if c["mode"] == "managed"}
    assert {address: c["actions"] for address, c in changes.items() if "delete" in c["actions"]} == {}
    server, unused = changes["aws_security_group.redis_server_sg"], changes["aws_security_group.redis_client_sg"]
    assert server["actions"] == ["update"] and unused["actions"] == ["no-op"]
    # The old group stays in the account, but the cache no longer admits it.
    (rule,) = server["after"]["ingress"]
    assert rule["security_groups"] == [changes["aws_security_group.ecs_tasks"]["after"]["id"]]
    assert rule["cidr_blocks"] in (None, [])


@pytest.mark.parametrize("template, module", [("foundation-stack", "foundation-stack"), ("llm-gateway", "llm-gateway")])
def test_everything_a_platform_template_makes_carries_the_tag_the_guard_looks_for(template, module):
    """The guard's condition is `aws:ResourceTag/Module`. A default tag also covers a VPC or a route table."""
    root = (TEMPLATES / template / "iac/terraform/main.tf").read_text()
    (provider,) = re.findall(r'^provider "aws" \{\n(.*?)^\}', root, re.S | re.M)
    assert re.search(r'default_tags \{\s*tags = \{ Module = "%s" \}' % module, provider)
    others = [f for f in (TEMPLATES / template / "iac/terraform").rglob("*.tf") if ".terraform" not in f.parts
              and re.search(r"^\s*Module\s*=", f.read_text(), re.M)]
    for file in others:
        assert set(re.findall(r'^\s*Module\s*=\s*"([\w-]+)"', file.read_text(), re.M)) <= {module}, file
