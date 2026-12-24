"""What the platform's own templates leave open to other builds, from an offline plan of each.

The policies of a build cannot close everything: `ecs:DescribeTaskDefinition` has no resource, and a
security group lets in whoever ECS puts into it. So the templates must hold on their own.
Mock providers, plan only, no AWS call. Terraform fetches providers, like test_supported_templates.
"""

from __future__ import annotations

import os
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


def checked(work: Path, env: dict) -> str:
    for command in (["init", "-backend=false", "-input=false"], ["test"]):
        done = subprocess.run(["terraform", *command, "-no-color"], cwd=work, capture_output=True, text=True, env=env)
        assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-4000:]
    return done.stdout


def test_a_foundation_shows_no_secret_and_opens_its_files_to_one_task(tmp_path, offline):  # noqa: F811
    work = tmp_path / "langfuse"
    shutil.copytree(LANGFUSE, work, ignore=shutil.ignore_patterns(".terraform*", ".lambda"))
    (work / "ecr.tf").write_text(ECR_STUB)
    (work / "tests").mkdir()
    shutil.copy(HERE / "foundation.tftest.hcl", work / "tests")
    assert "4 passed, 0 failed" in checked(work, offline)


def test_the_gateway_console_is_behind_a_gate_when_the_build_has_its_key(tmp_path, offline):  # noqa: F811
    # The module hashes files of the template's runtime directory, so the whole template is copied.
    shutil.copytree(TEMPLATES / "llm-gateway", tmp_path / "gateway", ignore=shutil.ignore_patterns(".terraform*"))
    work = tmp_path / "gateway" / LITELLM
    guardrail = work / "tests/mandatory_guardrail.tftest.hcl"
    text = guardrail.read_text()
    guardrail.write_text(text[: text.index('\nrun "')] + "\n" + (HERE / "gateway.tftest.hcl").read_text())
    assert "1 passed, 0 failed" in checked(work, offline)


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
