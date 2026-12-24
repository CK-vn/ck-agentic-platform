"""The path and boundary every build adds, checked by Terraform against the templates themselves.

For each Terraform root the pipeline builds: run the reviewed build step on a copy, then let
Terraform validate the result. Its own resource graph, not our parser, says which roles exist.
Nothing is planned: most of these templates read from AWS, and no call to AWS is made here.

Downloads about 2 GB of providers, so it only runs when asked (CI asks):

    CK_VALIDATE_TEMPLATES=1 python -m pytest test_supported_templates.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from policies import ACCOUNT, HERE, boundary_arn

CONTROL_PLANE = HERE.parents[2]
APPLICATIONS = CONTROL_PLANE.parents[1] / "applications"
OVERRIDE = "zz_ck_build_identity_override.tf.json"
IAM = ("aws_iam_role", "aws_iam_policy", "aws_iam_instance_profile")

#: {root the build runs Terraform in: (the bundle it is part of, authority)}
ROOTS = {
    "iac/terraform": [(CONTROL_PLANE / "templates/llm-gateway", "gateway"), (CONTROL_PLANE / "templates/foundation-stack", "foundation")],
    "infra": [(APPLICATIONS / "fsi_foundry/foundations/iac/agentcore", "shared")],
    "runtime": [(APPLICATIONS / "fsi_foundry/foundations/iac/agentcore", "shared")],
    "ui": [(APPLICATIONS / "fsi_foundry/foundations/iac/agentcore", "shared")],
    "infrastructure": [(APPLICATIONS / "reference_implementations/sales-recommend", "shared")],
    "infrastructure/foundations": [(APPLICATIONS / "reference_implementations/market-surveillance", "shared")],
    "infrastructure/app-infra": [(APPLICATIONS / "reference_implementations/market-surveillance", "shared")],
    "terraform": [(CONTROL_PLANE / "aaas/frontier_agents/devops/iac", "frontier"), (CONTROL_PLANE / "aaas/frontier_agents/security/iac", "frontier")],
}
#: Declared by the public VPC module Terraform downloads, where the build step cannot reach. The
#: template switches them off; were they on, IAM would refuse them.
SWITCHED_OFF = {("aws_iam_role", "vpc_flow_log_cloudwatch"), ("aws_iam_policy", "vpc_flow_log_cloudwatch")}
CASES = [(bundle, root, authority) for root, bundles in ROOTS.items() for bundle, authority in bundles]

pytestmark = pytest.mark.skipif(not os.environ.get("CK_VALIDATE_TEMPLATES"), reason="downloads providers; set CK_VALIDATE_TEMPLATES=1")


def build_step() -> str:
    """The Python the build writes and runs, taken from the buildspec."""
    spec = yaml.safe_load((HERE.parents[1] / "modules/codebuild/buildspec.yml").read_text())
    text = "\n".join(c for phase in spec["phases"].values() for c in phase["commands"])
    return re.search(r"cat > /tmp/build_identity.py << 'PYEOF'\n(.*?)\nPYEOF", text, re.S).group(1)


@pytest.fixture(scope="session")
def offline():
    """No AWS credentials and one provider cache. Terraform still reaches its registry."""
    cache = Path(os.environ.get("TF_PLUGIN_CACHE_DIR") or Path.home() / ".terraform.d/plugin-cache")
    cache.mkdir(parents=True, exist_ok=True)
    return {**{k: v for k, v in os.environ.items() if not k.startswith("AWS_")}, "TF_PLUGIN_CACHE_DIR": str(cache),
            "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE": "1", "AWS_EC2_METADATA_DISABLED": "true"}


@pytest.mark.parametrize("bundle, root, authority", CASES, ids=[f"{b.name if b.name != 'iac' else b.parent.name}-{r}" for b, r, _ in CASES])
def test_terraform_accepts_the_override_and_no_role_is_missed(tmp_path, offline, bundle, root, authority):
    work, ignored = tmp_path / "workspace", shutil.ignore_patterns(".terraform*", "node_modules", "terraform_eks*", "*.tfstate*")
    shutil.copytree(bundle, work, ignore=ignored)
    if (bundle.parent / "shared").is_dir():      # as the Foundry packager and the build lay it out
        shutil.copytree(bundle.parent / "shared", work / "shared", ignore=ignored)
        (tmp_path / "shared").symlink_to(work / "shared")
    done = subprocess.run([sys.executable, "-I", "-c", build_step(), str(work)], capture_output=True, text=True,
                          env={"BUILD_IAM_PATH": f"/ck-build/{authority}/", "BUILD_PERMISSIONS_BOUNDARY": boundary_arn(authority)})
    assert done.returncode == 0, done.stderr

    def terraform(*args):
        ran = subprocess.run(["terraform", *args], cwd=work / root, capture_output=True, text=True, env=offline)
        assert ran.returncode == 0, ran.stdout[-2000:] + ran.stderr[-3000:]
        return ran.stdout

    (work / root / "backend_override.tf").write_text('terraform {\n  backend "local" {}\n}\n')
    terraform("init", "-input=false", "-no-color")
    assert json.loads(terraform("validate", "-json"))["valid"] is True

    declared = set(re.findall(rf"\b({'|'.join(IAM)})\.([\w-]+)", re.sub(r"\bdata\.\w+\.[\w-]+", "", terraform("graph"))))
    if declared & SWITCHED_OFF:
        source = "".join(f.read_text() for f in (work / root).glob("*.tf"))
        assert re.findall(r"create_flow_log_cloudwatch_iam_role\s*=\s*(\w+)", source) == ["false"]
        declared -= SWITCHED_OFF
    placed = {}
    for file in work.rglob(OVERRIDE):
        for kind, labels in json.loads(file.read_text())["resource"].items():
            placed.update({(kind, label): values for label, values in labels.items()})
    assert declared <= set(placed), sorted(declared - set(placed))
    assert bool(declared) is (root != "runtime")         # the runtime stage takes its role from the infra stage
    for kind, label in declared:
        assert placed[kind, label]["path"] == f"/ck-build/{authority}/"
        assert kind != "aws_iam_role" or placed[kind, label]["permissions_boundary"].startswith(f"arn:aws:iam::{ACCOUNT}:policy/")
