"""N1/N9/N10: a teardown the platform cannot run or prove scoped is refused before approval,
and the templates that honour the deployment region use it for every call.

Route tests use the real routes against moto. Script tests run the real template scripts inside
the real CodeBuild commands (`secure_executor_harness`) with recording tool stubs.
"""

from __future__ import annotations

import json

import pytest

from secure_executor_harness import Job
from test_secure_destroy_teardown import (archive, assert_refused, destroy, execution, require_approval, seed_record,
                                          world)  # noqa: F401  (`world` is a fixture)

TARGET, CONTROL_PLANE = "eu-west-1", "us-east-1"

#: template -> IaC type of its records. None of these has a teardown the platform may run.
REFUSED = [("kyc-governance-insights", "terraform"), ("agent-safety", "terraform"),
           ("agentcore-in-a-box", "cdk"), ("ai-eval-platform", "cdk")]
#: Refused by the build boundary: their CDK or own-script IAM roles cannot be held to it.
UNBUILDABLE = ("merchant-onboarding", "secure-agentcore-app", "shopping-concierge-agent")
SUPPORTED = ("sales-recommend",)


def _script(template_id: str, name: str) -> str:
    from core.config import settings

    with open(f"{settings.REFERENCE_IMPLEMENTATIONS_DIR}/{template_id}/{name}") as f:
        return f.read()


@pytest.mark.parametrize("template_id, iac_type", REFUSED)
def test_a_teardown_that_cannot_be_run_or_scoped_is_refused_before_approval(world, template_id, iac_type):
    seed_record(world, "old-1", template_id, iac_type=iac_type)
    require_approval(world)
    assert_refused(world, destroy(world, "old-1"), "destroy_manual_teardown_required")


def test_the_inventory_names_every_teardown_the_platform_refuses(world):
    from cli import teardown_inventory

    for template_id, iac_type in REFUSED:
        seed_record(world, template_id, template_id, iac_type=iac_type)
    for template_id in UNBUILDABLE + SUPPORTED:
        seed_record(world, template_id, template_id, iac_type="terraform")
    rows = {r["deployment_id"]: r["destroy"] for r in teardown_inventory.inventory()}
    assert {t: rows[t] for t, _ in REFUSED} == {t: "destroy_manual_teardown_required" for t, _ in REFUSED}
    assert {t: rows[t] for t in UNBUILDABLE} == {t: "build_not_supported" for t in UNBUILDABLE}
    assert {t: rows[t] for t in SUPPORTED} == {t: "supported" for t in SUPPORTED}


# --- the region the scripts act in ----------------------------------------------------------


def _build(tmp_path, files, template_id, action="deploy"):
    """A build for a deployment that targets another region than the control plane's."""
    data = archive(files)
    return Job(tmp_path / "job"), data, execution(data, action=action, template_id=template_id, region=TARGET)


def _run(job, data, sent):
    """CodeBuild's own AWS_REGION is the control plane's region."""
    return job.run(data, sent, AWS_REGION=CONTROL_PLANE, AWS_DEFAULT_REGION=CONTROL_PLANE)


def test_the_merchant_teardown_runs_in_the_deployment_region(tmp_path):
    files = {"destroy.sh": _script("merchant-onboarding", "destroy.sh"), "infrastructure/x": "",
             "deploy.auto.tfvars.json": json.dumps({"project_name": "p1"})}
    job, data, sent = _build(tmp_path, files, "merchant-onboarding", action="destroy")
    p = _run(job, data, sent)
    assert p.returncode == 0, p.stdout + p.stderr
    (cdk,) = job.calls("npx", "cdk", "destroy")
    assert f"aws_region={TARGET}" in cdk
    (ssm,) = job.calls("aws", "ssm", "delete-parameter")
    assert ssm[ssm.index("--region") + 1] == TARGET


#: Stands in for a sub-script: records its arguments and the region the CLI and SDKs would use.
_RECORD = '#!/bin/sh\necho "$* cli=$AWS_REGION sdk=$AWS_DEFAULT_REGION" >> "$HOME/regions"\n'


def _kyc_files():
    return {
        "deploy.sh": _script("kyc-governance-insights", "deploy.sh"),
        "deploy/governance/deploy_all.sh": _RECORD,
        "deploy/console-services/deploy_all.sh": _RECORD,
        "deploy/console-services/seed_evaluations.py": "",
        "deploy/console-services/seed_phase3.py": "",
        "iac/terraform/deploy_agent.sh": _RECORD,
        "iac/terraform/infra/x": "", "iac/terraform/runtime/x": "", "iac/terraform/ui/x": "",
        "ui/x": "",
    }


def _regions_asked(job):
    """Every `--region`, and every state backend region, the build put on a command line."""
    calls = job.calls("aws") + job.calls("terraform")
    flags = {c[i + 1] for c in calls for i, a in enumerate(c[:-1]) if a == "--region"}
    backend = {a.split("region=", 1)[1] for c in job.calls("terraform", "init") for a in c
               if a.startswith("-backend-config=region=")}
    return flags, backend


def test_the_kyc_deploy_uses_the_deployment_region_everywhere_but_the_state_backend(tmp_path):
    job, data, sent = _build(tmp_path, _kyc_files(), "kyc-governance-insights")
    p = _run(job, data, sent)
    assert p.returncode == 0, p.stdout[-1500:] + p.stderr[-1500:]
    ran = (job.root / "regions").read_text().splitlines()
    assert len(ran) == 3
    for line in ran:
        assert f"--region {TARGET}" in line and line.endswith(f"cli={TARGET} sdk={TARGET}"), line
    flags, backend = _regions_asked(job)
    assert flags == {TARGET} and backend == {CONTROL_PLANE}
    (apply,) = job.calls("terraform", "apply")
    assert f"aws_region={TARGET}" in apply


def test_the_kyc_agent_state_is_read_from_the_control_plane_region(tmp_path):
    files = {"deploy.sh": "#!/bin/sh\ncd iac/terraform && bash ./deploy_agent.sh\n",
             "iac/terraform/deploy_agent.sh": _script("kyc-governance-insights", "iac/terraform/deploy_agent.sh"),
             "iac/terraform/infra/x": "", "iac/terraform/runtime/x": "", "agent/x": ""}
    job, data, sent = _build(tmp_path, files, "kyc-governance-insights")
    p = _run(job, data, sent)
    assert p.returncode == 0, p.stdout[-1500:] + p.stderr[-1500:]
    flags, backend = _regions_asked(job)
    assert flags == {TARGET} and backend == {CONTROL_PLANE}
    runtime = job.calls("terraform", "apply")[-1]
    assert f"aws_region={TARGET}" in runtime and f"infra_state_region={CONTROL_PLANE}" in runtime


@pytest.mark.parametrize("previous, built", [(TARGET, True), (CONTROL_PLANE, False), ("", True)])
def test_a_kyc_deploy_does_not_move_a_live_state_to_another_region(tmp_path, previous, built):
    job, data, sent = _build(tmp_path, _kyc_files(), "kyc-governance-insights")
    (job.root / "tfoutput").mkdir()
    (job.root / "tfoutput" / "infra.json").write_text(
        json.dumps({"aws_region": {"value": previous}} if previous else {}))
    p = _run(job, data, sent)
    assert (p.returncode == 0) is built, p.stdout[-1500:] + p.stderr[-1500:]
    assert (job.root / "regions").exists() is built
    if not built:
        assert "another region" in p.stderr
        assert job.calls("terraform", "apply") == [] and job.calls("aws", "cloudformation") == []
