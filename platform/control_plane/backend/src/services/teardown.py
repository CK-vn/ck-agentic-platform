"""What the platform can tear down, decided before anyone is asked to approve it.

Read-only. The destroy preflight runs this before the approval and again before the effect,
and `cli.teardown_inventory` runs it over every record ahead of a rollout. It mirrors the
dispatch in `modules/codebuild/buildspec.yml`: a destroy runs `destroy.sh`, or Terraform in
reverse order, or nothing at all.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from models.deployment import Deployment, DeploymentStatus
from secure import deploy_inputs
from services.pipeline_inputs import FoundryPipelineInput, PipelineInput

FOUNDRY = "foundry-"
#: Deployments whose Terraform state lives at `foundry/<use case>/<framework>/`.
_SHARED_STATE = (FOUNDRY, "app-factory-")
#: Statuses that claim nothing is running.
_NOT_LIVE = frozenset({DeploymentStatus.FAILED.value, DeploymentStatus.DESTROYED.value, DeploymentStatus.ROLLED_BACK.value})


#: Templates that ship a destroy.sh the platform must not run, and why.
_MANUAL_ONLY = {
    "kyc-governance-insights": "Its destroy script reports success when a CloudFormation stack is not deleted, and "
                               "earlier deployments may be in another region than the record says.",
    "agent-safety": "Its destroy script requires a named AWS profile and a typed confirmation.",
    "agentcore-in-a-box": "Its destroy script asks for a typed confirmation, and when forced in a fresh build it "
                          "deletes nothing and still succeeds.",
    "ai-eval-platform": "Its destroy script asks for a typed confirmation.",
}


def is_foundry(deployment: Deployment) -> bool:
    return bool(deployment.template_id and deployment.template_id.startswith(FOUNDRY))


def status_of(deployment: Deployment) -> str:
    return getattr(deployment.status, "value", deployment.status)


def all_records(svc: Any) -> List[Deployment]:
    """Every deployment record. A partial scan would hide the one that matters, so it pages."""
    records, kwargs = [], {}
    while True:
        page = svc.table.scan(**kwargs)
        records += [svc._from_item(i) for i in page.get("Items", []) if i.get("sk") == "META"]
        if "LastEvaluatedKey" not in page:
            return records
        kwargs = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


def build_parameters(deployment: Deployment) -> Dict[str, str]:
    """The parameters a destroy execution would carry to the build."""
    stored = deployment.parameters or {}
    if is_foundry(deployment):
        return FoundryPipelineInput.from_dict(stored).to_sfn_parameters()
    return PipelineInput.from_dict(
        stored,
        use_case_id=stored.get("USE_CASE_ID") or deployment.template_id,
        framework=stored.get("FRAMEWORK") or deployment.framework_id or "default",
        deployment_pattern=stored.get("DEPLOYMENT_PATTERN") or deployment.iac_type or "default",
    ).to_sfn_parameters()


def method(deployment: Deployment, template: Any) -> str:
    """How the build would tear this record down; the approval names it (secure.approval_review)."""
    if is_foundry(deployment):
        return "foundry-stages"
    path = str(getattr(template, "path", "") or "")
    return "destroy-script" if path and (Path(path) / "destroy.sh").is_file() else "terraform"


def _refusal(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    return {"code": code, "message": message, **extra}


def _manual(deployment: Deployment, why: str) -> Dict[str, Any]:
    return _refusal(
        "destroy_manual_teardown_required",
        f"{why} Nothing was changed. Inspect the deployment and remove its resources by hand "
        "(docs/secure-teardown-runbook.md).",
        deployment_id=deployment.deployment_id)


def _identifiers(deployment: Deployment) -> Optional[Dict[str, Any]]:
    fields = deploy_inputs.bad_build_values(
        deployment_id=deployment.deployment_id, iac_type=deployment.iac_type, region=deployment.aws_region,
        parameters=build_parameters(deployment))
    if not fields:
        return None
    return _refusal(
        "destroy_identifiers_invalid",
        "The build would refuse these stored values, so no teardown can run from this record. Correct the "
        "record after checking the real resources, or remove them by hand (docs/secure-teardown-runbook.md).",
        fields=fields, deployment_id=deployment.deployment_id)


def state_key(deployment: Deployment) -> Optional[str]:
    """Where this record's multi-stage Terraform state lives, or None if it has no such state."""
    if not str(deployment.template_id or "").startswith(_SHARED_STATE):
        return None
    params = deployment.parameters or {}
    use_case, framework = params.get("USE_CASE_ID"), params.get("FRAMEWORK")
    return f"foundry/{use_case}/{framework}" if use_case and framework else None


def foundry_refusal(deployment: Deployment, records: Iterable[Deployment]) -> Optional[Dict[str, Any]]:
    bad = _identifiers(deployment)
    if bad:
        return bad
    key = state_key(deployment)
    if not key:
        return _manual(deployment, "The record does not say which use case and framework own its Terraform state.")
    if not deployment.s3_key:
        return _manual(deployment, "No platform bundle was recorded for this deployment (it was built from a Git "
                                   "repository, or never packaged), so the platform does not know what was applied.")
    sharing = sorted(r.deployment_id for r in records
                     if r.deployment_id != deployment.deployment_id and state_key(r) == key and status_of(r) not in _NOT_LIVE)
    if sharing:
        return _refusal(
            "destroy_shared_state",
            f"Other live deployments use the same Terraform state ({key}), so this destroy would remove their "
            "resources too. Nothing was changed. See docs/secure-teardown-runbook.md.",
            deployment_ids=sharing, deployment_id=deployment.deployment_id)
    return None


def template_refusal(deployment: Deployment, template: Any, legacy_secrets: List[str]) -> Optional[Dict[str, Any]]:
    """For a catalog template that has pipeline jobs."""
    bad = _identifiers(deployment)
    if bad:
        return bad
    path = str(getattr(template, "path", "") or "")

    def has(name: str) -> bool:
        return bool(path) and (Path(path) / name).is_file()

    if not has("destroy.sh") and (has("deploy.sh") or deployment.iac_type != "terraform"):
        return _refusal(
            "destroy_unsupported",
            f"Template '{deployment.template_id}' has no teardown the platform can run (no destroy.sh), so a destroy "
            "would delete nothing. Nothing was changed. Remove its resources by hand "
            "(docs/secure-teardown-runbook.md).",
            deployment_id=deployment.deployment_id)
    if deployment.template_id in _MANUAL_ONLY:
        return _manual(deployment, _MANUAL_ONLY[deployment.template_id])
    if legacy_secrets:
        return {**_manual(deployment, "This record stores raw secret inputs from before secret references; its bundle "
                                      "and scripts predate the current packaging and are not run."),
                "fields": [deploy_inputs.label(n) for n in legacy_secrets]}
    return None
