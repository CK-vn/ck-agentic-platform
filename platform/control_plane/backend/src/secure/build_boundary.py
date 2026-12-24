"""What the build pipeline may build, decided before anyone is asked to approve it (finding N8).

Template code runs with its build project's IAM role, so that role is held to a boundary
(`infrastructure/modules/build_authority`): it may create roles only on its own path and only
with a permissions boundary. A template that creates roles through CDK, CloudFormation or SAM,
or with scripts of its own, cannot be held to that, so it is not built and not torn down here.

The list below is an allow-list: a template that is not on it is refused, however it got into the
catalog. The state machine and the build check their part again. This is a reviewed constant, not
a setting. The matrix and the manual path are in docs/secure-build-boundary.md.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

DOC = "docs/secure-build-boundary.md"

#: {template id: build project}. `gateway` and `foundation` build one platform template each.
BUILDS = {
    "foundation-stack": "foundation",
    "llm-gateway": "gateway",
    "market-surveillance": "shared",
    "sales-recommend": "shared",
}
FOUNDRY = "foundry-"
FRONTIER_IAC = "terraform"


def state_root(template_id: Any) -> Optional[str]:
    """Where an isolated build keeps the Terraform state; None for the shared build."""
    build = BUILDS.get(str(template_id or ""))
    return build if build in ("gateway", "foundation") else None


def _refusal(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    return {"code": code, "message": message, **extra}


def template_refusal(template_id: Any, iac_type: Any = "terraform", *, existing: bool = False) -> Optional[Dict[str, Any]]:
    """For a template that runs pipeline jobs. `existing`: a deployment of it is already there."""
    template_id = str(template_id or "")
    if (template_id in BUILDS or template_id.startswith(FOUNDRY)) and (iac_type or "terraform") == "terraform":
        return None
    after = (
        "Its resources were not changed. Update or remove them by hand" if existing
        else "Nothing was created. An administrator can deploy it by hand")
    return _refusal(
        "build_not_supported",
        f"The platform does not build '{template_id}' ({iac_type}): it creates IAM roles in a way the build "
        f"pipeline cannot limit. {after} ({DOC}).",
        template_id=template_id)


def frontier_refusal(iac_type: Any) -> Optional[Dict[str, Any]]:
    if iac_type == FRONTIER_IAC:
        return None
    return _refusal(
        "build_not_supported",
        f"Frontier Agents are deployed with Terraform only. {iac_type} creates IAM roles in a way the build "
        f"pipeline cannot limit. Nothing was created ({DOC}).")


def user_pool_refusal(template_id: Any, parameters: Optional[Dict[str, Any]], control_pool: Optional[str]) -> Optional[Dict[str, Any]]:
    """No build may write to the user pool people sign in to this platform with, not even to add
    a client: a client in that pool can be used to obtain this platform's tokens."""
    pool = str((parameters or {}).get("cognito_user_pool_id") or "").strip()
    if not pool or pool != (control_pool or "").strip() or not state_root(template_id):
        return None
    return _refusal(
        "control_user_pool_not_allowed",
        "Single sign-on cannot use this platform's own user pool: a template build may not change it. Use another "
        f"user pool or leave it empty. For a deployment that already has a client there, see {DOC}.",
        fields=["cognito_user_pool_id"])


def record_refusal(deployment: Any, control_pool: Optional[str]) -> Optional[Dict[str, Any]]:
    """For a redeploy or destroy of an existing deployment."""
    refused = (template_refusal(deployment.template_id, deployment.iac_type, existing=True)
               or user_pool_refusal(deployment.template_id, deployment.parameters, control_pool))
    if refused:
        return {**refused, "deployment_id": deployment.deployment_id}
    if state_root(deployment.template_id) != deployment.state_root:
        return _refusal(
            "state_migration_required",
            "This deployment was made before its template had a build of its own, and its Terraform state is still at "
            f"the old location. An administrator must move it first ({DOC}). Nothing was changed.",
            deployment_id=deployment.deployment_id)
    return None


def peer_network_refusal(template_id: Any, records: Iterable[Any], listed: str, *, destroying: bool = False) -> Optional[Dict[str, Any]]:
    """For the shared build, which runs catalog and customer templates. IAM can keep it out of a
    gateway's or foundation's network only when that network is listed in its policies
    (`build_peer_networks`), so one unlisted deployment stops every such build.

    `records`: every deployment record. With an empty list the policies let this build place
    nothing in any network, so a teardown may still run when there is nothing to protect."""
    if state_root(template_id):
        return None
    ids = {i.strip() for i in (listed or "").split(",") if i.strip()}
    missing = sorted(r.deployment_id for r in records if state_root(r.template_id)
                     and getattr(r.status, "value", r.status) != "destroyed" and r.deployment_id not in ids)
    if not missing and (ids or destroying):
        return None
    what = (f"the network of {', '.join(missing[:5])}{' and others' if len(missing) > 5 else ''} is not"
            if missing else "no gateway or foundation network is")
    return _refusal(
        "peer_networks_not_listed",
        f"The platform starts no build of '{template_id}' yet: {what} closed to such builds. An administrator lists "
        f"it in build_peer_networks and applies that first ({DOC}). Nothing was changed.",
        deployment_ids=missing)


def shared_vpc_refusal(template_id: Any, parameters: Optional[Dict[str, Any]], records: Iterable[Any], control_vpc: Optional[str]) -> Optional[Dict[str, Any]]:
    """A gateway needs a VPC of its own: its build is kept out of the control plane's network and
    the foundation's, so it would stop halfway there."""
    vpc = str((parameters or {}).get("existing_vpc_id") or "").strip()
    if state_root(template_id) != "gateway" or not vpc:
        return None
    taken = {str(control_vpc or "").strip()}
    for r in records:
        if state_root(r.template_id) == "foundation" and getattr(r.status, "value", r.status) != "destroyed":
            taken |= {str(source.get(key) or "").strip() for source, key in (
                (r.parameters or {}, "existing_vpc_id"), (r.outputs or {}, "vpc_id"))}
    if vpc not in taken:
        return None
    return _refusal(
        "gateway_needs_its_own_vpc",
        "The gateway cannot be in the VPC of this platform or of a foundation: its build may not change anything there. "
        f"Leave existing_vpc_id empty or use another VPC ({DOC}). Nothing was changed.",
        fields=["existing_vpc_id"])


def was_deployed(deployment: Any) -> bool:
    """Whether resources of this deployment exist as far as the platform knows."""
    return any(getattr(e, "status", None) == "deployed" for e in deployment.status_history or [])


def check_dispatch(deployment: Any, template: Any, templates_dir: str) -> None:
    """The last check before an execution starts. Raises ValueError.

    An isolated build has rights no other build has, so it only ever gets the platform's own
    template, packaged and hashed by this server."""
    if template_refusal(deployment.template_id, deployment.iac_type):
        raise ValueError(f"template '{deployment.template_id}' is not built by this pipeline")
    root = state_root(deployment.template_id)
    if not root:
        return
    if deployment.state_root != root:
        raise ValueError("the Terraform state of this deployment has not been moved")
    if Path(template.path).resolve() != (Path(templates_dir) / deployment.template_id).resolve():
        raise ValueError(f"'{deployment.template_id}' is not the platform's own template")
    if not deployment.s3_key or not re.fullmatch(r"[0-9a-f]{64}", deployment.s3_sha256 or ""):
        raise ValueError("no packaged bundle is recorded for this deployment")
