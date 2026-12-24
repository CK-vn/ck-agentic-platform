"""App Factory deployment is turned off (review finding F1).

A person can only approve what exists. An App Factory build asks a model to write code
AFTER the approval, with a build role that can change most of the account, and deploys what
it wrote. No approval of the submission text covers that code.

This is a constant, not a setting: turning it back on is a reviewed code change that adds
the staged flow of `platform/control_plane/docs/app-factory-staged-approval.md` (generate without deploy rights,
review the exact artifact, approve and deploy that digest). Every way to a build calls
`refuse()`; capturing and reading submissions does not.
"""

from __future__ import annotations

from typing import Any, Dict, NoReturn

from secure.commands import CommandError

REASON = (
    "App Factory deployment is turned off: the generated code would be built and deployed before "
    "anyone can review it. Your submission is kept. Deployment returns when generated code can be "
    "reviewed and approved first."
)


class AppFactoryDeployDisabled(CommandError):
    status_code, code = 409, "app_factory_deploy_disabled"


def refuse() -> NoReturn:
    raise AppFactoryDeployDisabled(REASON)


def is_app_factory(template_id: Any) -> bool:
    return str(template_id or "").startswith("app-factory-")


def refuse_template(template_id: Any) -> None:
    if is_app_factory(template_id):
        refuse()


def availability() -> Dict[str, Any]:
    """What a submission response tells the UI about deploying it."""
    return {"available": False, "code": AppFactoryDeployDisabled.code, "reason": REASON}
