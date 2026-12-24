"""Read-only: what each deployment record needs before it can be torn down.

    python -m cli.teardown_inventory          # from backend/src, with the backend's environment

One JSON object per line. `destroy` is `supported`, `destroyed` (a teardown build completed),
`destroyed_unverified` (check the account), or the reason the platform refuses
(see docs/secure-teardown-runbook.md). Field names only, never values. It runs the
destroy preflight's own checks, so it cannot disagree with the API, and writes nothing.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import HTTPException

from api.routes import deployments
from secure import deploy_inputs
from services import teardown


def _row(record: Any, svc: Any) -> Dict[str, Any]:
    template = None if teardown.is_foundry(record) else deployments.get_catalog().get_template(record.template_id)
    row: Dict[str, Any] = {
        "deployment_id": record.deployment_id,
        "template_id": record.template_id,
        "status": teardown.status_of(record),
        "aws_region": record.aws_region,
        "s3_bucket": record.s3_bucket,
        "s3_key": record.s3_key,
        "bundle_bound": bool(record.s3_sha256),
        "legacy_secret_fields": [deploy_inputs.label(n) for n in deployments._legacy_raw_secrets(record, template)]
        if template else [],
        "fixed_project_name_mismatch": bool(
            template and deployments._other_project_name(template, record.parameters or {})),
    }
    if row["status"] == "destroyed":
        # Without the marker an earlier release wrote the status, which did not prove a teardown ran.
        row["destroy"] = "destroyed" if record.destroy_confirmed_at else "destroyed_unverified"
        return row
    try:
        deployments._require_destroyable(record, svc)
        deployments._refuse_existing_build(record, destroying=True)
        row["destroy"] = "supported"
    except HTTPException as e:
        detail = e.detail if isinstance(e.detail, dict) else {}
        row["destroy"] = detail.get("code") or ("template_not_found" if e.status_code == 404 else "no_destroy_path")
        row.update({k: detail[k] for k in ("fields", "deployment_ids") if k in detail})
    return row


def inventory() -> List[Dict[str, Any]]:
    svc = deployments.get_deploy_svc()
    return [_row(record, svc) for record in teardown.all_records(svc)]


if __name__ == "__main__":
    for line in inventory():
        print(json.dumps(line, default=str))
