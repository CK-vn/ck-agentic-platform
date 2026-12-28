"""Read the published Kiro Enterprise policy associated with the configured pilot profile."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from typing import Any

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import BotoCoreError

from secure.clients import TransportError, status_code
from secure.gateway import default_transport

_REGIONS = {"us-east-1", "eu-central-1"}
_OPERATION = "KiroControlPlaneQDeveloperService.ListEnterpriseManagementResources"


def _page(region: str, cursor: str | None) -> dict[str, Any]:
    url = f"https://management.{region}.kiro.dev/"
    headers = {"Content-Type": "application/x-amz-json-1.0", "X-Amz-Target": _OPERATION}
    body = {"maxResults": 50}
    if cursor:
        body["nextToken"] = cursor
    request = AWSRequest(method="POST", url=url, data=json.dumps(body).encode(), headers=headers)
    credentials = boto3.Session().get_credentials()
    if credentials is None:
        raise TransportError("aws_credentials_unavailable")
    SigV4Auth(credentials.get_frozen_credentials(), "q", region).add_auth(request)
    response = default_transport(
        "POST", url, headers=dict(request.headers), body=request.body, timeout=3.0, max_bytes=256 * 1024,
    )
    if reason := status_code(response.status):
        raise TransportError(reason)
    if response.truncated:
        raise TransportError("response_too_large")
    try:
        payload = json.loads(response.body)
    except ValueError:
        raise TransportError("bad_response") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("resources"), list):
        raise TransportError("bad_response")
    return payload


def read_kiro_enterprise_policy() -> dict[str, Any]:
    """Profile-side configuration evidence. No vendor read reports what a device applied.

    `enforcing_revision` is the oldest revision any profile associated with the control is still
    serving in this Region, so a shared control can report less than this profile has.
    """
    region = os.environ.get("CK_CODING_KIRO_REGION", "").strip()
    profile = os.environ.get("CK_CODING_KIRO_PROFILE_ID", "").strip()
    result: dict[str, Any] = {
        "source": "kiro_enterprise_management",
        "observed_at": datetime.now(timezone.utc),
        "device_applied": "unverified",
    }
    if not region or not profile:
        return {**result, "state": "not_configured"}
    if region not in _REGIONS or len(profile) > 128:
        return {**result, "state": "unsupported", "reason": "profile_configuration_invalid"}

    cursor = None
    try:
        for _ in range(5):
            page = _page(region, cursor)
            for resource in page["resources"]:
                scopes = resource.get("associatedScopes") if isinstance(resource, dict) else None
                if not isinstance(scopes, list) or not any(
                    isinstance(scope, dict) and scope.get("scopeType") == "PROFILE" and scope.get("scopeId") == profile
                    for scope in scopes
                ):
                    continue
                revision = resource.get("enforcingRevision")
                if type(revision) is not int or revision < 1:
                    return {**result, "state": "unverified", "reason": "enforcing_revision_missing"}
                observed = {**result, "state": "observed", "region": region, "enforcing_revision": revision}
                latest = resource.get("latestRevision")
                if type(latest) is int and latest >= revision:
                    observed["latest_revision"] = latest
                return observed
            cursor = page.get("nextToken")
            if not cursor:
                return {**result, "state": "unverified", "reason": "profile_policy_not_observed"}
            if not isinstance(cursor, str) or len(cursor) > 2048:
                raise TransportError("bad_response")
    except BotoCoreError:
        return {**result, "state": "unavailable", "reason": "aws_credentials_unavailable"}
    except TransportError as exc:
        return {**result, "state": "unavailable", "reason": exc.code}
    return {**result, "state": "partial", "reason": "page_limit"}
