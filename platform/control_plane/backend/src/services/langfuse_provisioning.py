"""
Langfuse project keys of a use case.

A deployment that traces to Langfuse gets the keys of its use case's own project, which an
operator stores in the Secrets Manager secret `langfuse-<use_case>-keys`. The backend creates
neither the project nor the secret (it has no Langfuse login), and there is no shared project
to fall back to.
"""

import json
import logging

from core import aws_clients
from secure import commands, deploy_inputs

logger = logging.getLogger(__name__)

_KEY_FIELDS = ("langfuse_public_key", "langfuse_secret_key")


class LangfuseProjectNotReady(commands.CommandError):
    """The use case has no usable project keys. Retryable, and never "trace somewhere else"."""

    status_code, code = 503, "langfuse_project_not_ready"


def require_project(use_case_name: str, *, region: str, account: str) -> str:
    """ARN of the use case's own key secret, or `LangfuseProjectNotReady`. Reads only."""
    name = deploy_inputs.project_secret_name(use_case_name)
    try:
        client = aws_clients.client("secretsmanager", region)
        arn = deploy_inputs.verify_project_secret(
            "LANGFUSE_SECRET_NAME", name, use_case=use_case_name, region=region, account=account, client=client)
        keys = json.loads(client.get_secret_value(SecretId=arn)["SecretString"])
        if not all(isinstance(keys.get(field), str) and keys[field].strip() for field in _KEY_FIELDS):
            raise ValueError("incomplete")
    except Exception as e:  # noqa: BLE001 - missing, foreign, unreadable or incomplete: not ready
        # The type only: a parse error holds the document it failed on.
        logger.warning("Langfuse project of %s is not ready: %s", use_case_name, type(e).__name__)
        raise LangfuseProjectNotReady(
            f"The Langfuse project keys of '{use_case_name}' are not ready. Nothing was written. An operator "
            f"stores them in the Secrets Manager secret '{name}' in {region}, with {' and '.join(_KEY_FIELDS)}, "
            f"tagged managed_by=fsi-agent-kit and use_case={use_case_name}.",
            retryable=True) from None
    return arn
