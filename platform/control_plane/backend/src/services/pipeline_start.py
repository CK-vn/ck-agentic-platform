"""Did a failed StartExecution start anything?

One question with one safe default. `never_started` is True only when the answer is certain;
a caller must treat False as "it may be running" and undo nothing.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError, ParamValidationError

#: Refusals Step Functions documents for StartExecution, given before an execution exists.
#: `ExecutionAlreadyExists` is absent on purpose: it means one does.
_REFUSED = frozenset({
    "AccessDeniedException", "ExecutionLimitExceeded", "InvalidArn", "InvalidExecutionInput", "InvalidName",
    "StateMachineDeleting", "StateMachineDoesNotExist", "ValidationException",
})


class StartRefused(Exception):
    """This platform refused to start the pipeline BEFORE it called Step Functions.

    Raise it, or a subclass, only on a path where no StartExecution request can have been sent.
    `detail` is written for the user and is returned with HTTP 409."""

    def __init__(self, detail: Any):
        super().__init__("pipeline start refused before it was requested")
        self.detail = detail


def never_started(exc: BaseException) -> bool:
    """True only when the request was never sent, or its first and only attempt was refused.

    The SDK retries on its own. An earlier attempt may have started the execution even if the
    last answer is a refusal, so any retry, or a missing retry count, makes this False."""
    # The exact types, never an attribute an exception happens to carry. botocore raises
    # ParamValidationError before it builds a request.
    if isinstance(exc, (StartRefused, ParamValidationError)):
        return True
    if not isinstance(exc, ClientError) or exc.operation_name != "StartExecution":
        return False
    meta = exc.response.get("ResponseMetadata") or {}
    return (meta.get("RetryAttempts") == 0 and 400 <= int(meta.get("HTTPStatusCode") or 0) < 500
            and (exc.response.get("Error") or {}).get("Code") in _REFUSED)
