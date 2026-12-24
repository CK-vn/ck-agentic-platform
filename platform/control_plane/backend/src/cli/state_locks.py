"""The state leases that are held, and the release of one whose run is over.

    python -m cli.state_locks                                   # from backend/src: list what is held
    python -m cli.state_locks release <state>                   # release a run that is provably over
    python -m cli.state_locks release <state> --checked-nothing-running

A lease never expires. `release` refuses while Step Functions or CodeBuild says the run is still
going. When they cannot say how it ended (a killed build, no build id, no access) it refuses
unless the operator states that they looked and nothing is running. A lease held by anything
other than a pipeline run (an offline state migration) is never released here.
See docs/secure-teardown-runbook.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError

from services import state_lock

#: `over`: provably. `unknown`: only a person who looked may release it.
OVER, UNKNOWN, RUNNING, OFFLINE = "over", "unknown", "running", "offline"


def _rows(table: Any) -> List[Dict[str, Any]]:
    rows, kwargs = [], {"ConsistentRead": True}
    while True:
        page = table.scan(**kwargs)
        rows += [i for i in page.get("Items", []) if i.get("sk") == state_lock.SK and i.get("holder_token")]
        if "LastEvaluatedKey" not in page:
            return rows
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _execution(row: Dict[str, Any], sfn: Any) -> Optional[str]:
    """The execution's status; None when none was ever created."""
    arn = row.get("holder_execution_arn")
    if not arn:
        name, machine = row.get("holder_execution_name"), row.get("holder_state_machine_arn")
        if not name:
            return None  # StartExecution was not called, and can no longer be once the lease is gone
        arn = f"{machine.replace(':stateMachine:', ':execution:')}:{name}"
    try:
        return str(sfn.describe_execution(executionArn=arn)["status"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
            return None  # a start that arrives later finds no lease and builds nothing
        raise


def examine(row: Dict[str, Any], sfn: Any, codebuild: Any) -> Tuple[str, str]:
    """(verdict, why) for one held lease. Read-only."""
    action = row.get("holder_action")
    if action == "recovery":  # `cli.confirm_destroyed` releases it itself; a crashed one could not
        return UNKNOWN, "held by a recovery that did not finish; release it once you know it is not running"
    if action not in ("deploy", "destroy"):
        return OFFLINE, f"held by an offline {action}; only that procedure releases it"
    try:
        execution = _execution(row, sfn)
        if execution == "RUNNING":
            return RUNNING, "the pipeline execution is running"
        build_id, status = row.get("holder_build_id"), None
        if build_id:
            found = codebuild.batch_get_builds(ids=[build_id]).get("builds") or []
            status = found[0]["buildStatus"] if found else None
    except (ClientError, BotoCoreError) as exc:
        return UNKNOWN, f"the run could not be read ({type(exc).__name__})"
    if status == "IN_PROGRESS":
        return RUNNING, f"build {build_id} is running"
    if status in ("SUCCEEDED", "FAILED"):
        return OVER, f"build {build_id} ended {status}"
    if status:
        return UNKNOWN, f"build {build_id} was stopped ({status}); cloud operations it began may still run"
    if build_id:
        return UNKNOWN, f"build {build_id} is not known to CodeBuild"
    if execution is None:
        return OVER, "no execution was created"
    return UNKNOWN, f"the execution ended {execution} without recording a build"


def held(table: Any, sfn: Any, codebuild: Any) -> List[Dict[str, Any]]:
    out = []
    for row in _rows(table):
        verdict, why = examine(row, sfn, codebuild)
        out.append({"state": row["pk"][len("STATE#"):], "verdict": verdict, "why": why,
                    **{k: v for k, v in row.items() if k.startswith(("holder_", "acquired")) and k != "holder_token"}})
    return out


def release(table: Any, sfn: Any, codebuild: Any, state: str, *, checked: bool = False) -> Tuple[bool, str]:
    row = next((r for r in _rows(table) if r["pk"] == f"STATE#{state}"), None)
    if row is None:
        return False, "no lease is held on that state"
    verdict, why = examine(row, sfn, codebuild)
    if verdict != OVER and not (verdict == UNKNOWN and checked):
        return False, why
    # By token: a lease taken after this one was read is left alone.
    if not state_lock.release(table, state, row["holder_token"]):
        return False, "the lease changed hands while it was being read; look again"
    return True, why


def main(argv: List[str]) -> int:
    from core import aws_clients, region_config
    from core.config import settings

    parser = argparse.ArgumentParser(prog="python -m cli.state_locks", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command")
    one = sub.add_parser("release")
    one.add_argument("state")
    one.add_argument("--checked-nothing-running", action="store_true")
    args = parser.parse_args(argv)
    region = region_config.control_region()
    table = aws_clients.resource("dynamodb", settings.AWS_REGION).Table(settings.DEPLOYMENTS_TABLE_NAME)
    sfn, codebuild = aws_clients.client("stepfunctions", region), aws_clients.client("codebuild", region)
    if args.command != "release":
        for line in held(table, sfn, codebuild):
            print(json.dumps(line, default=str))
        return 0
    released, why = release(table, sfn, codebuild, args.state, checked=args.checked_nothing_running)
    print(json.dumps({"state": args.state, "released": released, "why": why}))
    return 0 if released else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
