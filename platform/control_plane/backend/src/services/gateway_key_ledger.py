"""One durable row per gateway key: `pk = DEPLOY#<deployment id>`, `sk = GWKEY`.

It lives beside the deployment record, not in it, because that record is saved whole by several
writers and would lose a concurrent change. The row is written before the key is minted, so a
key can never exist without something that will clean it up. It holds names, ids and codes,
never key material, and it has neither `status` nor `template_id`, so nothing that looks for
deployment records can take it for one.

States:

* `held`    a key may exist, and it is not yet certain that a pipeline runs with it
* `in_use`  the deployment's pipeline started
* `due`     nothing uses the key any more: revoke it (`services.gateway_key_cleanup`)
* `closed`  finished; `key_outcome` says how

Every change is conditional on the state it leaves, so repeats and races change nothing.

The scheduled task's role may update only `ATTRIBUTES` and the deployment record's
`status_history` (modules/ecs/key_cleanup.tf). IAM sees the partition key, not `sk`, so the names
here must stay different from every other field of a deployment record. That is also why rows
are created with a conditional update and never with a put, which could replace a record.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional

from botocore.exceptions import ClientError

SK = "GWKEY"
#: Everything a row can hold besides its key.
ATTRIBUTES = frozenset({
    "key_state", "key_reason", "key_use_case", "key_framework", "key_region", "key_secret_name", "key_gateway_id",
    "key_gateway_endpoint", "key_state_machine_arn", "key_opened_at", "key_attempts", "key_next_attempt_at", "key_lease",
    "key_lease_until", "key_outcome", "key_code", "key_finished_at", "key_events", "key_audited",
})
HELD, IN_USE, DUE, CLOSED = "held", "in_use", "due", "closed"


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(at: datetime) -> str:
    """Fixed width, so the strings compare in time order inside DynamoDB conditions."""
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def key(deployment_id: str) -> Dict[str, str]:
    return {"pk": f"DEPLOY#{deployment_id}", "sk": SK}


def event(at: datetime, text: str) -> Dict[str, str]:
    return {"at": stamp(at), "event": text}


def _conditional(write: Any, **kwargs: Any) -> bool:
    try:
        write(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
    return True


def deployment_of(row: Mapping[str, Any]) -> str:
    return str(row["pk"]).removeprefix("DEPLOY#")


def read(table: Any, deployment_id: str) -> Optional[Dict[str, Any]]:
    return table.get_item(Key=key(deployment_id), ConsistentRead=True).get("Item")


def open_row(table: Any, *, deployment_id: str, use_case: str, framework: str, region: str, secret_name: str,
             gateway: Mapping[str, str], state_machine_arn: str, state: str = HELD, reason: str = "minting") -> bool:
    """Record the intent to hold a key. False when the deployment already has a row."""
    at = now()
    values = {
        "key_state": state, "key_reason": reason, "key_use_case": use_case, "key_framework": framework,
        "key_region": region, "key_secret_name": secret_name, "key_gateway_id": str(gateway.get("deployment_id") or ""),
        "key_gateway_endpoint": str(gateway.get("endpoint") or ""), "key_state_machine_arn": state_machine_arn,
        "key_attempts": 0, "key_opened_at": stamp(at), "key_next_attempt_at": stamp(at),
        "key_events": [event(at, f"{state}: {reason}")],
    }
    return _conditional(
        table.update_item, Key=key(deployment_id), UpdateExpression="SET " + ", ".join(f"{k} = :{k}" for k in values),
        ConditionExpression="attribute_not_exists(pk)", ExpressionAttributeValues={f":{k}": v for k, v in values.items()})


def move(table: Any, deployment_id: str, *, leave: str, to: str, reason: str) -> bool:
    """`leave` -> `to`. False when the row is missing or in another state."""
    at = now()
    return _conditional(
        table.update_item, Key=key(deployment_id),
        UpdateExpression="SET key_state = :to, key_reason = :reason, key_next_attempt_at = :now, "
                         "key_events = list_append(key_events, :event)",
        ConditionExpression="key_state = :leave",
        ExpressionAttributeValues={":to": to, ":leave": leave, ":reason": reason, ":now": stamp(at),
                                   ":event": [event(at, f"{to}: {reason}")]})


def claim(table: Any, deployment_id: str, token: str, lease: timedelta) -> Optional[Dict[str, Any]]:
    """The row, for the one worker that may act on it now; None for everyone else. A claim
    whose worker died is free again when its lease ends."""
    at = now()
    won = _conditional(
        table.update_item, Key=key(deployment_id),
        UpdateExpression="SET key_lease = :token, key_lease_until = :until, key_attempts = key_attempts + :one, "
                         "key_events = list_append(key_events, :event)",
        ConditionExpression="key_state = :due AND key_next_attempt_at <= :now AND "
                            "(attribute_not_exists(key_lease_until) OR key_lease_until < :now)",
        ExpressionAttributeValues={":token": token, ":until": stamp(at + lease), ":one": 1, ":due": DUE, ":now": stamp(at),
                                   ":event": [event(at, "attempt started")]})
    row = read(table, deployment_id) if won else None
    return row if row and row.get("key_lease") == token else None


def finish(table: Any, deployment_id: str, token: str, *, state: str, outcome: str, code: str,
           next_attempt_at: datetime, history: Optional[Dict[str, Any]] = None) -> bool:
    """End the claimed attempt and, in the same transaction, add `history` to the deployment
    record. False when the claim was lost: then nothing is written, and the new holder reports."""
    at = now()
    items = [{"Update": {
        "TableName": table.name, "Key": key(deployment_id),
        "UpdateExpression": "SET key_state = :state, key_outcome = :outcome, key_code = :code, "
                            "key_next_attempt_at = :next, key_finished_at = :now, "
                            "key_events = list_append(key_events, :event) REMOVE key_lease, key_lease_until",
        "ConditionExpression": "key_lease = :token AND key_state = :due",
        "ExpressionAttributeValues": {":state": state, ":outcome": outcome, ":code": code, ":next": stamp(next_attempt_at),
                                      ":now": stamp(at), ":event": [event(at, f"{outcome}: {code}")], ":token": token, ":due": DUE}}}]
    if history:
        items.append({"Update": {
            "TableName": table.name, "Key": {"pk": f"DEPLOY#{deployment_id}", "sk": "META"},
            "UpdateExpression": "SET status_history = list_append(if_not_exists(status_history, :none), :entry)",
            "ConditionExpression": "attribute_exists(pk)",
            "ExpressionAttributeValues": {":none": [], ":entry": [history]}}})
    try:
        table.meta.client.transact_write_items(TransactItems=items)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            return False
        raise
    return True


def reopen(table: Any, deployment_id: str, outcome: str) -> bool:
    """Give a row that ended with `outcome` a new set of attempts. Only once the audit log holds
    that ending (`key_audited`): reopening forgets the mark, so no sweep would write it later."""
    at = now()
    return _conditional(
        table.update_item, Key=key(deployment_id),
        UpdateExpression="SET key_state = :due, key_attempts = :zero, key_next_attempt_at = :now, "
                         "key_events = list_append(key_events, :event) REMOVE key_audited",
        ConditionExpression="key_state = :closed AND key_outcome = :outcome AND key_audited = :yes",
        ExpressionAttributeValues={":due": DUE, ":closed": CLOSED, ":zero": 0, ":now": stamp(at), ":outcome": outcome, ":yes": True,
                                   ":event": [event(at, "reopened by an operator")]})


def audited(table: Any, deployment_id: str, closing: int) -> None:
    """The audit log holds the closing that had `closing` events. A later closing of a
    reopened row has more (events are only appended), and stays unmarked until its own record
    is written."""
    _conditional(table.update_item, Key=key(deployment_id), UpdateExpression="SET key_audited = :yes",
                 ConditionExpression=f"key_state = :closed AND attribute_not_exists(key_events[{int(closing)}])",
                 ExpressionAttributeValues={":yes": True, ":closed": CLOSED})
