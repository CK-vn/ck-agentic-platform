"""World for the gateway-key lifecycle tests (not a test module): the deploy world plus a
LiteLLM that remembers its keys, a clock, and Step Functions that can be asked about executions.

The LiteLLM answers follow the v1.106.6 source (`key_management_endpoints.py`): deleting an
unknown key is a 404, a deleted key is reported from the archive with `status: deleted`, a key
it never had is a 404 with its own error body, and an alias is unique.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import boto3
import pytest
from botocore.exceptions import ClientError

from secure_alt_deploy_world import ACCOUNT, ENDPOINT, REGION, REQUESTER, policy
from test_secure_alt_deploy_secrets import world as deploy_world  # noqa: F401 - fixture

from core import safe_fetch

HEADERS = {"x-test-principal": REQUESTER}


def aws_error(code, operation, *, retries=0, status=400):
    return ClientError({"Error": {"Code": code, "Message": f"arn:aws:iam::{ACCOUNT}:role/x"},
                        "ResponseMetadata": {"RetryAttempts": retries, "HTTPStatusCode": status}}, operation)


class LiteLLM:
    def __init__(self):
        self.calls, self.keys, self.archive, self.faults, self.lock = [], {}, set(), {}, threading.Lock()

    def fault(self, path, *faults):
        """The next answers on `path`: an exception, an HTTP status, or ("lost", exc): done, but unanswered."""
        self.faults[path] = list(faults)

    def paths(self, suffix):
        return [c for c in self.calls if c[1].endswith(suffix)]

    @property
    def deleted(self):
        """(url, keys) of every delete request that was sent."""
        return [(c[1], c[2]["keys"]) for c in self.paths("/key/delete")]

    def fetch(self, url, method="GET", body=None, params=None, headers=None, **kw):
        with self.lock:
            path = "/key/" + url.rsplit("/", 1)[1]
            body = json.loads(body) if body else dict(params or {})
            self.calls.append((method, url, body, headers["Authorization"]))
            queue = self.faults.get(path) or []
            fault = queue.pop(0) if queue else None
            if isinstance(fault, BaseException):
                raise fault
            if isinstance(fault, int):
                return self._answer(fault, {"error": {"message": "unavailable"}})
            status, out = getattr(self, "_" + path.rsplit("/", 1)[1])(body)
            if isinstance(fault, tuple):
                raise fault[1]
            return self._answer(status, out)

    @staticmethod
    def _answer(status, body):
        return SimpleNamespace(status=status, truncated=False, json=lambda: body)

    def _generate(self, body):
        if any(k["key_alias"] == body["key_alias"] for k in self.keys.values()):
            return 400, {"error": {"message": "Key with alias already exists"}}
        plain = f"sk-virtual-{len(self.keys) + len(self.archive) + 1:04d}"
        token = hashlib.sha256(plain.encode()).hexdigest()
        self.keys[token] = {"token": token, "key_alias": body["key_alias"], "metadata": body["metadata"]}
        return 200, {"key": plain}

    def _delete(self, body):
        wanted = {k if len(k) == 64 else hashlib.sha256(k.encode()).hexdigest() for k in body["keys"]}
        if not wanted & set(self.keys):
            return 404, {"error": {"message": "{'error': 'No keys found'}"}}
        for token in wanted & set(self.keys):
            del self.keys[token]
            self.archive.add(token)
        return 200, {"deleted_keys": body["keys"]}

    def _info(self, body):
        if body["key"] in self.keys:
            return 200, {"key": body["key"], "info": {"status": "active"}}
        if body["key"] in self.archive:
            return 200, {"key": body["key"], "info": {"status": "deleted"}}
        return 404, {"error": {"message": "Key not found in database", "type": "not_found_error"}}

    def _list(self, body):
        rows = [k for k in self.keys.values() if k["key_alias"] == body["key_alias"]]
        return 200, {"keys": rows, "total_count": len(rows)}


class Clock:
    def __init__(self):
        self.offset = timedelta()

    def now(self):
        return datetime.now(timezone.utc) + self.offset

    def advance(self, **delta):
        self.offset += timedelta(**delta)


@pytest.fixture
def world(deploy_world, monkeypatch):  # noqa: F811
    """Auto-approved deploys, an LLM gateway that answers, and a clock tests can move."""
    from core.config import settings
    from services import gateway_key_ledger as ledger

    w = deploy_world
    w.policies.policies = [policy(mode="auto_approve")]
    w.lite, w.clock, w.audited, w.asked = LiteLLM(), Clock(), [], []
    monkeypatch.setattr(safe_fetch, "fetch_internal", w.lite.fetch)
    monkeypatch.setattr(ledger, "now", w.clock.now)
    monkeypatch.setattr(settings, "GOVERN_AUDIT_TABLE_NAME", "govern-audit", raising=False)

    w.audit_down = False
    held, one_put_at_a_time = set(), threading.Lock()

    def service():
        def append(req, created_by):
            w.audited.append((req, created_by))
            return SimpleNamespace(id="e1")

        def append_once(req, *, event_id, ts, created_by):
            """The store's conditional put: one record per (ts, id). A refused append is seen too."""
            with one_put_at_a_time:
                if (ts, event_id) in held:
                    return
                w.audited.append((req, created_by))
                if w.audit_down:
                    raise ConnectionError("the audit table is down")
                held.add((ts, event_id))
        return SimpleNamespace(append=append, was_buffered=lambda _id: w.audit_down, append_once=append_once)

    from secure import audit
    monkeypatch.setattr(audit, "service_provider", service)

    started, real_start = set(), w.sfn.start_execution
    w.sfn.start_error = None

    def start(**kw):
        error = w.sfn.start_error
        if isinstance(error, tuple):  # ("lost", exc): started, but the answer never came
            started.add(kw["name"])
            real_start(**kw)
            raise error[1]
        if error:
            raise error
        started.add(kw["name"])
        return real_start(**kw)

    def describe(executionArn):  # noqa: N803
        w.asked.append(executionArn)
        assert executionArn.startswith(f"arn:aws:states:{REGION}:{ACCOUNT}:execution:x:")
        if w.sfn.describe_error:
            raise w.sfn.describe_error
        if executionArn.rsplit(":", 1)[1] not in started:
            raise aws_error("ExecutionDoesNotExist", "DescribeExecution")
        return {"status": "RUNNING"}

    w.sfn.start_execution, w.sfn.describe_execution, w.sfn.describe_error = start, describe, None
    return w


def sm():
    return boto3.client("secretsmanager", region_name=REGION)


def keys():
    """name -> (value, tags) of every virtual-key secret."""
    return {s["Name"]: (json.loads(sm().get_secret_value(SecretId=s["Name"])["SecretString"]),
                        {t["Key"]: t["Value"] for t in s.get("Tags", [])})
            for s in sm().list_secrets()["SecretList"] if s["Name"].startswith("llm-gateway-foundry")}


def records(world):
    return [d for d in world.deployments.scan()["Items"] if d["sk"] == "META" and d["template_id"].startswith("foundry-")]


def record(world, deployment_id):
    return world.deployments.get_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"})["Item"]


def key_row(world, deployment_id):
    return world.deployments.get_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "GWKEY"}).get("Item")


def change(world, deployment_id, **fields):
    world.deployments.put_item(Item={**record(world, deployment_id), **fields})


def deploy(world, name="team-a", op="foundry", **over):
    """A deploy whose pipeline run is over, so its state lease is free. Several live records of one
    use case exist only from before state leases; these tests are about their keys, so the owner
    check that refuses a second one (test_secure_state_lease) is off while they are made."""
    from services import state_lock

    owners, state_lock._owners = state_lock._owners, lambda *a: []
    try:
        r = world.post(op, key=f"idem-{op}-{name}-{len(world.sfn.inputs)}", deployment_name=name, **over)
    finally:
        state_lock._owners = owners
    assert r.status_code == 201, r.text
    world.finish(r.json()["deployment_id"])
    return r.json()["deployment_id"]


def failed_deploy(world, op="foundry", key="idem-failed-0001", status=500):
    before = {d["deployment_id"] for d in records(world)}
    r = world.post(op, key=key, deployment_name="team-f")
    assert r.status_code == status, r.text
    new = [d["deployment_id"] for d in records(world) if d["deployment_id"] not in before]
    return new[0] if new else None


def confirm_teardown(world, deployment_id):
    """What the state machine writes after the teardown build succeeded."""
    change(world, deployment_id, status="destroyed", destroy_confirmed_at="2026-12-24T03:00:00.000Z")


def sweep():
    """What the schedule runs. Returns (exit code, the printed summary)."""
    import contextlib
    import io

    from cli import gateway_key_cleanup

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = gateway_key_cleanup.main([])
    return code, json.loads(out.getvalue().splitlines()[-1])


def notes(world, deployment_id):
    return [str(h["message"]) for h in record(world, deployment_id)["status_history"] if "gateway key" in str(h.get("message"))]
