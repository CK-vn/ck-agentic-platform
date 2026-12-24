"""Shared world for the durable validation job tests (not a test module).

Real semantics where they matter: DynamoDB (conditional writes, TTL attribute, queries), S3 and SQS
are moto, so a compare-and-swap race or a conditional claim is checked against a DynamoDB
implementation, not against a lock in a fake. The Bedrock runtime is a CONTRACT fake: it validates every
ApplyGuardrail call against the real botocore service model and answers in the real response shape. Neither
is evidence about live AWS or live Langfuse.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from secure_fixtures import make_binding, secrets_for
from secure_gate_fakes import install_gate, policy
from secure_guardrail_fakes import FakeAudit, _RUNTIME, _validate, client_error

from core.rbac import Role
from secure import audit as audit_mod, gateway_keys as gk, jobs, validation as val
from secure.access import AuthorizedActor
from secure.clients import HttpResponse
from secure.commands import Actor
from secure.contracts import GuardrailBinding

REGION = "us-east-1"
GUARDRAIL = "abc123def456"
START = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
ALICE = Actor("alice@example.com", Role.OPERATOR)
APPROVER = Actor("approver@example.com", Role.ADMIN)
ALICE_AUTH = AuthorizedActor(sub="o-1", email="alice@example.com", role=Role.OPERATOR, verified=True)
BOB_AUTH = AuthorizedActor(sub="o-2", email="bob@example.com", role=Role.OPERATOR, verified=True)
BOB = Actor("bob@example.com", Role.OPERATOR)
ROOT = Actor("root@example.com", Role.ADMIN)
VIEWER = Actor("vera@example.com", Role.VIEWER)


class Crash(BaseException):
    """A worker dying mid-run. A BaseException, so no `except Exception` in the code under test absorbs it."""


class Clock:
    def __init__(self) -> None:
        self.now = START
        self.mono = 1000.0

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)
        self.mono += seconds


class ScriptedRuntime:
    """bedrock-runtime ApplyGuardrail, validated against the botocore model.

    The verdict is decided by the text: `BLOCKME` is a blocked topic, `PIIME` an anonymized e-mail,
    anything else passes. `script[n]` (1-based call number) is an exception to raise, or a callable run
    before the answer (it may crash the worker or cancel the job)."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.calls: List[Dict[str, Any]] = []
        self.script: Dict[int, Any] = {}
        self.cost_s = 0.0
        self.lock = threading.Lock()

    def apply_guardrail(self, **kw: Any) -> Dict[str, Any]:
        _validate(_RUNTIME, "ApplyGuardrail", kw)
        with self.lock:
            self.calls.append(kw)
            n = len(self.calls)
        step = self.script.get(n)
        if isinstance(step, BaseException):
            raise step
        if callable(step):
            step(n)
        self.clock.advance(self.cost_s)
        text = " ".join(c["text"]["text"] for c in kw["content"])
        usage = {"topicPolicyUnits": 1, "contentPolicyUnits": 1, "contextualGroundingPolicyUnits": 0}
        if "BLOCKME" in text:
            return {"action": "GUARDRAIL_INTERVENED", "usage": usage, "outputs": [{"text": "blocked"}],
                    "assessments": [{"topicPolicy": {"topics": [{"name": "Insider", "type": "DENY", "action": "BLOCKED", "detected": True}]}}]}
        if "PIIME" in text:
            return {"action": "GUARDRAIL_INTERVENED", "usage": usage, "outputs": [{"text": "mail {EMAIL}"}],
                    "assessments": [{"sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "match": "x", "action": "ANONYMIZED", "detected": True}]}}]}
        if "UNGROUNDED" in text:
            return {"action": "GUARDRAIL_INTERVENED", "usage": usage, "outputs": [{"text": "blocked"}],
                    "assessments": [{"contextualGroundingPolicy": {"filters": [{"type": "GROUNDING", "threshold": 0.7, "score": 0.1, "action": "BLOCKED", "detected": True}]}}]}
        return {"action": "NONE", "usage": usage, "outputs": [], "assessments": []}


class LangfuseTransport:
    """POST /api/public/scores. `fail` is a list consumed one entry per call: an int status or an exception."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.fail: List[Any] = []

    def __call__(self, method: str, url: str, *, headers: Dict[str, str], body: bytes, timeout: float, max_bytes: int) -> HttpResponse:
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": json.loads(body)})
        step = self.fail.pop(0) if self.fail else 200
        if isinstance(step, BaseException):
            raise step
        return HttpResponse(status=step, body=b"{}")


class GatewayAdminFake:
    """LiteLLM `/key/info`: the authoritative key record, keyed by the SHA-256 of the key. `info` rows are v1.106.6-shaped."""

    def __init__(self, world: "World") -> None:
        self.world, self.fail = world, None

    def key_info(self, key_id: str) -> Optional[Dict[str, Any]]:
        if self.fail:
            raise self.fail
        return self.world.key_rows.get(key_id)


class GatewayTransport:
    """POST /v1/chat/completions. `verdict(text) -> (status, body)`; the default blocks `BLOCKME`, forwards anything else."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.script: Dict[int, Any] = {}
        self.verdict: Callable[[str], Any] = self._default

    @staticmethod
    def _default(text: str):
        if "BLOCKME" in text:
            return 400, {"detail": {"error": "Violated guardrail policy", "guardrail_response": "blocked"}}
        return 200, {"id": "chatcmpl-1", "model": "nova-micro", "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                     "usage": {"prompt_tokens": 7, "completion_tokens": 2, "total_tokens": 9}}

    def __call__(self, method: str, url: str, *, headers: Dict[str, str], timeout: float, max_bytes: int, body: Optional[bytes] = None) -> HttpResponse:
        n = len(self.calls) + 1
        parsed = json.loads(body)
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": parsed, "timeout": timeout})
        step = self.script.get(n)
        if isinstance(step, BaseException):
            raise step
        status, payload = step if step else self.verdict(parsed["messages"][0]["content"])
        return HttpResponse(status=status, body=json.dumps(payload).encode())


class Registry:
    def __init__(self, binding: Any) -> None:
        self.binding = binding

    def get_binding(self, integration_id: str) -> Any:
        from secure.registry import BindingNotFound

        if integration_id != self.binding.id:
            raise BindingNotFound()
        return self.binding


class FlakyQueue:
    def __init__(self, inner: Any) -> None:
        self.inner, self.fail = inner, False

    def send(self, job_id: str) -> None:
        if self.fail:
            raise ClientError({"Error": {"Code": "ServiceUnavailable", "Message": "x"}}, "SendMessage")
        self.inner.send(job_id)


class World:
    def __init__(self, monkeypatch: Any) -> None:
        self.clock = Clock()
        self.audit = FakeAudit()
        monkeypatch.setattr(audit_mod, "service_provider", lambda: self.audit)
        self.ddb = boto3.resource("dynamodb", region_name=REGION)
        self.table = self.ddb.create_table(
            TableName="ops", KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
        self.s3 = boto3.client("s3", region_name=REGION)
        self.s3.create_bucket(Bucket="artifacts")
        self.sqs = boto3.client("sqs", region_name=REGION)
        self.queue_url = self.sqs.create_queue(QueueName="jobs")["QueueUrl"]
        self.dlq_url = self.sqs.create_queue(QueueName="jobs-dlq")["QueueUrl"]
        self.runtime = ScriptedRuntime(self.clock)
        self.key_rows: Dict[str, Dict[str, Any]] = {}
        self.gw_admin = GatewayAdminFake(self)
        self.gateway = GatewayTransport()
        self.deleted_secrets: List[str] = []
        self.gate = install_gate(monkeypatch, [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="auto_approve")])
        self.langfuse = LangfuseTransport()
        guard = GuardrailBinding(scope="global", scope_id="global", guardrail_id=GUARDRAIL, numeric_version=3, mode="enforce",
                                 input_enabled=True, output_enabled=False, revision=7)
        self.binding = make_binding("gw-alpha", guardrail_bindings=[guard])
        self.secrets = secrets_for(self.binding)
        self.queue = FlakyQueue(jobs.SqsQueue(self.sqs, self.queue_url))
        self.cfg = jobs.JobConfig(worker_enabled=True, bucket="artifacts", queue_url=self.queue_url, region=REGION, gateway_inference=True)
        self.deps = jobs.Deps(
            config=self.cfg, store=jobs.OpsStore(self.table, now=lambda: self.clock.now),
            payloads=jobs.PayloadStore(self.s3, "artifacts"), queue=self.queue, runtime=lambda: self.runtime,
            registry=lambda: Registry(self.binding), resolve_secret=self.secrets, now=lambda: self.clock.now,
            clock=lambda: self.clock.mono, transport=self.langfuse, dlq=jobs.SqsDlq(self.sqs, self.dlq_url),
            gateway_admin=lambda binding: self.gw_admin, read_key=jobs.default_read_key, delete_secret=self._delete_secret,
            gateway_transport=self.gateway)
        monkeypatch.setattr(jobs, "deps_provider", lambda: self.deps)

    def serialize_update_item(self) -> "threading.RLock":
        """Make each fake-DynamoDB `UpdateItem` service call atomic. Test fixture only.

        WHY. moto's in-process DynamoDB backend is not thread-safe: it does the read-check-write of
        a conditional update without an item lock, so two threads can both pass the same condition and
        overwrite each other, and a concurrent mutation can raise `dictionary changed size during
        iteration` inside moto itself. Real DynamoDB applies single-item writes atomically, in arrival
        order, and checks a condition against the latest version of the item (AWS Developer Guide,
        "Working with items": atomic operations, conditional writes). This helper restores exactly that
        one property in the fake and nothing else.

        SCOPE. A botocore `before-call` / `after-call` pair on the UpdateItem operation of this
        world's DynamoDB client only: the lock is held for one service call, never across an admission,
        a worker run or a scenario. PutItem, GetItem, Query, Scan, S3 and SQS are untouched.

        BOUNDARY. This does not make the fake a model of DynamoDB and proves nothing about real DynamoDB
        capacity, throttling, latency or multi-item transactions. It also cannot make a wrong expression
        pass: the lock only orders calls, the condition and update expressions are still evaluated by moto
        (test_secure_validation_budget_atomicity.py runs mutants of `add_units` under this same lock).
        """
        lock, held = threading.RLock(), threading.local()
        events = self.table.meta.client.meta.events

        def acquire(**_kw: Any) -> None:
            lock.acquire()
            held.depth = getattr(held, "depth", 0) + 1

        def release(**_kw: Any) -> None:
            if getattr(held, "depth", 0) > 0:
                held.depth -= 1
                lock.release()

        events.register("before-call.dynamodb.UpdateItem", acquire)
        events.register("after-call.dynamodb.UpdateItem", release)
        events.register("after-call-error.dynamodb.UpdateItem", release)
        return lock

    def _delete_secret(self, arn: str, region: str) -> None:
        self.deleted_secrets.append(arn)
        self.sm.delete_secret(SecretId=arn, RecoveryWindowInDays=7)

    # ---- gateway helpers
    @property
    def sm(self) -> Any:
        return boto3.client("secretsmanager", region_name=REGION)

    def issue_key(self, plaintext: str = "sk-alice-scoped-0001", *, owner: str = "alice@example.com", models=("nova-micro",), **over: Any) -> str:
        """The gateway side: a CK-issued key row (what LiteLLM would hold) keyed by the hash of the plaintext."""
        row = {"key_alias": "alice-eval", "models": list(models), "max_budget": 1.0, "spend": 0.0, "budget_duration": "7d", "rpm_limit": 10,
               "tpm_limit": 20000, "expires": (START + timedelta(days=7)).isoformat(), "status": "active",
               "metadata": {"ck_owner": owner, "ck_managed": True, "ck_integration_id": self.binding.id}, **over}
        self.key_rows[gk.key_id_of(plaintext)] = row
        return plaintext

    def stage_key(self, plaintext: str = "sk-alice-scoped-0001", auth: Any = ALICE_AUTH) -> str:
        return gk.stage(self.deps, auth, plaintext, region=REGION)["key_reference"]

    def submit_gateway(self, actor: Any = ALICE, key: str = "gw-run-key-0001", *, dataset: Optional[Dict[str, Any]] = None, ref: Optional[str] = None,
                       model: str = "nova-micro", version: str = "3", **kw: Any) -> jobs.Job:
        ds = dataset or self.dataset(actor, key="gw-ds-key-0001", kind="offline_labeled", gateway=True, **kw)
        ref = ref or self.stage_key()
        pref = jobs.payload_ref_for(actor, ds["dataset_id"], ds["dataset_version"])
        target = {"guardrail_id": GUARDRAIL, "version": version, "direction": "INPUT", "template_id": "tpl",
                  "integration_id": self.binding.id, "model": model, "key_ref": ref}
        return jobs.submit_job(actor, jobs.KIND_GATEWAY, f"{GUARDRAIL}:{version}", pref, key, target=target)

    def require_approval(self) -> None:
        self.gate.policies.policies = [policy(policy_id="p-gr-invoke", resource_kind="guardrail", action_pattern="invoke", mode="require_approval")]

    def approve(self, intent_id: str) -> None:
        from secure import commands

        commands.cast_vote(APPROVER, intent_id, "approve")

    # ---- helpers
    def declaration(self, kind: str = "offline_labeled", n: int = 4, *, case_kind: str = "content", origin: Optional[str] = None,
                    gateway: bool = False) -> val.DatasetDeclaration:
        texts = ["hello there", "BLOCKME please", "PIIME at a@b.co", "plain text"]
        exp = ["allowed", "blocked", "anonymized", "allowed"]
        if gateway:  # through a gateway only forwarded (allowed) and blocked are observable
            texts[2], exp[2] = "another benign text", "allowed"
        cases = []
        for i in range(n):
            c: Dict[str, Any] = {"id": f"c{i + 1}", "text": texts[i % 4] + f" #{i}"}
            if case_kind == "grounding":
                c.update(source="the source", query="the question")
            if kind != "live_traffic":
                c["expected"] = exp[i % 4]
            cases.append(c)
        if kind == "offline_labeled":
            origin = origin or "human_annotated"
        elif kind == "model_judge":
            origin = "model_judge"
        return val.DatasetDeclaration(name="corpus", evaluation_kind=kind, case_kind=case_kind, label_origin=origin, cases=cases)

    def dataset(self, actor: Any = ALICE, key: str = "ds-key-00001", **kw: Any) -> Dict[str, Any]:
        return jobs.create_dataset_version(actor, self.declaration(**kw), key)

    def submit(self, actor: Any = ALICE, key: str = "run-key-00001", *, dataset: Optional[Dict[str, Any]] = None, version: str = "3",
               integration: bool = True, direction: str = "INPUT", **kw: Any) -> jobs.Job:
        """Through the approval gate. The default policy auto-approves `guardrail:invoke`; `require_approval()` changes that."""
        ds = dataset or self.dataset(actor, **kw)
        ref = jobs.payload_ref_for(actor, ds["dataset_id"], ds["dataset_version"])
        target = {"guardrail_id": GUARDRAIL, "version": version, "direction": direction, "template_id": "tpl",
                  "integration_id": self.binding.id if integration else None}
        return jobs.submit_job(actor, jobs.KIND_PREFIX + ds["evaluation_kind"], f"{GUARDRAIL}:{version}", ref, key, target=target)

    def run(self, job_id: str, **kw: Any) -> jobs.JobResult:
        return jobs.execute_job(job_id, **kw)

    def detail(self, job_id: str, actor: Any = ALICE) -> Dict[str, Any]:
        return jobs.get_job_detail(actor, job_id)

    def all_rows(self) -> List[Dict[str, Any]]:
        return self.table.scan()["Items"]

    def queued_bodies(self) -> List[Dict[str, Any]]:
        out = []
        while True:
            msgs = self.sqs.receive_message(QueueUrl=self.queue_url, MaxNumberOfMessages=10, VisibilityTimeout=0).get("Messages", [])
            if not msgs:
                break
            for m in msgs:
                out.append(json.loads(m["Body"]))
                self.sqs.delete_message(QueueUrl=self.queue_url, ReceiptHandle=m["ReceiptHandle"])
        return out


@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    with mock_aws():
        yield World(monkeypatch)
