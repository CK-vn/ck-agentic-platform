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
from secure_guardrail_fakes import FakeAudit, _RUNTIME, _validate, client_error

from core.rbac import Role
from secure import audit as audit_mod, jobs, validation as val
from secure.clients import HttpResponse
from secure.commands import Actor
from secure.contracts import GuardrailBinding

REGION = "us-east-1"
GUARDRAIL = "abc123def456"
START = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
ALICE = Actor("alice@example.com", Role.OPERATOR)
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
        self.runtime = ScriptedRuntime(self.clock)
        self.langfuse = LangfuseTransport()
        guard = GuardrailBinding(scope="global", scope_id="global", guardrail_id=GUARDRAIL, numeric_version=3, mode="enforce",
                                 input_enabled=True, output_enabled=False, revision=7)
        self.binding = make_binding("gw-alpha", guardrail_bindings=[guard])
        self.secrets = secrets_for(self.binding)
        self.queue = FlakyQueue(jobs.SqsQueue(self.sqs, self.queue_url))
        self.cfg = jobs.JobConfig(worker_enabled=True, bucket="artifacts", queue_url=self.queue_url, region=REGION)
        self.deps = jobs.Deps(
            config=self.cfg, store=jobs.OpsStore(self.table, now=lambda: self.clock.now),
            payloads=jobs.PayloadStore(self.s3, "artifacts"), queue=self.queue, runtime=lambda: self.runtime,
            registry=lambda: Registry(self.binding), resolve_secret=self.secrets, now=lambda: self.clock.now,
            clock=lambda: self.clock.mono, transport=self.langfuse)
        monkeypatch.setattr(jobs, "deps_provider", lambda: self.deps)

    # ---- helpers
    def declaration(self, kind: str = "offline_labeled", n: int = 4, *, case_kind: str = "content", origin: Optional[str] = None) -> val.DatasetDeclaration:
        texts = ["hello there", "BLOCKME please", "PIIME at a@b.co", "plain text"]
        exp = ["allowed", "blocked", "anonymized", "allowed"]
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
