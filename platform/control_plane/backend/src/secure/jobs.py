"""Secure T09: durable validation jobs on the Secure operations store, an SQS queue and S3 payload refs.

Why durable
-----------
`POST /secure/validation-runs` writes a job row and queues one message, then returns 202. The
run happens in a worker (Lambda, `secure.worker`), never in the request and never in a FastAPI
background task. Everything a client reads back (`GET /secure/jobs/{id}`) comes from the store,
so a refresh shows the same job, the same per-case results and the same scores.

Store (reused, not invented)
----------------------------
The existing `SECURE_OPERATIONS_TABLE_NAME` table (pk, sk strings; encrypted; PITR; retained). Rows:

    JOB#<id>   META          the job (state machine, budgets, summary)
    JOB#<id>   CASE#<n>      one ledger row per case: pending -> dispatched -> done|error|unknown
    JOB#<id>   SCORE#<name>  one ledger row per Langfuse score: pending -> sending -> recorded|failed|unknown
    DATASET#<id> V#<n>       one immutable dataset version (content digest, S3 ref, label origin)
    ACTOR#<h>  JOB#.. / DATASET#..   per-actor listing index (h is a hash, never the principal)
    ACTIVE     <job id>      jobs that may still need a worker (what the scheduled sweep reads)
    BUDGET#<h> DAY#<yyyymmdd> atomic per-actor daily billing-unit counter

Every row carries `version` (compare-and-swap) and `ttl` (epoch seconds; the table's TTL
attribute). Datasets carry no `ttl`: a reference must outlive the runs that cite it.

Exactly-once local claim is not exactly-once external inference
---------------------------------------------------------------
A case moves `pending -> dispatched` BEFORE the provider call, by a conditional write. A crash
after that leaves `dispatched`. On redelivery the worker records it `unknown` and does NOT send
it again: ApplyGuardrail may already have been processed and billed. So an SQS retry, a
duplicate message or two racing workers can never double-invoke a case or double-count a unit.
`unknown` cases make the run `partial`; a new run with a new Idempotency-Key re-evaluates them.

The queue carries a job id, never a prompt, a key or an ARN.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError
from pydantic import BaseModel, ConfigDict, Field

from core.rbac import Role

from . import guardrail_audit as audit, validation as val
from .access import same_principal

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------------- vocabulary

QUEUED, RUNNING, SUCCEEDED, PARTIAL, FAILED, CANCELLED, DEAD_LETTERED = (
    "queued", "running", "succeeded", "partial", "failed", "cancelled", "dead_lettered")
TERMINAL = frozenset({SUCCEEDED, PARTIAL, FAILED, CANCELLED})  # dead_lettered can be redriven, so it is not final
KIND_PREFIX = "validation:"
KINDS = tuple(KIND_PREFIX + k for k in ("offline_labeled", "live_traffic", "model_judge"))

CASE_PENDING, CASE_DISPATCHED, CASE_DONE, CASE_ERROR, CASE_UNKNOWN, CASE_NOT_RUN = (
    "pending", "dispatched", "done", "error", "unknown", "not_run")

ACTION = "validation:run"
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")
DATASET_PREFIX = "secure-jobs/datasets/"
JOB_ID_RE = re.compile(r"^job-[a-f0-9]{24}$")
DATASET_ID_RE = re.compile(r"^ds-[a-f0-9]{20}$")
_MAX_CAS = 8
_MAX_VERSION_TRIES = 5


class JobError(Exception):
    """A refusal a route can surface. `code` is machine readable, never provider or vendor text."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def detail(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message}


class StoreFailure(Exception):
    """The operations store could not be read or written. The caller reports it; it is never 'no data'."""

    def __init__(self, code: str, ambiguous: bool = False):
        super().__init__(code)
        self.code, self.ambiguous = code, ambiguous


# ----------------------------------------------------------------------------- configuration


@dataclass(frozen=True)
class JobConfig:
    worker_enabled: bool = False
    bucket: str = ""
    queue_url: str = ""
    region: str = "us-east-1"
    lease_s: int = 330            # Lambda timeout 300 s + margin: a live worker's lease outlasts its function
    max_attempts: int = 3         # equals the queue's maxReceiveCount
    stale_after_s: int = 2400     # running with a dead lease this long: nobody is coming (visibility is 1800 s)
    queued_expiry_s: int = 7200   # a queued job nobody claimed in 2 h is failed `unclaimed`
    ttl_days: int = 90
    max_case_loop_errors: int = 3  # consecutive ambiguous provider failures before the run stops

    @classmethod
    def from_env(cls) -> "JobConfig":
        env = os.environ.get
        from core import region_config

        return cls(worker_enabled=(env("SECURE_JOBS_WORKER_ENABLED", "") or "").strip().lower() == "true",
                   bucket=(env("SECURE_JOBS_BUCKET", "") or "").strip(), queue_url=(env("SECURE_JOBS_QUEUE_URL", "") or "").strip(),
                   region=region_config.table_region("SECURE_OPERATIONS"))


# ----------------------------------------------------------------------------- store


def _dec(v: Any) -> Any:
    if isinstance(v, Decimal):
        return int(v) if v == v.to_integral_value() else float(v)
    return v


def _ambiguous(exc: BaseException) -> bool:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code")) in ("InternalServerError", "ServiceUnavailable", "RequestTimeout")
    return type(exc).__name__ in ("ReadTimeoutError", "ConnectionClosedError", "ResponseStreamingError")


class OpsStore:
    """Compare-and-swap rows over the operations table. Items are `{pk, sk, version, doc, [state], [ttl]}`.

    `doc` is a JSON string, so floats and nesting never meet DynamoDB's number rules."""

    def __init__(self, table: Any, *, ttl_days: int = 90, now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._t, self._ttl_days, self._now = table, ttl_days, now

    # -- helpers
    def _ttl(self) -> int:
        return int((self._now() + timedelta(days=self._ttl_days)).timestamp())

    def _item(self, pk: str, sk: str, doc: Mapping[str, Any], version: int, *, ttl: bool, state: Optional[str]) -> Dict[str, Any]:
        item: Dict[str, Any] = {"pk": pk, "sk": sk, "version": version, "doc": json.dumps(doc, sort_keys=True, default=str)}
        if state is not None:
            item["state"] = state
        if ttl:
            item["ttl"] = self._ttl()
        return item

    @staticmethod
    def _unpack(item: Mapping[str, Any]) -> Tuple[Dict[str, Any], int]:
        return json.loads(item["doc"]), int(_dec(item.get("version", 0)))

    def _wrap(self, exc: BaseException) -> StoreFailure:
        code = str(exc.response.get("Error", {}).get("Code")) if isinstance(exc, ClientError) else type(exc).__name__
        return StoreFailure(("ops_store_" + re.sub(r"[^a-z0-9]+", "_", code.lower()).strip("_"))[:60], _ambiguous(exc))

    # -- reads
    def get(self, pk: str, sk: str) -> Optional[Tuple[Dict[str, Any], int]]:
        try:
            item = self._t.get_item(Key={"pk": pk, "sk": sk}, ConsistentRead=True).get("Item")
        except (ClientError, BotoCoreError) as exc:
            raise self._wrap(exc) from None
        return self._unpack(item) if item else None

    def query(self, pk: str, prefix: str = "", *, limit: int = 250, reverse: bool = False) -> List[Dict[str, Any]]:
        from boto3.dynamodb.conditions import Key

        cond = Key("pk").eq(pk) & Key("sk").begins_with(prefix) if prefix else Key("pk").eq(pk)
        out: List[Dict[str, Any]] = []
        kw: Dict[str, Any] = {"KeyConditionExpression": cond, "ConsistentRead": True, "ScanIndexForward": not reverse}
        try:
            while len(out) < limit:
                page = self._t.query(**kw)
                out += [{"sk": i["sk"], **self._unpack(i)[0]} for i in page.get("Items", [])]
                if not page.get("LastEvaluatedKey"):
                    break
                kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        except (ClientError, BotoCoreError) as exc:
            raise self._wrap(exc) from None
        return out[:limit]

    # -- writes
    def put_new(self, pk: str, sk: str, doc: Mapping[str, Any], *, ttl: bool = True, state: Optional[str] = None) -> bool:
        """True when this call created the row; False when it already existed."""
        try:
            self._t.put_item(Item=self._item(pk, sk, doc, 1, ttl=ttl, state=state), ConditionExpression="attribute_not_exists(pk)")
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise self._wrap(exc) from None
        except BotoCoreError as exc:
            raise self._wrap(exc) from None

    def put(self, pk: str, sk: str, doc: Mapping[str, Any], *, ttl: bool = True, state: Optional[str] = None) -> None:
        try:
            self._t.put_item(Item=self._item(pk, sk, doc, 1, ttl=ttl, state=state))
        except (ClientError, BotoCoreError) as exc:
            raise self._wrap(exc) from None

    def cas(self, pk: str, sk: str, mutate: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]], *, state_of: Optional[Callable[[Dict[str, Any]], str]] = None,
            ttl: bool = True, require_state: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], bool]:
        """Read, mutate, conditionally write. Returns (doc, wrote). `mutate` returns None to leave the row alone.

        `require_state` adds a condition on the `state` attribute, so a single case can be claimed by
        exactly one writer even if both read it as pending. (None, False) when the row is missing."""
        for _ in range(_MAX_CAS):
            cur = self.get(pk, sk)
            if cur is None:
                return None, False
            doc, version = cur
            new = mutate(json.loads(json.dumps(doc)))
            if new is None:
                return doc, False
            item = self._item(pk, sk, new, version + 1, ttl=ttl, state=state_of(new) if state_of else new.get("state"))
            cond, values = "#v = :v", {":v": version}
            if require_state is not None:
                cond, values = "#v = :v AND #s = :s", {":v": version, ":s": require_state}
            try:
                self._t.put_item(Item=item, ConditionExpression=cond, ExpressionAttributeNames={"#v": "version", **({"#s": "state"} if require_state is not None else {})},
                                 ExpressionAttributeValues=values)
                return new, True
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                    if require_state is not None:
                        again = self.get(pk, sk)
                        if again is None or again[0].get("state") != require_state:
                            return (again[0] if again else None), False
                    continue
                raise self._wrap(exc) from None
            except BotoCoreError as exc:
                raise self._wrap(exc) from None
        raise StoreFailure("ops_store_contention")

    def delete(self, pk: str, sk: str) -> None:
        try:
            self._t.delete_item(Key={"pk": pk, "sk": sk})
        except (ClientError, BotoCoreError) as exc:
            raise self._wrap(exc) from None

    def add_units(self, pk: str, sk: str, units: int, *, cap: int) -> bool:
        """Atomically add `units` to a counter unless that would pass `cap`. False = refused."""
        try:
            self._t.update_item(
                Key={"pk": pk, "sk": sk}, UpdateExpression="SET #u = if_not_exists(#u, :zero) + :n, #t = :ttl",
                ConditionExpression="attribute_not_exists(#u) OR #u <= :room",
                ExpressionAttributeNames={"#t": "ttl", "#u": "units"},
                ExpressionAttributeValues={":zero": 0, ":n": units, ":room": cap - units, ":ttl": self._ttl()})
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise self._wrap(exc) from None
        except BotoCoreError as exc:
            raise self._wrap(exc) from None

    def refund_units(self, pk: str, sk: str, units: int) -> None:
        if units <= 0:
            return
        try:
            self._t.update_item(Key={"pk": pk, "sk": sk}, UpdateExpression="SET #u = #u - :n", ConditionExpression="attribute_exists(#u) AND #u >= :n",
                                ExpressionAttributeNames={"#u": "units"}, ExpressionAttributeValues={":n": units})
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise self._wrap(exc) from None
        except BotoCoreError as exc:
            raise self._wrap(exc) from None

    def units(self, pk: str, sk: str) -> int:
        try:
            item = self._t.get_item(Key={"pk": pk, "sk": sk}, ConsistentRead=True).get("Item")
        except (ClientError, BotoCoreError) as exc:
            raise self._wrap(exc) from None
        return int(_dec(item.get("units", 0))) if item else 0


# ----------------------------------------------------------------------------- payloads and queue


class PayloadStore:
    """Encrypted S3 objects under one scoped prefix. The key and SHA-256 are what a job stores."""

    def __init__(self, s3: Any, bucket: str, prefix: str = DATASET_PREFIX):
        self._s3, self._bucket, self._prefix = s3, bucket, prefix

    def put(self, key: str, data: bytes) -> None:
        self._check(key)
        self._s3.put_object(Bucket=self._bucket, Key=key, Body=data, ContentType="application/json", ServerSideEncryption="AES256")

    def get(self, key: str, sha256: str, max_bytes: int) -> bytes:
        self._check(key)
        body = self._s3.get_object(Bucket=self._bucket, Key=key)["Body"].read(max_bytes + 1)
        if len(body) > max_bytes or hashlib.sha256(body).hexdigest() != sha256:
            raise PayloadIntegrity()
        return body

    def _check(self, key: str) -> None:
        if not key.startswith(self._prefix) or ".." in key:
            raise JobError(400, "payload_key_out_of_scope", "payload references must stay under the Secure jobs prefix")


class PayloadIntegrity(Exception):
    """The stored payload is not the one the job was created against. Nothing is sent."""


class MissingPayload(Exception):
    pass


class SqsQueue:
    def __init__(self, sqs: Any, url: str):
        self._sqs, self._url = sqs, url

    def send(self, job_id: str) -> None:
        # Only an id. A message never carries a prompt, a key, an ARN or a label.
        self._sqs.send_message(QueueUrl=self._url, MessageBody=json.dumps({"v": 1, "job_id": job_id}, separators=(",", ":")))


@dataclass
class Deps:
    config: JobConfig
    store: OpsStore
    payloads: PayloadStore
    queue: Any
    runtime: Callable[[], Any]
    registry: Callable[[], Any]
    resolve_secret: Callable[[str], str]
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    clock: Callable[[], float] = field(default=None)  # type: ignore[assignment]
    transport: Optional[Callable[..., Any]] = None

    def __post_init__(self) -> None:
        if self.clock is None:
            import time

            self.clock = time.monotonic


def _build_deps() -> Deps:
    from core import aws_clients, region_config
    from core.config import settings

    cfg = JobConfig.from_env()
    name = os.environ.get("SECURE_OPERATIONS_TABLE_NAME", "").strip()
    if not name:
        raise JobError(503, "operations_store_not_configured", "SECURE_OPERATIONS_TABLE_NAME is not set")
    table = aws_clients.resource("dynamodb", cfg.region).Table(name)

    def registry():
        from .registry import DynamoIntegrationStore, IntegrationRegistry, NotConfiguredStore

        iname = os.environ.get("SECURE_INTEGRATIONS_TABLE_NAME", "").strip()
        r = region_config.table_region("SECURE_INTEGRATIONS")
        store = DynamoIntegrationStore(aws_clients.resource("dynamodb", r).Table(iname)) if iname else NotConfiguredStore()
        return IntegrationRegistry(store, now=lambda: datetime.now(timezone.utc), region=r)

    from .clients import AwsSecretResolver

    return Deps(
        config=cfg, store=OpsStore(table, ttl_days=cfg.ttl_days),
        payloads=PayloadStore(aws_clients.client("s3", cfg.region), cfg.bucket),
        queue=SqsQueue(aws_clients.client("sqs", cfg.region), cfg.queue_url),
        runtime=lambda: aws_clients.client("bedrock-runtime", (settings.GOVERN_AWS_REGION or cfg.region).strip()),
        registry=registry, resolve_secret=AwsSecretResolver())


#: Replaceable in tests. Production builds the clients from the environment.
deps_provider: Callable[[], Deps] = _build_deps


# ----------------------------------------------------------------------------- models


class PayloadRef(BaseModel):
    """A reference to one stored, immutable dataset version. It is NOT the data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_id: str
    dataset_version: int = Field(..., ge=1)
    key: str
    sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    bytes: int = Field(..., ge=1)


class Job(BaseModel):
    """The public view of a job. No text, no key, no ARN, no lease owner."""

    model_config = ConfigDict(extra="ignore")

    id: str
    kind: str
    state: str
    target_version: str
    target: Dict[str, Any]
    requested_by: str
    dataset: Dict[str, Any]
    is_test: bool = True
    budget: Dict[str, int]
    planned: Dict[str, int]
    attempts: int = 0
    max_attempts: int = 3
    queued_at: str
    enqueued_at: Optional[str] = None
    enqueue_state: str = "pending"
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    cancel_requested_at: Optional[str] = None
    failure_code: Optional[str] = None
    summary: Optional[Dict[str, Any]] = None
    audit: Dict[str, str] = Field(default_factory=dict)
    scores: Dict[str, Any] = Field(default_factory=lambda: {"state": "not_requested"})
    replayed: bool = False

    @classmethod
    def from_doc(cls, doc: Mapping[str, Any], **extra: Any) -> "Job":
        return cls(**{k: v for k, v in doc.items() if k in cls.model_fields}, **extra)


class JobResult(BaseModel):
    job: Job
    executed: bool
    outcome: str  # claimed_and_ran | already_terminal | busy | missing | attempts_exhausted | cancelled | lost_lease


def _iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).isoformat()


def _parse(s: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(s) if s else None


def _h(principal: str, n: int = 32) -> str:
    return hashlib.sha256(("ck-secure-actor|" + principal).encode()).hexdigest()[:n]


def job_id_for(principal: str, idempotency_key: str) -> str:
    return "job-" + hashlib.sha256(f"ck-secure-job|{principal}|{idempotency_key}".encode()).hexdigest()[:24]


def dataset_id_for(principal: str, idempotency_key: str) -> str:
    return "ds-" + hashlib.sha256(f"ck-secure-dataset|{principal}|{idempotency_key}".encode()).hexdigest()[:20]


def _principal(actor: Any) -> str:
    p = getattr(actor, "principal", None)
    if not p:
        raise JobError(401, "verified_identity_required", "a verified identity is required")
    return p


def _is_admin(actor: Any) -> bool:
    r = getattr(actor, "role", None)
    if not isinstance(r, Role):
        r = Role.__members__.get(str(r).upper(), Role.VIEWER)  # an unknown role is the weakest, never the strongest
    return r >= Role.ADMIN


def _may_access(actor: Any, doc: Mapping[str, Any]) -> bool:
    return same_principal(getattr(actor, "principal", None), doc.get("requested_by")) or _is_admin(actor)


def _case_sk(i: int) -> str:
    return f"CASE#{i:05d}"


def _ds_sk(v: int) -> str:
    return f"V#{v:06d}"


def _refund_key(principal: str, day: str) -> Tuple[str, str]:
    return f"BUDGET#{_h(principal)}", f"DAY#{day}"


def _day(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("%Y%m%d")


# ----------------------------------------------------------------------------- datasets


def create_dataset_version(actor: Any, decl: val.DatasetDeclaration, idempotency_key: str, *, dataset_id: Optional[str] = None) -> Dict[str, Any]:
    """Store one immutable dataset version. A new dataset id, or a new version of the actor's own dataset.

    The text goes to an encrypted S3 object; the row keeps its digest, size, label origin and
    kind. Replaying the same Idempotency-Key with the same content returns the same version."""
    principal = _principal(actor)
    if not IDEMPOTENCY_RE.match(idempotency_key or ""):
        raise JobError(400, "idempotency_key_invalid", "Idempotency-Key must be 8-128 characters of A-Z a-z 0-9 . _ : -")
    d = deps_provider()
    if not d.config.bucket:
        raise JobError(503, "payload_store_not_configured", "SECURE_JOBS_BUCKET is not set")
    data = val.canonical_payload(decl)
    digest = val.sha256_hex(data)
    units = sum(val.case_units(c.model_dump()) for c in decl.cases)
    idem = hashlib.sha256(f"{principal}|{idempotency_key}".encode()).hexdigest()[:32]
    ds_id = dataset_id or dataset_id_for(principal, idempotency_key)
    if dataset_id is not None:
        if not DATASET_ID_RE.match(dataset_id):
            raise JobError(404, "dataset_not_found", "no such dataset")
        owner = _dataset_owner(d, dataset_id)
        if owner is None:
            raise JobError(404, "dataset_not_found", "no such dataset")
        if not (same_principal(owner, principal) or _is_admin(actor)):
            raise JobError(404, "dataset_not_found", "no such dataset")
    try:
        for _ in range(_MAX_VERSION_TRIES):
            existing = d.store.query(f"DATASET#{ds_id}", "V#", limit=500)
            for row in existing:
                if row.get("idempotency") == idem:
                    if row["digest"] != digest:
                        raise JobError(409, "idempotency_conflict", "this Idempotency-Key was used for different dataset content")
                    return _public_dataset(row)
            version = len(existing) + 1
            key = f"{DATASET_PREFIX}{ds_id}/v{version}-{digest[:16]}.json"
            row = {"dataset_id": ds_id, "dataset_version": version, "name": decl.name, "evaluation_kind": decl.evaluation_kind,
                   "case_kind": decl.case_kind, "label_origin": decl.label_origin, "cases": len(decl.cases), "text_units": units,
                   "digest": digest, "key": key, "bytes": len(data), "owner": principal, "is_test": True,
                   "created_at": _iso(d.now()), "idempotency": idem,
                   "labels_declared_by_requester": decl.label_origin in val.DECLARED_ORIGINS, "labels_verified": False}
            # The object first, the row second: a row never points at nothing. An orphan object is harmless
            # (its key embeds the content digest) and is never referenced.
            try:
                d.payloads.put(key, data)
            except (ClientError, BotoCoreError):
                raise JobError(503, "payload_store_unavailable", "the dataset could not be stored; nothing was created") from None
            if d.store.put_new(f"DATASET#{ds_id}", _ds_sk(version), row, ttl=False):
                try:
                    d.store.put(f"ACTOR#{_h(principal)}", f"DATASET#{ds_id}#{version:06d}", {"dataset_id": ds_id, "dataset_version": version, "name": decl.name,
                                "evaluation_kind": decl.evaluation_kind, "created_at": row["created_at"]}, ttl=False)
                except StoreFailure:
                    logger.warning("dataset %s v%s listing index was not written", ds_id, version)
                return _public_dataset(row)
        raise JobError(409, "dataset_version_conflict", "another version was created at the same time; retry")
    except StoreFailure as exc:
        raise JobError(503, exc.code, "the operations store is unavailable; nothing was created") from None


def _dataset_owner(d: Deps, dataset_id: str) -> Optional[str]:
    rows = d.store.query(f"DATASET#{dataset_id}", "V#", limit=1)
    return rows[0]["owner"] if rows else None


def _public_dataset(row: Mapping[str, Any]) -> Dict[str, Any]:
    hide = {"key", "idempotency", "owner"}
    return {k: v for k, v in row.items() if k not in hide}


def get_dataset_version(actor: Any, dataset_id: str, version: int) -> Optional[Dict[str, Any]]:
    d = deps_provider()
    cur = d.store.get(f"DATASET#{dataset_id}", _ds_sk(version)) if DATASET_ID_RE.match(dataset_id or "") else None
    if cur is None or not (same_principal(getattr(actor, "principal", None), cur[0].get("owner")) or _is_admin(actor)):
        return None
    return _public_dataset(cur[0])


def payload_ref_for(actor: Any, dataset_id: str, version: int) -> PayloadRef:
    """The stored reference of a dataset version the actor may use. 404 when it is absent or not theirs."""
    d = deps_provider()
    cur = d.store.get(f"DATASET#{dataset_id}", _ds_sk(version)) if DATASET_ID_RE.match(dataset_id or "") else None
    if cur is None or not (same_principal(getattr(actor, "principal", None), cur[0].get("owner")) or _is_admin(actor)):
        raise JobError(404, "dataset_not_found", "no such dataset version")
    m = cur[0]
    return PayloadRef(dataset_id=dataset_id, dataset_version=version, key=m["key"], sha256=m["digest"], bytes=m["bytes"])


def list_datasets(actor: Any, limit: int = 50) -> List[Dict[str, Any]]:
    d = deps_provider()
    rows = d.store.query(f"ACTOR#{_h(_principal(actor))}", "DATASET#", limit=min(limit, 100), reverse=True)
    return [{k: v for k, v in r.items() if k != "sk"} for r in rows]


# ----------------------------------------------------------------------------- submit


def _request_digest(kind: str, target: Mapping[str, Any], ref: PayloadRef) -> str:
    return val.sha256_hex(json.dumps({"kind": kind, "target": dict(target), "dataset": [ref.dataset_id, ref.dataset_version, ref.sha256]},
                                     sort_keys=True).encode())


def submit_job(actor: Any, kind: str, target_version: str, payload_ref: PayloadRef, idempotency_key: str, *,
               target: Mapping[str, Any]) -> Job:
    """Admit one validation run: validate, bound, audit, reserve budget, persist, enqueue. Never runs it.

    `target_version` is `<guardrail id>:<version>`; `target` carries the same plus direction and the
    optional integration binding. Replaying the same Idempotency-Key with the same request returns the
    same job (`replayed=true`); with a different request it is a 409.

    Order matters. Strict audit comes BEFORE anything is written. The budget is reserved atomically
    before the job row exists. The queue send is last: a failed send leaves a durable `queued` job that
    the scheduled sweep enqueues, so a 202 always names a job that exists."""
    principal = _principal(actor)
    d = deps_provider()
    cfg = d.config
    if not cfg.worker_enabled or not cfg.queue_url:
        raise JobError(503, "worker_not_configured", "no validation worker is deployed here, so no job can run; nothing was queued")
    if kind not in KINDS:
        raise JobError(400, "invalid_kind", f"kind must be one of {list(KINDS)}")
    if not IDEMPOTENCY_RE.match(idempotency_key or ""):
        raise JobError(400, "idempotency_key_invalid", "Idempotency-Key must be 8-128 characters of A-Z a-z 0-9 . _ : -")
    try:
        gid, version = val.validate_target(target.get("guardrail_id", ""), str(target.get("version", "")), target.get("direction", "INPUT"), is_test=True)
    except val.ValidationInvalid as exc:
        raise JobError(exc.status, exc.code, exc.message) from None
    if target_version != f"{gid}:{version}":
        raise JobError(400, "target_version_mismatch", "target_version must be '<guardrail id>:<version>' of the target")
    try:
        return _submit(actor, principal, d, kind, target_version, payload_ref, idempotency_key, {**target, "guardrail_id": gid, "version": version})
    except StoreFailure as exc:
        raise JobError(503, exc.code, "the operations store is unavailable; nothing was queued") from None


def _submit(actor: Any, principal: str, d: Deps, kind: str, target_version: str, ref: PayloadRef, key: str,
            target: Dict[str, Any]) -> Job:
    now = d.now()
    ds = d.store.get(f"DATASET#{ref.dataset_id}", _ds_sk(ref.dataset_version)) if DATASET_ID_RE.match(ref.dataset_id) else None
    if ds is None or not (same_principal(principal, ds[0]["owner"]) or _is_admin(actor)):
        raise JobError(404, "dataset_not_found", "no such dataset version")
    meta = ds[0]
    if meta["digest"] != ref.sha256 or meta["key"] != ref.key or meta["bytes"] != ref.bytes:
        raise JobError(409, "dataset_reference_mismatch", "the payload reference does not match the stored dataset version")
    if kind != KIND_PREFIX + meta["evaluation_kind"]:
        raise JobError(409, "kind_dataset_mismatch", f"this dataset is {meta['evaluation_kind']}; it cannot be run as {kind}")
    if meta["case_kind"] == "grounding" and target["direction"] != "OUTPUT":
        target = {**target, "direction": "OUTPUT"}
    planned = {"cases": int(meta["cases"]), "text_units": int(meta["text_units"])}
    if planned["cases"] > val.MAX_CASES or planned["text_units"] > val.MAX_JOB_TEXT_UNITS:
        raise JobError(422, "job_budget_exceeded", f"a job runs at most {val.MAX_CASES} cases and {val.MAX_JOB_TEXT_UNITS} billing text units")

    binding_revision = None
    if target.get("integration_id"):
        binding_revision = _check_binding(d, target)
    target = {**target, "binding_revision": binding_revision}

    job_id = job_id_for(principal, key)
    digest = _request_digest(kind, target, ref)
    existing = d.store.get(f"JOB#{job_id}", "META")
    if existing is not None:
        return _replay(existing[0], digest)

    actives = [r for r in d.store.query(f"ACTOR#{_h(principal)}", "JOB#", limit=50, reverse=True)
               if r.get("state") in (QUEUED, RUNNING) and (now - (_parse(r["queued_at"]) or now)).total_seconds() < d.config.queued_expiry_s]
    if len(actives) >= val.MAX_ACTOR_ACTIVE_JOBS:
        raise JobError(429, "too_many_active_jobs", f"at most {val.MAX_ACTOR_ACTIVE_JOBS} validation jobs may be active per user")

    try:
        audit.record(audit.REQUESTED, actor=principal, intent_id=job_id, action=ACTION, target=target_version, is_test=True,
                     details={"kind": kind, "dataset_id": ref.dataset_id, "dataset_version": ref.dataset_version, "cases": planned["cases"],
                              "text_units": planned["text_units"], "integration_id": target.get("integration_id") or "",
                              "direction": target["direction"]})
    except audit.AuditUnavailable as exc:
        raise JobError(503, "audit_unavailable", f"the run could not be audited ({exc.code}); nothing was queued") from None

    bpk, bsk = _refund_key(principal, _day(now))
    if not d.store.add_units(bpk, bsk, planned["text_units"], cap=val.MAX_ACTOR_DAILY_TEXT_UNITS):
        raise JobError(429, "actor_budget_exhausted", f"the daily budget of {val.MAX_ACTOR_DAILY_TEXT_UNITS} billing text units is used up")

    doc: Dict[str, Any] = {
        "id": job_id, "kind": kind, "state": QUEUED, "target_version": target_version, "target": target, "requested_by": principal,
        "request_digest": digest, "payload_ref": ref.model_dump(),
        "dataset": {"dataset_id": ref.dataset_id, "dataset_version": ref.dataset_version, "name": meta["name"], "evaluation_kind": meta["evaluation_kind"],
                    "case_kind": meta["case_kind"], "label_origin": meta["label_origin"], "digest": meta["digest"],
                    "labels_declared_by_requester": meta["labels_declared_by_requester"], "labels_verified": False},
        "is_test": True, "budget": {"max_cases": val.MAX_CASES, "max_text_units": val.MAX_JOB_TEXT_UNITS, "max_seconds": val.MAX_JOB_SECONDS},
        "planned": planned, "attempts": 0, "max_attempts": d.config.max_attempts, "queued_at": _iso(now), "enqueue_state": "pending",
        "budget_day": _day(now), "units_refunded": 0, "audit": {"requested": "recorded"},
        "scores": {"state": "not_requested" if not target.get("integration_id") else "pending"}}
    try:
        d.store.put("ACTIVE", job_id, {"job_id": job_id, "requested_by_hash": _h(principal), "queued_at": doc["queued_at"]}, ttl=True)
        created = d.store.put_new(f"JOB#{job_id}", "META", doc, state=QUEUED)
    except StoreFailure:
        _refund(d, principal, doc["budget_day"], planned["text_units"])
        raise
    if not created:  # lost a race with an identical request
        _refund(d, principal, doc["budget_day"], planned["text_units"])
        cur = d.store.get(f"JOB#{job_id}", "META")
        if cur is None:
            raise StoreFailure("ops_store_inconsistent")
        return _replay(cur[0], digest)
    try:
        d.store.put(f"ACTOR#{_h(principal)}", f"JOB#{doc['queued_at']}#{job_id}", {"job_id": job_id, "state": QUEUED, "queued_at": doc["queued_at"],
                    "kind": kind, "target_version": target_version, "dataset_id": ref.dataset_id}, state=QUEUED)
    except StoreFailure:
        logger.warning("job %s listing index was not written", job_id)
    return _enqueue(d, job_id)


def _check_binding(d: Deps, target: Mapping[str, Any]) -> int:
    """The integration must exist, bind this guardrail, and bind exactly this version."""
    from .registry import BindingInvalid, BindingNotFound, RegistryError

    try:
        binding = d.registry().get_binding(target["integration_id"])
    except BindingNotFound:
        raise JobError(404, "integration_not_found", "no such integration") from None
    except (BindingInvalid, RegistryError) as exc:
        raise JobError(503, getattr(exc, "code", "registry_unavailable"), "the integration registry could not be read") from None
    bound = next((g for g in binding.guardrail_bindings if g.scope == "global" and g.guardrail_id == target["guardrail_id"]), None)
    if bound is None:
        raise JobError(409, "guardrail_not_bound", "this guardrail is not bound to that integration")
    if str(target["version"]) != str(bound.numeric_version):
        raise JobError(409, "version_not_bound", f"that integration binds version {bound.numeric_version}, not {target['version']}")
    return int(bound.revision)


def _replay(doc: Mapping[str, Any], digest: str) -> Job:
    if doc["request_digest"] != digest:
        raise JobError(409, "idempotency_conflict", "this Idempotency-Key was used for a different validation run")
    return Job.from_doc(doc, replayed=True)


def _refund(d: Deps, principal: str, day: str, units: int) -> None:
    try:
        d.store.refund_units(*_refund_key(principal, day), units)
    except StoreFailure:
        logger.warning("could not return %s unused billing units; the daily count stays conservative", units)


def _enqueue(d: Deps, job_id: str) -> Job:
    """Send the id message. A failed or ambiguous send is not a failed job: it stays `queued` and the
    sweep re-sends it. A duplicate message is harmless because the claim is conditional."""
    try:
        d.queue.send(job_id)
        ok, err = True, None
    except Exception as exc:  # noqa: BLE001 - any send failure; the code is recorded, never the text
        ok, err = False, type(exc).__name__[:60]

    def mark(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if doc["state"] != QUEUED:
            return None
        doc["enqueue_state"] = "sent" if ok else "pending"
        doc["enqueue_error"] = err
        if ok:
            doc["enqueued_at"] = _iso(d.now())
        return doc

    doc, _ = d.store.cas(f"JOB#{job_id}", "META", mark)
    if doc is None:
        raise StoreFailure("ops_store_inconsistent")
    return Job.from_doc(doc)


# ----------------------------------------------------------------------------- reads


def _load(actor: Any, job_id: str) -> Optional[Dict[str, Any]]:
    d = deps_provider()
    if not JOB_ID_RE.match(job_id or ""):
        return None
    cur = d.store.get(f"JOB#{job_id}", "META")
    if cur is None or not _may_access(actor, cur[0]):
        return None  # not found and not yours look the same
    return cur[0]


def get_job(actor: Any, job_id: str) -> Optional[Job]:
    doc = _load(actor, job_id)
    return Job.from_doc(doc) if doc else None


def get_job_detail(actor: Any, job_id: str) -> Optional[Dict[str, Any]]:
    """The job, its per-case ledger (no text) and its score ledger, all read from the store."""
    doc = _load(actor, job_id)
    if doc is None:
        return None
    d = deps_provider()
    cases = d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5)
    scores = d.store.query(f"JOB#{job_id}", "SCORE#", limit=20)
    keep = ("case_id", "state", "outcome", "expected", "policies", "grounding", "error_code", "latency_ms", "usage", "finished_at")
    return {"job": Job.from_doc(doc), "cases": [{k: c[k] for k in keep if k in c} for c in cases],
            "scores": [{k: s.get(k) for k in ("name", "state", "value", "error_code", "attempted_at", "recorded_at")} for s in scores]}


def list_jobs(actor: Any, limit: int = 25) -> List[Dict[str, Any]]:
    d = deps_provider()
    rows = d.store.query(f"ACTOR#{_h(_principal(actor))}", "JOB#", limit=min(limit, 50), reverse=True)
    out = []
    for r in rows:  # the index row can lag the job; the job row is authoritative
        cur = d.store.get(f"JOB#{r['job_id']}", "META")
        if cur is not None:
            j = Job.from_doc(cur[0])
            out.append({"id": j.id, "kind": j.kind, "state": j.state, "target_version": j.target_version, "queued_at": j.queued_at,
                        "finished_at": j.finished_at, "failure_code": j.failure_code, "dataset": j.dataset})
    return out


# ----------------------------------------------------------------------------- cancel, retry, reconcile


def _strict_audit(actor_principal: str, job_id: str, action: str, target: str, details: Dict[str, Any]) -> None:
    try:
        audit.record(audit.REQUESTED, actor=actor_principal, intent_id=job_id, action=action, target=target, is_test=True, details=details)
    except audit.AuditUnavailable as exc:
        raise JobError(503, "audit_unavailable", f"the request could not be audited ({exc.code}); nothing was changed") from None


def _set_index(d: Deps, doc: Mapping[str, Any]) -> None:
    try:
        d.store.put(f"ACTOR#{_h(doc['requested_by'])}", f"JOB#{doc['queued_at']}#{doc['id']}",
                    {"job_id": doc["id"], "state": doc["state"], "queued_at": doc["queued_at"], "kind": doc["kind"],
                     "target_version": doc["target_version"], "dataset_id": doc["dataset"]["dataset_id"]}, state=doc["state"])
    except StoreFailure:
        logger.warning("job %s listing index was not updated", doc["id"])


def _release(d: Deps, doc: Mapping[str, Any], cases: Optional[List[Dict[str, Any]]] = None) -> None:
    """After a terminal state: drop the ACTIVE row, update the listing, return billing units never sent."""
    try:
        d.store.delete("ACTIVE", doc["id"])
    except StoreFailure:
        logger.warning("job %s ACTIVE row was not removed", doc["id"])
    _set_index(d, doc)
    if cases is None:
        cases = d.store.query(f"JOB#{doc['id']}", "CASE#", limit=val.MAX_CASES + 5)
    # Billing units reserved at admission minus those of every case that WAS sent (done, error, unknown or dispatched).
    sent = sum(int(c.get("units", 0)) for c in cases if c.get("state") in (CASE_DONE, CASE_ERROR, CASE_UNKNOWN, CASE_DISPATCHED))
    unsent = max(0, int(doc["planned"]["text_units"]) - sent)
    if unsent and not doc.get("units_refunded"):
        _refund(d, doc["requested_by"], doc["budget_day"], unsent)

        def mark(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            if x.get("units_refunded"):
                return None
            x["units_refunded"] = unsent
            return x

        d.store.cas(f"JOB#{doc['id']}", "META", mark)


def cancel_job(actor: Any, job_id: str) -> Job:
    """Cancel. Queued: cancelled at once, nothing was sent. Running: the worker stops before its next
    case; a call already in flight finishes and is recorded. Terminal: unchanged (idempotent)."""
    doc = _load(actor, job_id)
    if doc is None:
        raise JobError(404, "job_not_found", "no such job")
    d = deps_provider()
    if doc["state"] in TERMINAL:
        return Job.from_doc(doc)
    _strict_audit(_principal(actor), job_id, "validation:cancel", doc["target_version"], {"state": doc["state"]})
    now = d.now()

    def mutate(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] in TERMINAL:
            return None
        x["cancel_requested_at"] = x.get("cancel_requested_at") or _iso(now)
        if x["state"] in (QUEUED, DEAD_LETTERED):
            x.update(state=CANCELLED, finished_at=_iso(now), failure_code="cancelled_by_requester", lease_owner=None)
        return x

    try:
        new, wrote = d.store.cas(f"JOB#{job_id}", "META", mutate)
        if new is None:
            raise JobError(404, "job_not_found", "no such job")
        if new["state"] == CANCELLED:
            _mark_unrun_cases(d, job_id)
            new = _with_summary(d, job_id)
            _release(d, new)
    except StoreFailure as exc:
        raise JobError(503, exc.code, "the operations store is unavailable; the cancel may not have been recorded") from None
    return Job.from_doc(new)


def _mark_unrun_cases(d: Deps, job_id: str) -> List[Dict[str, Any]]:
    """Every case that was never sent becomes `not_run`; a `dispatched` one becomes `unknown`."""
    for row in d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5):
        if row["state"] in (CASE_PENDING, CASE_DISPATCHED):
            def m(x: Dict[str, Any], row_state: str = row["state"]) -> Optional[Dict[str, Any]]:
                if x["state"] == CASE_PENDING:
                    x.update(state=CASE_NOT_RUN)
                elif x["state"] == CASE_DISPATCHED:
                    x.update(state=CASE_UNKNOWN, error_code="worker_lost_after_dispatch")
                else:
                    return None
                return x

            d.store.cas(f"JOB#{job_id}", row["sk"], m, state_of=lambda x: x["state"])
    return d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5)


def _with_summary(d: Deps, job_id: str) -> Dict[str, Any]:
    cases = d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5)

    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        x["summary"] = val.summarize(evaluation_kind=x["dataset"]["evaluation_kind"], label_origin=x["dataset"]["label_origin"],
                                     dataset=x["dataset"], cases=cases)
        return x

    doc, _ = d.store.cas(f"JOB#{job_id}", "META", m)
    return doc or {}


def retry_job(actor: Any, job_id: str) -> Job:
    """Re-drive a `dead_lettered` job, or re-send the message of a `queued` job whose send failed.

    The worker resumes from the case ledger: cases already sent are never sent again. A job in any
    other state is not retried; a new run needs a new Idempotency-Key."""
    doc = _load(actor, job_id)
    if doc is None:
        raise JobError(404, "job_not_found", "no such job")
    d = deps_provider()
    if doc["state"] not in (DEAD_LETTERED, QUEUED):
        raise JobError(409, "not_retryable", f"a {doc['state']} job cannot be retried; submit a new run with a new Idempotency-Key")
    _strict_audit(_principal(actor), job_id, "validation:retry", doc["target_version"], {"state": doc["state"]})

    def mutate(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] not in (DEAD_LETTERED, QUEUED):
            return None
        x.update(state=QUEUED, attempts=0, failure_code=None, finished_at=None, enqueue_state="pending", lease_owner=None, lease_expires_at=None)
        return x

    try:
        new, wrote = d.store.cas(f"JOB#{job_id}", "META", mutate)
        if new is None or new["state"] != QUEUED:
            raise JobError(409, "not_retryable", "the job changed state; it was not retried")
        d.store.put("ACTIVE", job_id, {"job_id": job_id, "requested_by_hash": _h(new["requested_by"]), "queued_at": new["queued_at"]})
        _set_index(d, new)
        return _enqueue(d, job_id)
    except StoreFailure as exc:
        raise JobError(503, exc.code, "the operations store is unavailable; the job was not retried") from None


def reconcile_job(actor: Any, job_id: str) -> Job:
    """Settle a job whose worker is gone. Reads and writes the ledger only: it never calls a provider.

    A job with a live lease, or a queued one still inside its window, is refused (409 `job_active`)."""
    doc = _load(actor, job_id)
    if doc is None:
        raise JobError(404, "job_not_found", "no such job")
    d = deps_provider()
    if doc["state"] in TERMINAL:
        if doc["state"] == SUCCEEDED and doc.get("scores", {}).get("state") in ("pending", "partial", "failed", "unknown", "unavailable"):
            _strict_audit(_principal(actor), job_id, "validation:reconcile", doc["target_version"], {"state": doc["state"], "scores": doc["scores"]["state"]})
            record_scores(job_id)  # re-sends only what the score ledger allows; never re-runs a case
            return Job.from_doc(d.store.get(f"JOB#{job_id}", "META")[0])
        return Job.from_doc(doc)
    if not _is_stale(d, doc):
        raise JobError(409, "job_active", "the job still has a live worker or is inside its queue window; it is not reconciled")
    _strict_audit(_principal(actor), job_id, "validation:reconcile", doc["target_version"], {"state": doc["state"]})
    try:
        return Job.from_doc(_settle_stale(d, doc))
    except StoreFailure as exc:
        raise JobError(503, exc.code, "the operations store is unavailable; the job was not reconciled") from None


def _is_stale(d: Deps, doc: Mapping[str, Any]) -> bool:
    now = d.now()
    if doc["state"] == RUNNING:
        lease = _parse(doc.get("lease_expires_at"))
        return lease is not None and (now - lease).total_seconds() >= (d.config.stale_after_s - d.config.lease_s)
    if doc["state"] == QUEUED:
        return (now - _parse(doc["queued_at"])).total_seconds() >= d.config.queued_expiry_s
    return doc["state"] == DEAD_LETTERED


def _settle_stale(d: Deps, doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Terminal state from the ledger alone. Dispatched cases become `unknown`, unsent ones `not_run`."""
    job_id, now = doc["id"], d.now()
    cases = _mark_unrun_cases(d, job_id)
    done = sum(1 for c in cases if c["state"] == CASE_DONE)
    if doc["state"] == QUEUED and not any(c["state"] != CASE_NOT_RUN for c in cases):
        state, code = FAILED, "unclaimed_expired"
    else:
        state, code = (SUCCEEDED if done == len(cases) and cases else PARTIAL if done else FAILED), "worker_lost"
        if state == SUCCEEDED:
            code = None
    if doc.get("cancel_requested_at"):
        state, code = CANCELLED, "cancelled_by_requester"

    def mutate(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] in TERMINAL:
            return None
        x.update(state=state, finished_at=_iso(now), failure_code=code, lease_owner=None, lease_expires_at=None)
        return x

    d.store.cas(f"JOB#{job_id}", "META", mutate)
    new = _with_summary(d, job_id)
    _release(d, new, cases)
    return new


# ----------------------------------------------------------------------------- execute


def _lease(d: Deps) -> str:
    return _iso(d.now() + timedelta(seconds=d.config.lease_s))


def execute_job(job_id: str, *, deadline: Optional[float] = None, worker_id: Optional[str] = None) -> JobResult:
    """Run one job from the case ledger. Safe to call any number of times, concurrently, for the same id.

    `deadline` is a `deps.clock()` reading after which no new case is started (the Lambda's remaining
    time minus a margin). The result is `executed=False` when there was nothing to do: the job is
    terminal, another live worker holds it, or it does not exist."""
    d = deps_provider()
    owner = worker_id or uuid.uuid4().hex
    now = d.now()
    outcome = {"v": "claimed_and_ran"}

    def claim(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] in TERMINAL:
            outcome["v"] = "already_terminal"
            return None
        lease = _parse(x.get("lease_expires_at"))
        if x["state"] == RUNNING and lease and lease > now and x.get("lease_owner") != owner:
            outcome["v"] = "busy"
            return None
        if x["attempts"] >= x["max_attempts"]:
            outcome["v"] = "attempts_exhausted"
            return None
        x.update(state=RUNNING, lease_owner=owner, lease_expires_at=_lease(d), attempts=x["attempts"] + 1)
        x["started_at"] = x.get("started_at") or _iso(now)
        return x

    try:
        doc, wrote = d.store.cas(f"JOB#{job_id}", "META", claim)
    except StoreFailure:
        raise
    if doc is None:
        return JobResult(job=Job.from_doc({"id": job_id, "kind": "", "state": "missing", "target_version": "", "target": {}, "requested_by": "",
                                           "dataset": {}, "budget": {}, "planned": {}, "queued_at": ""}), executed=False, outcome="missing")
    if not wrote:
        if outcome["v"] == "already_terminal" and doc["state"] == SUCCEEDED and doc.get("scores", {}).get("state") in ("pending", "unavailable"):
            _scores_safely(job_id)  # a crash between the final state and the scores: finish them, run nothing
            doc = d.store.get(f"JOB#{job_id}", "META")[0]
        if outcome["v"] == "attempts_exhausted":
            return JobResult(job=Job.from_doc(_settle_stale(d, doc)), executed=False, outcome="attempts_exhausted")
        return JobResult(job=Job.from_doc(doc), executed=False, outcome=outcome["v"])
    return _run(d, doc, owner, deadline)


def _heartbeat(d: Deps, job_id: str, owner: str) -> Optional[Dict[str, Any]]:
    """Extend the lease. None when this worker no longer holds it (lost, cancelled-terminal, finished)."""
    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] != RUNNING or x.get("lease_owner") != owner:
            return None
        x["lease_expires_at"] = _lease(d)
        return x

    doc, wrote = d.store.cas(f"JOB#{job_id}", "META", m)
    return doc if wrote else None


def _fail(d: Deps, doc: Mapping[str, Any], owner: str, code: str, *, note: Optional[str] = None) -> Dict[str, Any]:
    """Definitive failure before any case was sent: every case is `not_run`."""
    job_id = doc["id"]
    cases = _mark_unrun_cases(d, job_id)

    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] in TERMINAL or x.get("lease_owner") != owner:
            return None
        x.update(state=FAILED, finished_at=_iso(d.now()), failure_code=code, lease_owner=None, lease_expires_at=None)
        return x

    d.store.cas(f"JOB#{job_id}", "META", m)
    new = _with_summary(d, job_id)
    _release(d, new, cases)
    return new


def _create_cases(d: Deps, doc: Mapping[str, Any], cases: Optional[List[Dict[str, Any]]]) -> None:
    for i, c in enumerate(cases or []):
        row = {"case_id": c["id"], "index": i, "state": CASE_PENDING, "expected": c.get("expected"), "units": val.case_units(c)}
        d.store.put_new(f"JOB#{doc['id']}", _case_sk(i), row, state=CASE_PENDING)


def _run(d: Deps, doc: Dict[str, Any], owner: str, deadline: Optional[float]) -> JobResult:
    job_id = doc["id"]
    ref = PayloadRef(**doc["payload_ref"])
    existing = d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5)
    try:
        if len(existing) < int(doc["planned"]["cases"]) or any(c["state"] == CASE_PENDING for c in existing):
            data = d.payloads.get(ref.key, ref.sha256, ref.bytes + 1024)
            cases = val.parse_payload(data)["cases"]
        else:
            cases = []
    except PayloadIntegrity:
        return JobResult(job=Job.from_doc(_fail(d, doc, owner, "payload_integrity_mismatch")), executed=True, outcome="claimed_and_ran")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in ("NoSuchKey", "404", "NoSuchBucket"):
            return JobResult(job=Job.from_doc(_fail(d, doc, owner, "payload_missing")), executed=True, outcome="claimed_and_ran")
        raise
    if cases:
        _create_cases(d, doc, cases)  # idempotent per case: a crash mid-creation leaves no case without a row
    by_id = {c["id"]: c for c in cases}

    # Replay after a crash: a case left `dispatched` was (maybe) sent. It is `unknown` now and never re-sent.
    recovered = 0
    for row in d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5):
        if row["state"] == CASE_DISPATCHED:
            def rec(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                if x["state"] != CASE_DISPATCHED:
                    return None
                x.update(state=CASE_UNKNOWN, error_code="worker_lost_after_dispatch", finished_at=_iso(d.now()))
                return x

            _, w = d.store.cas(f"JOB#{job_id}", row["sk"], rec, state_of=lambda x: x["state"])
            recovered += 1 if w else 0

    if not doc.get("audit", {}).get("started"):
        try:
            audit.record(audit.STARTED, actor=doc["requested_by"], intent_id=job_id, action=ACTION, target=doc["target_version"], is_test=True,
                         details={"attempt": doc["attempts"], "cases": doc["planned"]["cases"]})
        except audit.AuditUnavailable:
            if not any(c["state"] != CASE_PENDING for c in d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5)):
                return JobResult(job=Job.from_doc(_fail(d, doc, owner, "audit_unavailable")), executed=True, outcome="claimed_and_ran")
            raise

        def mark(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            x.setdefault("audit", {})["started"] = "recorded"
            return x

        d.store.cas(f"JOB#{job_id}", "META", mark)

    target, runtime = doc["target"], d.runtime()
    cutoff = deadline if deadline is not None else d.clock() + val.MAX_JOB_SECONDS
    cutoff = min(cutoff, d.clock() + val.MAX_JOB_SECONDS)
    stop, ambiguous_run, code = None, 0, None
    for row in d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5):
        if row["state"] != CASE_PENDING:
            continue
        if d.clock() >= cutoff:
            stop, code = "deadline", "deadline_exceeded"
            break
        live = _heartbeat(d, job_id, owner)
        if live is None:
            return JobResult(job=Job.from_doc(d.store.get(f"JOB#{job_id}", "META")[0]), executed=True, outcome="lost_lease")
        if live.get("cancel_requested_at"):
            stop = "cancelled"
            break

        def dispatch(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            if x["state"] != CASE_PENDING:
                return None
            x.update(state=CASE_DISPATCHED, dispatched_at=_iso(d.now()))
            return x

        _, claimed = d.store.cas(f"JOB#{job_id}", row["sk"], dispatch, state_of=lambda x: x["state"], require_state=CASE_PENDING)
        if not claimed:
            continue
        case = by_id.get(row["case_id"])
        try:
            res = val.apply_case(runtime, target["guardrail_id"], str(target["version"]), doc["dataset"]["case_kind"], target["direction"], case or {}, d.clock) if case else \
                {"outcome": "error", "error_code": "case_missing_from_payload", "latency_ms": None}
            ambiguous_run = 0
            state = CASE_ERROR if res["outcome"] == "error" else CASE_DONE
            fields = {"state": state, "outcome": res["outcome"], "policies": res.get("policies"), "grounding": res.get("grounding"),
                      "error_code": res.get("error_code"), "latency_ms": res.get("latency_ms"), "usage": res.get("usage"),
                      "transformed_chars": res.get("transformed_chars")}
        except val.ProviderAmbiguous as exc:
            ambiguous_run += 1
            fields = {"state": CASE_UNKNOWN, "outcome": None, "error_code": exc.code}

        def finish(x: Dict[str, Any], fields: Dict[str, Any] = fields) -> Optional[Dict[str, Any]]:
            if x["state"] != CASE_DISPATCHED:
                return None
            x.update(fields)
            x["finished_at"] = _iso(d.now())
            return x

        d.store.cas(f"JOB#{job_id}", row["sk"], finish, state_of=lambda x: x["state"], require_state=CASE_DISPATCHED)
        if ambiguous_run >= d.config.max_case_loop_errors:
            stop, code = "provider", "provider_unavailable"
            break
    return _finalize(d, job_id, owner, stop, code)


def _finalize(d: Deps, job_id: str, owner: str, stop: Optional[str], code: Optional[str]) -> JobResult:
    cases = _mark_unrun_cases(d, job_id)
    states = [c["state"] for c in cases]
    done = states.count(CASE_DONE)
    current = d.store.get(f"JOB#{job_id}", "META")[0]
    if stop == "cancelled" or current.get("cancel_requested_at"):
        state, fcode = CANCELLED, "cancelled_by_requester"
    elif done == len(cases):
        state, fcode = SUCCEEDED, None
    else:
        state = PARTIAL if done else FAILED
        fcode = code or ("case_errors" if CASE_UNKNOWN not in states and CASE_NOT_RUN not in states else "ambiguous_cases" if CASE_UNKNOWN in states else "cases_not_run")

    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] in TERMINAL or x.get("lease_owner") != owner:
            return None
        x.update(state=state, finished_at=_iso(d.now()), failure_code=fcode, lease_owner=None, lease_expires_at=None)
        return x

    _, wrote = d.store.cas(f"JOB#{job_id}", "META", m)
    new = _with_summary(d, job_id)
    if not wrote:
        return JobResult(job=Job.from_doc(new), executed=True, outcome="lost_lease")
    _release(d, new, cases)
    _terminal_audit(d, new)
    if new["state"] == SUCCEEDED:
        _scores_safely(job_id)
    return JobResult(job=Job.from_doc(d.store.get(f"JOB#{job_id}", "META")[0]), executed=True, outcome="cancelled" if new["state"] == CANCELLED else "claimed_and_ran")


def _terminal_audit(d: Deps, doc: Mapping[str, Any]) -> None:
    ev = audit.SUCCEEDED if doc["state"] == SUCCEEDED else audit.FAILED if doc["state"] in (FAILED, PARTIAL) else audit.FAILED
    try:
        audit.record(ev, actor=doc["requested_by"], intent_id=doc["id"], action=ACTION, target=doc["target_version"], is_test=True,
                     details={"state": doc["state"], "failure_code": doc.get("failure_code") or "", **{
                         k: v for k, v in (doc.get("summary") or {}).get("states", {}).items()}})
        result = "recorded"
    except audit.AuditUnavailable:
        logger.error("terminal audit event for %s was not durable", doc["id"])
        result = "incomplete"

    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        x.setdefault("audit", {})["finished"] = result
        return x

    d.store.cas(f"JOB#{doc['id']}", "META", m)


# ----------------------------------------------------------------------------- scores


def _scores_safely(job_id: str) -> None:
    """Scores are reported on the job, not part of its result: a failure here must not fail the message
    (the job is final), so it is recorded and `reconcile_job` or a redelivery can finish it."""
    try:
        record_scores(job_id)
    except Exception as exc:  # noqa: BLE001
        logger.error("recording scores for %s failed: %s", job_id, type(exc).__name__)
        try:
            _set_scores(deps_provider(), job_id, {"state": "unavailable", "reason": type(exc).__name__[:60]})
        except Exception:  # noqa: BLE001
            logger.error("scores state for %s could not be recorded", job_id)


def record_scores(job_id: str) -> Dict[str, Any]:
    """Record the actual results of a SUCCEEDED job as Langfuse scores, once each.

    Per score: `pending -> sending -> recorded | failed | unknown`. The `sending` marker is written
    BEFORE the POST. A POST whose outcome is unknown (timeout, 5xx) is `unknown` and is re-sent only
    on the same UTC day, because Langfuse documents `id` as an idempotency key for the same name and
    date; across midnight it stays `unknown` rather than risk a duplicate. A definite refusal is
    `failed` and may be retried. This module does not claim exactly-once effects at the vendor."""
    d = deps_provider()
    cur = d.store.get(f"JOB#{job_id}", "META")
    if cur is None:
        return {"state": "missing"}
    doc = cur[0]
    target = doc["target"]
    if doc["state"] != SUCCEEDED:
        return {"state": "skipped_not_succeeded"}
    if not target.get("integration_id"):
        return _set_scores(d, job_id, {"state": "not_requested"})
    specs = val.score_specs(doc.get("summary") or {})
    if not specs:
        return _set_scores(d, job_id, {"state": "nothing_to_record"})
    try:
        binding = d.registry().get_binding(target["integration_id"])
    except Exception as exc:  # noqa: BLE001 - registry unavailable: scores stay pending, the job is not changed
        return _set_scores(d, job_id, {"state": "unavailable", "reason": getattr(exc, "code", type(exc).__name__)[:60]})
    writer = val.LangfuseScoreWriter(binding, resolve_secret=d.resolve_secret, transport=d.transport)
    if not writer.configured:
        return _set_scores(d, job_id, {"state": "not_configured", "reason": "langfuse_not_configured"})
    session = f"ck-validation-{job_id}"
    meta = {"job_id": job_id, "is_test": True, "target_version": doc["target_version"], "evaluation_kind": doc["dataset"]["evaluation_kind"],
            "label_origin": doc["dataset"]["label_origin"], "dataset_id": doc["dataset"]["dataset_id"],
            "dataset_version": doc["dataset"]["dataset_version"], "labels_verified": False, "ck_request_id": job_id}
    items = []
    for spec in specs:
        items.append(_record_one(d, job_id, writer, spec, session, meta))
    states = {i["state"] for i in items}
    overall = "recorded" if states == {"recorded"} else "partial" if "recorded" in states else "failed" if states == {"failed"} else "unknown" if "unknown" in states else "failed"
    return _set_scores(d, job_id, {"state": overall, "items": items})


def _record_one(d: Deps, job_id: str, writer: "val.LangfuseScoreWriter", spec: "val.ScoreSpec", session: str, meta: Mapping[str, Any]) -> Dict[str, Any]:
    sk = f"SCORE#{spec.name}"
    now = d.now()
    d.store.put_new(f"JOB#{job_id}", sk, {"name": spec.name, "state": "pending", "value": spec.value, "score_id": val.score_id(job_id, spec.name)}, state="pending")
    verdict = {"v": "go"}

    def to_sending(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        st = x["state"]
        if st in ("recorded", "sending"):
            verdict["v"] = st
            return None
        if st == "unknown" and _parse(x.get("first_attempt_at")) and _day(_parse(x["first_attempt_at"])) != _day(now):
            verdict["v"] = "unknown_other_day"
            return None
        x.update(state="sending", attempted_at=_iso(now), first_attempt_at=x.get("first_attempt_at") or _iso(now))
        return x

    row, wrote = d.store.cas(f"JOB#{job_id}", sk, to_sending, state_of=lambda x: x["state"])
    if not wrote:
        r = row or {}
        return {"name": spec.name, "state": r.get("state", "unknown"), "error_code": r.get("error_code")}
    try:
        writer.create(score_id_=val.score_id(job_id, spec.name), spec=spec, session_id=session, metadata=meta)
        new_state, code = "recorded", None
    except val.ScoreFailure as exc:
        new_state, code = ("failed" if exc.definitive else "unknown"), exc.code

    def done(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        x.update(state=new_state, error_code=code)
        if new_state == "recorded":
            x["recorded_at"] = _iso(d.now())
        return x

    d.store.cas(f"JOB#{job_id}", sk, done, state_of=lambda x: x["state"])
    return {"name": spec.name, "state": new_state, "error_code": code}


def _set_scores(d: Deps, job_id: str, scores: Dict[str, Any]) -> Dict[str, Any]:
    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        x["scores"] = scores
        return x

    d.store.cas(f"JOB#{job_id}", "META", m)
    return scores


# ----------------------------------------------------------------------------- queue sweep and DLQ


def handle_dead_letter(job_id: str) -> str:
    """A message reached the DLQ: the job is `dead_lettered` unless it is already final or still held.

    Dispatched cases become `unknown` (they may have been sent); unsent cases stay `pending`, so a
    redrive (`retry_job`) resumes without re-sending anything."""
    d = deps_provider()
    cur = d.store.get(f"JOB#{job_id}", "META")
    if cur is None:
        return "missing"
    doc = cur[0]
    if doc["state"] in TERMINAL or doc["state"] == DEAD_LETTERED:
        return "already_" + doc["state"]
    lease = _parse(doc.get("lease_expires_at"))
    if doc["state"] == RUNNING and lease and lease > d.now():
        return "held"
    for row in d.store.query(f"JOB#{job_id}", "CASE#", limit=val.MAX_CASES + 5):
        if row["state"] == CASE_DISPATCHED:
            def rec(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                if x["state"] != CASE_DISPATCHED:
                    return None
                x.update(state=CASE_UNKNOWN, error_code="worker_lost_after_dispatch", finished_at=_iso(d.now()))
                return x

            d.store.cas(f"JOB#{job_id}", row["sk"], rec, state_of=lambda x: x["state"])

    def m(x: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if x["state"] in TERMINAL or x["state"] == DEAD_LETTERED:
            return None
        x.update(state=DEAD_LETTERED, failure_code="dead_lettered", lease_owner=None, lease_expires_at=None)
        return x

    new, wrote = d.store.cas(f"JOB#{job_id}", "META", m)
    if wrote and new:
        _set_index(d, new)
        d.store.delete("ACTIVE", job_id)
    return "dead_lettered" if wrote else "unchanged"


def sweep() -> Dict[str, Any]:
    """Scheduled reconcile of the ACTIVE set. Idempotent; bounded (100 jobs per pass).

    * a `queued` job whose message was never sent is sent now;
    * a job whose worker is gone for longer than the queue's visibility window is settled from the
      ledger (never by calling a provider);
    * a job that is final, or missing, loses its ACTIVE row."""
    d = deps_provider()
    out = {"examined": 0, "enqueued": 0, "settled": 0, "cleared": 0, "failed": 0}
    for row in d.store.query("ACTIVE", "", limit=100):
        out["examined"] += 1
        job_id = row["job_id"]
        try:
            cur = d.store.get(f"JOB#{job_id}", "META")
            if cur is None or cur[0]["state"] in TERMINAL:
                d.store.delete("ACTIVE", job_id)
                out["cleared"] += 1
                continue
            doc = cur[0]
            if doc["state"] == QUEUED and doc.get("enqueue_state") != "sent" and not _is_stale(d, doc):
                _enqueue(d, job_id)
                out["enqueued"] += 1
            elif doc["state"] != DEAD_LETTERED and _is_stale(d, doc):
                _settle_stale(d, doc)
                out["settled"] += 1
        except StoreFailure:
            out["failed"] += 1
    return out
