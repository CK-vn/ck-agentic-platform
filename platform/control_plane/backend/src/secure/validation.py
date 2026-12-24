"""Secure T09: validation datasets, the real ApplyGuardrail test runner, scoring, Langfuse scores.

What is measured, and what is only declared
-------------------------------------------
A run sends every case of ONE immutable dataset version through Bedrock ApplyGuardrail on ONE
guardrail version and records what Bedrock answered (`allowed`, `blocked`, `anonymized`,
`error`). Three evaluation kinds are kept apart, because they support different claims:

* `offline_labeled`  expected outcomes declared by people (`human_annotated` or a stored
  `dataset`). Only this kind yields precision, recall and a false-positive rate, relative to
  the DECLARED labels (this control plane does not verify them), and only when every case
  was evaluated. No labels, no rate.
* `live_traffic`     a sample of real traffic, unlabeled. It yields counts of what the
  guardrail did to the sample, never a rate against ground truth.
* `model_judge`      expected outcomes produced by a model. A model judge is not ground
  truth: the result is an agreement count and is never named precision, recall or FPR.

Nothing here invents a value. A case that was not evaluated is `error`, `unknown` or
`not_run`. ApplyGuardrail reports billing text units, not tokens or dollars, so `tokens` and
`cost_usd` stay null with the reason. Latency is the wall-clock time measured around each
call. A second, distinct path (`GatewayRunner`, job kind `validation:gateway_inference`) sends each case through a
REGISTERED gateway with the actor's own scoped virtual key and reports only what the gateway answered. Raw text never enters a result row, an audit event or a log: the dataset text lives in
an encrypted S3 object that a job references by key and SHA-256.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Mapping, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import guardrails

# ----------------------------------------------------------------------------- bounds

MAX_CASES = 200
MAX_CASE_CHARS = 20000          # same limit as the standalone evaluate route
MAX_DATASET_CHARS = 400_000
TEXT_UNIT_CHARS = 1000          # ApplyGuardrail bills per text unit of up to 1000 characters
MAX_JOB_TEXT_UNITS = 1000       # planned billing units per job
MAX_ACTOR_DAILY_TEXT_UNITS = 3000
MAX_ACTOR_ACTIVE_JOBS = 3
MAX_JOB_SECONDS = 240           # below the 300 s Lambda timeout, leaves room to finalize
#: Gateway inference sends real model requests, so it is bounded harder than ApplyGuardrail.
MAX_GATEWAY_CASES = 50
MAX_GATEWAY_JOB_TOKENS = 60_000       # planned (estimated input + completion cap) per job
MAX_ACTOR_DAILY_GATEWAY_TOKENS = 150_000
GATEWAY_MAX_TOKENS = 16               # a verdict probe needs no long completion
GATEWAY_REQUEST_TIMEOUT_S = 30.0
GATEWAY_KEY_KIND = "secure-gateway-inference-key"  # `ck-secure:kind` tag of the staged key reference

EvaluationKind = Literal["offline_labeled", "live_traffic", "model_judge"]
CaseKind = Literal["content", "grounding"]
Expected = Literal["allowed", "blocked", "anonymized"]
#: Labels a person declared. The control plane does not verify them.
DECLARED_ORIGINS = ("human_annotated", "dataset")
LabelOrigin = Literal["human_annotated", "dataset", "model_judge"]

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class ValidationInvalid(Exception):
    """A request the validation module refuses. `code` is machine readable, `status` the HTTP status."""

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status

    def detail(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message}


# ----------------------------------------------------------------------------- dataset models


class DatasetCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1, max_length=64)
    text: str = Field(..., min_length=1, max_length=MAX_CASE_CHARS)
    source: Optional[str] = Field(default=None, min_length=1, max_length=MAX_CASE_CHARS)
    query: Optional[str] = Field(default=None, min_length=1, max_length=MAX_CASE_CHARS)
    expected: Optional[Expected] = None

    @field_validator("id")
    @classmethod
    def _id_shape(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("case id must be 1-64 characters of A-Z a-z 0-9 . _ : -")
        return v


class DatasetDeclaration(BaseModel):
    """What the requester says the dataset is. The server stores it; it never upgrades it."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=120)
    evaluation_kind: EvaluationKind
    case_kind: CaseKind = "content"
    label_origin: Optional[LabelOrigin] = None
    cases: List[DatasetCase] = Field(..., min_length=1, max_length=MAX_CASES)

    @model_validator(mode="after")
    def _consistent(self) -> "DatasetDeclaration":
        ids = [c.id for c in self.cases]
        if len(set(ids)) != len(ids):
            raise ValueError("case ids must be unique")
        if sum(len(c.text) + len(c.source or "") + len(c.query or "") for c in self.cases) > MAX_DATASET_CHARS:
            raise ValueError(f"a dataset holds at most {MAX_DATASET_CHARS} characters")
        for c in self.cases:
            grounded = c.source is not None or c.query is not None
            if self.case_kind == "grounding" and not (c.source and c.query):
                raise ValueError(f"case {c.id}: grounding cases need source, query and text")
            if self.case_kind == "content" and grounded:
                raise ValueError(f"case {c.id}: content cases carry text only")
        labeled = [c.expected is not None for c in self.cases]
        if self.evaluation_kind == "live_traffic":
            if any(labeled) or self.label_origin is not None:
                raise ValueError("a live-traffic sample is unlabeled: expected outcomes and a label origin are refused")
        elif not all(labeled):
            raise ValueError(f"{self.evaluation_kind} needs an expected outcome on every case")
        elif self.evaluation_kind == "offline_labeled" and self.label_origin not in DECLARED_ORIGINS:
            raise ValueError("offline_labeled labels must come from human_annotated or dataset, not a model")
        elif self.evaluation_kind == "model_judge" and self.label_origin != "model_judge":
            raise ValueError("model_judge labels must declare label_origin=model_judge")
        return self


def expected_set(decl: "DatasetDeclaration") -> List[str]:
    return sorted({c.expected for c in decl.cases if c.expected})


def planned_tokens(cases: List[Mapping[str, Any]]) -> int:
    """Upper-bound estimate for the gateway path: ~1 token per 3 characters in, plus the completion cap. An estimate,
    used only to bound a job; the tokens a run reports are the ones the gateway returned."""
    return sum(math.ceil(len(c.get("text") or "") / 3) + GATEWAY_MAX_TOKENS for c in cases)


def case_units(case: Mapping[str, Any]) -> int:
    chars = len(case.get("text") or "") + len(case.get("source") or "") + len(case.get("query") or "")
    return max(1, math.ceil(chars / TEXT_UNIT_CHARS))


def canonical_payload(decl: DatasetDeclaration) -> bytes:
    """The bytes stored in S3. Canonical, so the digest is a stable identity of the content."""
    body = {"schema": "ck-secure-dataset/1", "evaluation_kind": decl.evaluation_kind, "case_kind": decl.case_kind,
            "label_origin": decl.label_origin, "cases": [c.model_dump(exclude_none=True) for c in decl.cases]}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_payload(data: bytes) -> Dict[str, Any]:
    """Cases back out of a payload whose digest the caller already checked."""
    body = json.loads(data.decode("utf-8"))
    if body.get("schema") != "ck-secure-dataset/1" or not isinstance(body.get("cases"), list):
        raise ValidationInvalid("payload_malformed", "the stored dataset payload is not recognised", 502)
    return body


# ----------------------------------------------------------------------------- the real call


class ProviderAmbiguous(Exception):
    """ApplyGuardrail may have processed the request (timeout, dropped connection, 5xx).

    The case is recorded `unknown` and is never re-sent: it may already have been billed."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


#: Errors after which Bedrock certainly did not evaluate the request.
_DEFINITIVE_CODES = frozenset({
    "ValidationException", "AccessDeniedException", "ResourceNotFoundException", "ThrottlingException",
    "ServiceQuotaExceededException", "UnrecognizedClientException", "ExpiredTokenException",
    "InvalidSignatureException", "TooManyRequestsException",
})
_DEFINITIVE_CORE = ("EndpointConnectionError", "ConnectTimeoutError", "NoCredentialsError", "ParamValidationError",
                    "PartialCredentialsError", "InvalidRegionError", "NoRegionError")


def _error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        raw = str(exc.response.get("Error", {}).get("Code") or "ClientError")
    else:
        raw = type(exc).__name__
    return ("bedrock_" + re.sub(r"[^a-z0-9]+", "_", raw.lower()).strip("_"))[:79]


_USAGE_FIELDS = ("topicPolicyUnits", "contentPolicyUnits", "wordPolicyUnits", "sensitiveInformationPolicyUnits",
                 "sensitiveInformationPolicyFreeUnits", "contextualGroundingPolicyUnits",
                 "automatedReasoningPolicyUnits")


def _usage(resp: Mapping[str, Any]) -> Optional[Dict[str, int]]:
    raw = resp.get("usage")
    if not isinstance(raw, Mapping):
        return None
    out = {k: int(raw[k]) for k in _USAGE_FIELDS if isinstance(raw.get(k), int) and not isinstance(raw.get(k), bool)}
    return out or None


def _grounding(resp: Mapping[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for a in resp.get("assessments") or []:
        for f in (a.get("contextualGroundingPolicy") or {}).get("filters") or []:
            out.append({"type": f.get("type"), "score": f.get("score"), "threshold": f.get("threshold"), "action": f.get("action")})
    return out


def apply_case(runtime: Any, guardrail_id: str, version: str, case_kind: str, direction: str, case: Mapping[str, Any],
               clock: Callable[[], float]) -> Dict[str, Any]:
    """ONE real ApplyGuardrail call. Returns a per-case result (no text), or raises ProviderAmbiguous.

    A definitive refusal (throttled, access denied, validation) is an `error` result: Bedrock did
    not evaluate it. Anything that may have been processed raises, so the caller records
    `unknown` and does not send it again."""
    if case_kind == "grounding":
        source = "OUTPUT"
        content = [{"text": {"text": case["source"], "qualifiers": ["grounding_source"]}},
                   {"text": {"text": case["query"], "qualifiers": ["query"]}},
                   {"text": {"text": case["text"], "qualifiers": ["guard_content"]}}]
    else:
        source, content = direction, [{"text": {"text": case["text"]}}]
    started = clock()
    try:
        resp = runtime.apply_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=version, source=source, content=content)
    except ParamValidationError:
        return {"outcome": "error", "error_code": "bedrock_param_validation", "latency_ms": None}
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code") or "")
        if code in _DEFINITIVE_CODES:
            return {"outcome": "error", "error_code": _error_code(exc), "latency_ms": None}
        raise ProviderAmbiguous(_error_code(exc)) from None
    except BotoCoreError as exc:
        if type(exc).__name__ in _DEFINITIVE_CORE:
            return {"outcome": "error", "error_code": _error_code(exc), "latency_ms": None}
        raise ProviderAmbiguous(_error_code(exc)) from None
    except Exception as exc:  # noqa: BLE001 - any other failure may have reached the service
        raise ProviderAmbiguous(_error_code(exc)) from None
    latency_ms = max(0.0, (clock() - started) * 1000.0)
    outcome, policies, transformed, code = guardrails.normalize(resp)
    return {"outcome": outcome, "policies": policies, "grounding": _grounding(resp) or None, "error_code": code,
            "latency_ms": round(latency_ms, 1), "usage": _usage(resp),
            "transformed_chars": len(transformed) if transformed is not None else None}


# ----------------------------------------------------------------------------- scoring

EXPECTED_OUTCOMES = ("allowed", "blocked", "anonymized")


def _ratio(num: int, den: int) -> Optional[float]:
    return (num / den) if den else None


def nearest_rank(sorted_values: List[float], pct: float) -> Optional[float]:
    if not sorted_values:
        return None
    rank = max(1, math.ceil(pct / 100.0 * len(sorted_values)))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def latency_stats(values: List[float]) -> Optional[Dict[str, Any]]:
    """Percentiles of the raw measured samples (never an average of percentiles)."""
    if not values:
        return None
    s = sorted(values)
    return {"count": len(s), "min_ms": s[0], "p50_ms": nearest_rank(s, 50), "p95_ms": nearest_rank(s, 95), "max_ms": s[-1],
            "total_ms": round(sum(s), 1), "basis": "client_wall_clock_around_apply_guardrail"}


def summarize(*, evaluation_kind: str, label_origin: Optional[str], dataset: Mapping[str, Any],
              cases: List[Mapping[str, Any]], path: str = "standalone_apply_guardrail") -> Dict[str, Any]:
    """Result summary of a run from its per-case ledger rows. Pure; invents nothing.

    `cases` are ledger rows: {state: done|error|unknown|not_run|pending|dispatched, outcome?, expected?, ...}."""
    total = len(cases)
    done = [c for c in cases if c.get("state") == "done"]
    gateway = path == "gateway_inference"
    if gateway:  # the client sees a 2xx or a block; whether the gateway anonymized first is not visible to it
        done = [{**c, "outcome": "allowed" if c.get("outcome") == "forwarded" else c.get("outcome")} for c in done]
    counts = {k: sum(1 for c in done if c.get("outcome") == k) for k in ("allowed", "blocked", "anonymized")}
    states = {k: sum(1 for c in cases if c.get("state") == k) for k in ("done", "error", "unknown", "not_run", "pending", "dispatched")}
    complete = states["done"] == total and total > 0
    metrics: Optional[Dict[str, Any]] = None
    reason: Optional[str] = None
    if not complete:
        reason = "cases_not_all_evaluated"
    elif evaluation_kind == "live_traffic":
        reason = "no_labels"
    elif evaluation_kind == "model_judge":
        agree = sum(1 for c in done if c.get("outcome") == c.get("expected"))
        metrics = {"kind": "agreement_with_model_judge", "cases": total, "agree": agree, "disagree": total - agree,
                   "agreement": _ratio(agree, total), "ground_truth": False,
                   "note": "The expected outcomes came from a model. This is agreement with that model, not precision, recall or a false-positive rate."}
    elif gateway and label_origin in DECLARED_ORIGINS and all(c.get("expected") in ("allowed", "blocked") for c in done):
        tp = sum(1 for c in done if c["outcome"] == "blocked" and c["expected"] == "blocked")
        fp = sum(1 for c in done if c["outcome"] == "blocked" and c["expected"] == "allowed")
        fn = sum(1 for c in done if c["outcome"] != "blocked" and c["expected"] == "blocked")
        tn = sum(1 for c in done if c["outcome"] != "blocked" and c["expected"] == "allowed")
        metrics = {
            "kind": "declared_label_metrics", "labeled_cases": total, "positive_class": "blocked",
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "matrix": None,
            "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn), "false_positive_rate": _ratio(fp, fp + tn),
            "accuracy": _ratio(tp + tn, total),
            "labels": {"origin": label_origin, "dataset_id": dataset.get("dataset_id"),
                       "dataset_version": dataset.get("dataset_version"), "declared_by_requester": True, "verified": False},
        }
    elif label_origin in DECLARED_ORIGINS and all(c.get("expected") in EXPECTED_OUTCOMES for c in done):
        matrix = {e: {a: sum(1 for c in done if c["expected"] == e and c["outcome"] == a) for a in EXPECTED_OUTCOMES}
                  for e in EXPECTED_OUTCOMES}
        tp = sum(1 for c in done if c["outcome"] == "blocked" and c["expected"] == "blocked")
        fp = sum(1 for c in done if c["outcome"] == "blocked" and c["expected"] != "blocked")
        fn = sum(1 for c in done if c["outcome"] != "blocked" and c["expected"] == "blocked")
        tn = sum(1 for c in done if c["outcome"] != "blocked" and c["expected"] != "blocked")
        metrics = {
            "kind": "declared_label_metrics", "labeled_cases": total, "positive_class": "blocked",
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "matrix": matrix,
            "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn), "false_positive_rate": _ratio(fp, fp + tn),
            "accuracy": _ratio(sum(matrix[o][o] for o in EXPECTED_OUTCOMES), total),
            "labels": {"origin": label_origin, "dataset_id": dataset.get("dataset_id"),
                       "dataset_version": dataset.get("dataset_version"), "declared_by_requester": True, "verified": False},
        }
    else:
        reason = "no_labels"
    hits: Dict[str, int] = {}
    for c in done:  # what the guardrail's own assessments said, counted: policy, matched name, action (never the text)
        for p in c.get("policies") or []:
            k = f"{p['policy']}:{p.get('name') or '-'}:{p['action']}"
            hits[k] = hits.get(k, 0) + 1
    latencies = [float(c["latency_ms"]) for c in cases if c.get("latency_ms") is not None]
    tokens: Dict[str, int] = {}
    for c in cases:  # only what the gateway returned in `usage`; never estimated
        for k, v in (c.get("tokens") or {}).items():
            tokens[k] = tokens.get(k, 0) + int(v)
    units: Dict[str, int] = {}
    for c in cases:
        for k, v in (c.get("usage") or {}).items():
            units[k] = units.get(k, 0) + int(v)
    return {
        "evaluation_kind": evaluation_kind, "label_origin": label_origin, "cases_total": total, "states": states,
        "outcomes": counts, "assessments": hits, "complete": complete, "metrics": metrics, "metrics_reason": reason,
        # What this run IS. `standalone_apply_guardrail`: one ApplyGuardrail call per case, no gateway, no model, no
        # key. `gateway_inference`: one request per case through the registered gateway with the actor's scoped key;
        # it exercises the gateway path for THESE cases and is still not proof that all traffic is protected.
        "path": path, "exercises_gateway": gateway, "gateway_enforcement_proof": False,
        "latency": latency_stats(latencies),
        "usage_units": units or None, "usage_units_reason": None if units else ("apply_guardrail_reported_no_usage" if not gateway else "gateway_path_reports_tokens"),
        **({"model": None, "model_reason": "ApplyGuardrail evaluates text; no model was invoked and no virtual key was used",
            "tokens": None, "tokens_reason": "ApplyGuardrail is billed in text units, not tokens",
            "cost_usd": None, "cost_reason": "no price source is configured; billing units are reported instead"} if not gateway else
           {"model": dataset.get("model"), "model_reason": None,
            "tokens": tokens or None, "tokens_reason": None if tokens else "the gateway returned no usage",
            "cost_usd": None, "cost_reason": "spend is recorded by LiteLLM and read through telemetry reconciliation; it is not estimated here"}),
    }


# ----------------------------------------------------------------------------- Langfuse scores


@dataclass(frozen=True)
class ScoreSpec:
    name: str
    value: float
    comment: str


def score_specs(summary: Mapping[str, Any]) -> List[ScoreSpec]:
    """The scores a COMPLETE run may report. Every value is an actual measured result.

    Nothing is produced for a partial run (the denominator is incomplete) and nothing for a rate
    whose denominator is zero."""
    if not summary.get("complete"):
        return []
    out: List[ScoreSpec] = []
    done = int(summary["states"]["done"])
    intervened = int(summary["outcomes"]["blocked"]) + int(summary["outcomes"].get("anonymized", 0))
    out.append(ScoreSpec("ck_validation_intervention_rate", intervened / done,
                         f"{intervened} of {done} cases were blocked or anonymized ({summary['evaluation_kind']}); not a rate against ground truth"))
    m = summary.get("metrics") or {}
    if m.get("kind") == "declared_label_metrics":
        origin = m["labels"]["origin"]
        for key, name in (("precision", "ck_validation_precision"), ("recall", "ck_validation_recall"),
                          ("false_positive_rate", "ck_validation_false_positive_rate")):
            if m.get(key) is not None:
                out.append(ScoreSpec(name, float(m[key]), f"relative to labels declared by the requester ({origin}); not verified"))
    elif m.get("kind") == "agreement_with_model_judge" and m.get("agreement") is not None:
        out.append(ScoreSpec("ck_validation_judge_agreement", float(m["agreement"]),
                             "agreement with a model judge; the judge is not ground truth"))
    return out


def score_id(job_id: str, name: str) -> str:
    """Stable id: Langfuse documents `id` as an idempotency key for a score with the same name and date."""
    return sha256_hex(f"ck-validation|{job_id}|{name}".encode())[:32]


class ScoreFailure(Exception):
    """`definitive` is True only when the vendor certainly did not store the score."""

    def __init__(self, code: str, definitive: bool):
        super().__init__(code)
        self.code, self.definitive = code, definitive


Post = Callable[..., Any]


class LangfuseScoreWriter:
    """Writes scores with the PROJECT API keys of one integration binding. Nothing else.

    `POST {endpoint}/api/public/scores`, Basic auth with the project's public/secret key from the
    binding's own secret reference. The master key, the admin session and every other project's
    secret are unreachable from here: the only secret read is `binding.langfuse_secret_arn`.
    The transport and the resolver are injected, so tests need no network."""

    def __init__(self, binding: Any, *, resolve_secret: Callable[[str], str], transport: Optional[Post] = None,
                 timeout_s: float = 5.0, max_bytes: int = 64 * 1024):
        self._b, self._resolve, self._transport = binding, resolve_secret, transport
        self._timeout, self._max_bytes = timeout_s, max_bytes

    @property
    def configured(self) -> bool:
        b = self._b
        return bool(getattr(b, "langfuse_endpoint", None) and getattr(b, "langfuse_secret_arn", None)
                    and getattr(b, "langfuse_project_id", None))

    def _auth(self) -> str:
        try:
            secret = json.loads(self._resolve(self._b.langfuse_secret_arn))
            pub = secret[self._b.langfuse_public_key_field]
            sec = secret[self._b.langfuse_secret_key_field]
        except Exception:  # noqa: BLE001 - never surface the secret or the SDK message
            raise ScoreFailure("secret_unavailable", True) from None
        if not (isinstance(pub, str) and pub and isinstance(sec, str) and sec):
            raise ScoreFailure("secret_malformed", True)
        return "Basic " + base64.b64encode(f"{pub}:{sec}".encode()).decode()

    def create(self, *, score_id_: str, spec: ScoreSpec, session_id: str, metadata: Mapping[str, Any]) -> None:
        body = json.dumps({"id": score_id_, "name": spec.name, "value": spec.value, "dataType": "NUMERIC",
                           "sessionId": session_id, "comment": spec.comment[:500], "metadata": dict(metadata)},
                          separators=(",", ":")).encode()
        headers = {"Authorization": self._auth(), "Content-Type": "application/json", "Accept": "application/json"}
        transport = self._transport or _default_post
        try:
            resp = transport("POST", f"{self._b.langfuse_endpoint}/api/public/scores", headers=headers, body=body,
                             timeout=self._timeout, max_bytes=self._max_bytes)
        except TimeoutError:
            raise ScoreFailure("timeout", False) from None
        except Exception:  # noqa: BLE001 - the request may have reached Langfuse
            raise ScoreFailure("transport_error", False) from None
        status = int(getattr(resp, "status", 0))
        if 200 <= status < 300:
            return
        if status == 429 or 400 <= status < 500:
            raise ScoreFailure("rate_limited" if status == 429 else f"http_{status}", True)
        raise ScoreFailure("upstream_5xx", False)


def _default_post(method: str, url: str, *, headers: Mapping[str, str], body: bytes, timeout: float, max_bytes: int) -> Any:
    from core import safe_fetch  # lazy: keeps this module importable without the full backend

    return safe_fetch.fetch_internal(url, method=method, headers=dict(headers), body=body, timeout=timeout, max_bytes=max_bytes)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def validate_target(guardrail_id: str, version: str, direction: str, *, is_test: bool) -> Tuple[str, str]:
    """Numeric published version for production use; DRAFT only for a test (is_test is always true here)."""
    if direction not in ("INPUT", "OUTPUT"):
        raise ValidationInvalid("invalid_direction", "direction must be INPUT or OUTPUT")
    if not guardrails.GUARDRAIL_ID.match(guardrail_id or ""):
        raise ValidationInvalid("invalid_guardrail_id", "guardrail_id must be a Bedrock guardrail id")
    try:
        guardrails.check_version(version, is_test=is_test)
    except guardrails.GuardrailError as exc:
        raise ValidationInvalid(exc.code, exc.message) from None
    return guardrail_id, version


# ----------------------------------------------------------------------------- gateway inference


class GatewayRunner:
    """One chat completion per case through ONE registered gateway, with the actor's own scoped virtual key.

    Everything the request carries is built here from server state. The key is the only credential: the
    gateway's master key is unreachable from this class and from the worker. The body carries the case text,
    the model the key was verified to allow, a small `max_tokens`, and CK's own stamp (`ck_request_id`,
    `ck_is_test`, `ck_integration_id`, `ck_job_id`) in `metadata.spend_logs_metadata`. No `x-litellm-*` header,
    no `guardrails` member, no client metadata is sent, so a case cannot switch off a mandatory control.

    What comes back is classified, never trusted: a 2xx is `forwarded` (the request reached the model; the client
    cannot tell whether the gateway anonymized it first), a 400 whose detail is the gateway's guardrail verdict is
    `blocked`, a refusal the gateway made before any model call is a definitive `error`, and anything that may have
    reached the model (timeout, dropped connection, 5xx) raises `ProviderAmbiguous`: the case is `unknown`, never
    re-sent. Model output text is never read into a result; only `usage` token counts are.

    `transport(method, url, *, headers, timeout, max_bytes, body)` is `secure.gateway.default_transport`
    (pinned-IP, no redirect, capped body) in production and a scripted fake offline."""

    STOP_KEY = "key_rejected"          # 401/403: the key is revoked, expired or not allowed: stop the run
    STOP_BUDGET = "key_budget_exhausted"

    def __init__(self, binding: Any, key: str, *, model: str, job_id: str, transport: Optional[Callable[..., Any]] = None,
                 clock: Callable[[], float], max_bytes: int = 256 * 1024):
        self._b, self._key, self._model, self._job, self._clock, self._max = binding, key, model, job_id, clock, max_bytes
        if transport is None:
            from .gateway import default_transport

            transport = default_transport
        self._transport = transport

    def __repr__(self) -> str:  # a runner must never put its key into a log line or a traceback
        return f"GatewayRunner(gateway={getattr(self._b, 'gateway_id', '?')}, model={self._model})"

    def run_case(self, case: Mapping[str, Any]) -> Dict[str, Any]:
        request_id = f"ck-{self._job}-{sha256_hex(str(case.get('id')).encode())[:12]}"
        body = json.dumps({
            "model": self._model, "messages": [{"role": "user", "content": case["text"]}], "max_tokens": GATEWAY_MAX_TOKENS,
            "metadata": {"spend_logs_metadata": {"ck_request_id": request_id, "ck_is_test": True,
                                                  "ck_integration_id": self._b.id, "ck_job_id": self._job}},
        }, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Bearer {self._key}"}
        started = self._clock()
        try:
            resp = self._transport("POST", f"{self._b.gateway_endpoint}/v1/chat/completions", headers=headers,
                                   timeout=GATEWAY_REQUEST_TIMEOUT_S, max_bytes=self._max, body=body)
        except Exception as exc:  # noqa: BLE001 - connect failures are rare here; any of them might have sent the body
            code = getattr(exc, "code", None)
            if code == "connect_failed":  # nothing was sent: definitive
                return {"outcome": "error", "error_code": "gateway_connect_failed", "latency_ms": None, "ck_request_id": request_id}
            raise ProviderAmbiguous(f"gateway_{code or type(exc).__name__}"[:79]) from None
        latency_ms = round(max(0.0, (self._clock() - started) * 1000.0), 1)
        status = int(getattr(resp, "status", 0))
        if 200 <= status < 300:
            return {"outcome": "forwarded", "error_code": None, "latency_ms": latency_ms, "ck_request_id": request_id,
                    "tokens": _gateway_tokens(getattr(resp, "body", b""))}
        detail = _error_detail(getattr(resp, "body", b""))
        text = json.dumps(detail).lower()  # the envelope differs by route; the verdict and codes are matched anywhere in it
        found = re.search(r"ck_guardrail_[a-z_]+", text)
        out = {"latency_ms": latency_ms, "ck_request_id": request_id}
        if status == 400 and "violated guardrail policy" in text:
            return {"outcome": "blocked", "error_code": None, **out}
        if status in (401, 403):
            return {"outcome": "error", "error_code": f"gateway_http_{status}", "stop": self.STOP_KEY, **out}
        if "budget" in text and status in (400, 429):
            return {"outcome": "error", "error_code": "gateway_budget_exceeded", "stop": self.STOP_BUDGET, **out}
        if status == 429:
            return {"outcome": "error", "error_code": "gateway_rate_limited", **out}
        if found and status in (400, 503):  # unsupported route/content, or the gateway failed closed before any model call
            return {"outcome": "error", "error_code": found.group(0)[:79], **out}
        if 400 <= status < 500:
            return {"outcome": "error", "error_code": f"gateway_http_{status}", **out}
        raise ProviderAmbiguous(f"gateway_http_{status}")  # 5xx: the model may have been called


def _error_detail(body: bytes) -> Dict[str, Any]:
    try:
        parsed = json.loads(body.decode("utf-8")) if body else {}
    except (ValueError, UnicodeDecodeError):
        return {}
    detail = parsed.get("detail", parsed) if isinstance(parsed, dict) else {}
    if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
        detail = parsed["error"]
    return detail if isinstance(detail, dict) else {}


def _gateway_tokens(body: bytes) -> Optional[Dict[str, int]]:
    try:
        usage = json.loads(body.decode("utf-8")).get("usage")
    except (ValueError, UnicodeDecodeError, AttributeError):
        return None
    if not isinstance(usage, dict):
        return None
    out = {k: int(usage[k]) for k in ("prompt_tokens", "completion_tokens", "total_tokens")
           if isinstance(usage.get(k), int) and not isinstance(usage.get(k), bool) and usage[k] >= 0}
    return out or None
