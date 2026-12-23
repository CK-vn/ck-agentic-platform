"""Offline fakes for the guardrail tool tests (not a test module).

These are CONTRACT fakes, not vendor verification. `FakeBedrock` validates every call's
input against the real botocore service model (so a wrong member name or type fails the
test the way a client-side ParamValidationError would), stores what was written, and answers
GetGuardrail in the OUTPUT shape (inverse member renames), which is what lets a
create -> get -> export -> import round trip run without AWS.
"""

from __future__ import annotations

import copy
import datetime as dt
import uuid
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError
from botocore.validate import ParamValidator

_BEDROCK = boto3.client("bedrock", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
_RUNTIME = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
ACCOUNT = "123456789012"
REGION = "us-east-1"

_INVERSE = {
    "topicsConfig": "topics", "filtersConfig": "filters", "wordsConfig": "words",
    "managedWordListsConfig": "managedWordLists", "piiEntitiesConfig": "piiEntities",
    "regexesConfig": "regexes", "tierConfig": "tier",
}
_BLOCKS = {
    "topicPolicyConfig": "topicPolicy", "contentPolicyConfig": "contentPolicy",
    "wordPolicyConfig": "wordPolicy", "sensitiveInformationPolicyConfig": "sensitiveInformationPolicy",
    "contextualGroundingPolicyConfig": "contextualGroundingPolicy",
    "automatedReasoningPolicyConfig": "automatedReasoningPolicy",
}


def client_error(code: str, op: str, msg: str = "x") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": msg}}, op)


def _validate(service, op: str, params: Dict[str, Any]) -> None:
    shape = service.meta.service_model.operation_model(op).input_shape
    report = ParamValidator().validate(params, shape)
    if report.has_errors():
        raise AssertionError(f"{op} would raise ParamValidationError: {report.generate_report()}")


def config_to_output(params: Dict[str, Any]) -> Dict[str, Any]:
    """CreateGuardrail/UpdateGuardrail input -> GetGuardrail output (what AWS echoes back)."""
    out: Dict[str, Any] = {}
    for k, v in params.items():
        if k in _BLOCKS:
            out[_BLOCKS[k]] = {_INVERSE.get(m, m): copy.deepcopy(x) for m, x in v.items()}
        elif k == "crossRegionConfig":
            pid = v["guardrailProfileIdentifier"]
            out["crossRegionDetails"] = {
                "guardrailProfileId": pid,
                "guardrailProfileArn": f"arn:aws:bedrock:{REGION}:{ACCOUNT}:guardrail-profile/{pid}",
            }
        elif k == "kmsKeyId":
            out["kmsKeyArn"] = v
        elif k in ("name", "description", "blockedInputMessaging", "blockedOutputsMessaging"):
            out[k] = v
    return out


class FakeBedrock:
    """In-memory bedrock control-plane. `guardrails[gid]` = {"DRAFT": out, "1": out, ...}."""

    def __init__(self) -> None:
        self.guardrails: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.calls: List[tuple] = []
        self.fail: Dict[str, Exception] = {}
        self._n = 0
        self.tokens: Dict[str, str] = {}
        self.ar_policies: Dict[str, Dict[str, Any]] = {}
        self.ar_builds: Dict[str, Dict[str, Any]] = {}
        self.status_after_create = "READY"
        self.ar_tags: Dict[str, List[Dict[str, str]]] = {}
        self.ar_tests_started: List[Dict[str, Any]] = []
        self.ar_test_results: Dict[str, List[Dict[str, Any]]] = {}

    # -- helpers
    def _maybe_fail(self, op: str) -> None:
        if op in self.fail:
            raise self.fail[op]

    def _arn(self, gid: str) -> str:
        return f"arn:aws:bedrock:{REGION}:{ACCOUNT}:guardrail/{gid}"

    def seed(self, config: Dict[str, Any], gid: str = "gr1abc", versions: Optional[List[str]] = None) -> str:
        """Seed an existing guardrail with GetGuardrail-shaped config (input shape given)."""
        body = config_to_output(config)
        base = {"guardrailId": gid, "guardrailArn": self._arn(gid), "status": "READY",
                "createdAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
                "updatedAt": dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc), **body}
        self.guardrails[gid] = {"DRAFT": {**base, "version": "DRAFT"}}
        for v in versions or []:
            self.guardrails[gid][v] = {**base, "version": v}
        return gid

    def writes(self) -> List[tuple]:
        return [c for c in self.calls if c[0] in (
            "create_guardrail", "update_guardrail", "delete_guardrail", "create_guardrail_version")]

    # -- API
    def create_guardrail(self, **kw):
        _validate(_BEDROCK, "CreateGuardrail", kw)
        self.calls.append(("create_guardrail", copy.deepcopy(kw)))
        self._maybe_fail("create_guardrail")
        tok = kw.get("clientRequestToken")
        if tok and tok in self.tokens:
            gid = self.tokens[tok]
            return {"guardrailId": gid, "guardrailArn": self._arn(gid), "version": "DRAFT",
                    "createdAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)}
        self._n += 1
        gid = f"gr{self._n:04d}new"
        params = {k: v for k, v in kw.items() if k not in ("tags", "clientRequestToken")}
        self.seed(params, gid)
        self.guardrails[gid]["DRAFT"]["status"] = self.status_after_create
        self.guardrails[gid]["DRAFT"]["tags"] = kw.get("tags")
        if tok:
            self.tokens[tok] = gid
        return {"guardrailId": gid, "guardrailArn": self._arn(gid), "version": "DRAFT",
                "createdAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)}

    def update_guardrail(self, **kw):
        _validate(_BEDROCK, "UpdateGuardrail", kw)
        self.calls.append(("update_guardrail", copy.deepcopy(kw)))
        self._maybe_fail("update_guardrail")
        gid = kw["guardrailIdentifier"]
        if gid not in self.guardrails:
            raise client_error("ResourceNotFoundException", "UpdateGuardrail")
        params = {k: v for k, v in kw.items() if k != "guardrailIdentifier"}
        old = self.guardrails[gid]["DRAFT"]
        # UpdateGuardrail is a FULL REPLACEMENT: anything not resent is gone.
        new = {"guardrailId": gid, "guardrailArn": old["guardrailArn"], "status": "READY",
               "createdAt": old["createdAt"], "updatedAt": dt.datetime(2026, 1, 3, tzinfo=dt.timezone.utc),
               "version": "DRAFT", **config_to_output(params)}
        self.guardrails[gid]["DRAFT"] = new
        return {"guardrailId": gid, "guardrailArn": new["guardrailArn"], "version": "DRAFT",
                "updatedAt": new["updatedAt"]}

    def get_guardrail(self, **kw):
        _validate(_BEDROCK, "GetGuardrail", kw)
        self.calls.append(("get_guardrail", dict(kw)))
        self._maybe_fail("get_guardrail")
        gid, ver = kw["guardrailIdentifier"], kw.get("guardrailVersion", "DRAFT")
        try:
            return copy.deepcopy(self.guardrails[gid][ver])
        except KeyError:
            raise client_error("ResourceNotFoundException", "GetGuardrail")

    def list_guardrails(self, **kw):
        _validate(_BEDROCK, "ListGuardrails", kw)
        self.calls.append(("list_guardrails", dict(kw)))
        self._maybe_fail("list_guardrails")
        gid = kw.get("guardrailIdentifier")
        rows = []
        for g, vers in self.guardrails.items():
            if gid and g != gid:
                continue
            for v, o in vers.items():
                if not gid and v != "DRAFT":
                    continue
                rows.append({"id": g, "arn": o["guardrailArn"], "status": o["status"], "name": o.get("name", ""),
                             "description": o.get("description", ""), "version": v,
                             "createdAt": o["createdAt"], "updatedAt": o["updatedAt"]})
        return {"guardrails": rows}

    def create_guardrail_version(self, **kw):
        _validate(_BEDROCK, "CreateGuardrailVersion", kw)
        self.calls.append(("create_guardrail_version", dict(kw)))
        self._maybe_fail("create_guardrail_version")
        gid = kw["guardrailIdentifier"]
        nums = [int(v) for v in self.guardrails[gid] if v.isdigit()]
        v = str(max(nums or [0]) + 1)
        self.guardrails[gid][v] = {**copy.deepcopy(self.guardrails[gid]["DRAFT"]), "version": v}
        return {"guardrailId": gid, "version": v}

    def delete_guardrail(self, **kw):
        _validate(_BEDROCK, "DeleteGuardrail", kw)
        self.calls.append(("delete_guardrail", dict(kw)))
        self._maybe_fail("delete_guardrail")
        gid = kw["guardrailIdentifier"]
        if gid not in self.guardrails:
            raise client_error("ResourceNotFoundException", "DeleteGuardrail")
        del self.guardrails[gid]
        return {}

    # -- Automated Reasoning
    def list_automated_reasoning_policies(self, **kw):
        _validate(_BEDROCK, "ListAutomatedReasoningPolicies", kw)
        self.calls.append(("list_automated_reasoning_policies", dict(kw)))
        self._maybe_fail("list_automated_reasoning_policies")
        return {"automatedReasoningPolicySummaries": list(self.ar_policies.values())}

    def create_automated_reasoning_policy(self, **kw):
        _validate(_BEDROCK, "CreateAutomatedReasoningPolicy", kw)
        self.calls.append(("create_automated_reasoning_policy", copy.deepcopy(kw)))
        self._maybe_fail("create_automated_reasoning_policy")
        pid = f"abcdef{len(self.ar_policies) + 1:06d}"
        arn = f"arn:aws:bedrock:{REGION}:{ACCOUNT}:automated-reasoning-policy/{pid}"
        row = {"policyArn": arn, "name": kw["name"], "version": "1", "policyId": pid,
               "createdAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
               "updatedAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)}
        self.ar_policies[arn] = row
        self.ar_tags[arn] = list(kw.get("tags") or [])
        return dict(row)

    def get_automated_reasoning_policy(self, **kw):
        _validate(_BEDROCK, "GetAutomatedReasoningPolicy", kw)
        self.calls.append(("get_automated_reasoning_policy", dict(kw)))
        self._maybe_fail("get_automated_reasoning_policy")
        base = kw["policyArn"].rsplit(":", 1)[0] if kw["policyArn"].count(":") > 5 else kw["policyArn"]
        if base not in self.ar_policies:
            raise client_error("ResourceNotFoundException", "GetAutomatedReasoningPolicy")
        row = self.ar_policies[base]
        return {**row, "definitionHash": "a" * 128}

    def list_tags_for_resource(self, **kw):
        _validate(_BEDROCK, "ListTagsForResource", kw)
        self.calls.append(("list_tags_for_resource", dict(kw)))
        self._maybe_fail("list_tags_for_resource")
        return {"tags": copy.deepcopy(self.ar_tags.get(kw["resourceARN"], []))}

    def start_automated_reasoning_policy_build_workflow(self, **kw):
        _validate(_BEDROCK, "StartAutomatedReasoningPolicyBuildWorkflow", kw)
        self.calls.append(("start_automated_reasoning_policy_build_workflow", copy.deepcopy(kw)))
        self._maybe_fail("start_automated_reasoning_policy_build_workflow")
        wid = str(uuid.UUID(int=len(self.ar_builds) + 1, version=4))
        self.ar_builds[wid] = {"policyArn": kw["policyArn"], "buildWorkflowId": wid, "status": "SCHEDULED",
                               "buildWorkflowType": kw["buildWorkflowType"],
                               "createdAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
                               "updatedAt": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)}
        return {"policyArn": kw["policyArn"], "buildWorkflowId": wid}

    def get_automated_reasoning_policy_build_workflow(self, **kw):
        _validate(_BEDROCK, "GetAutomatedReasoningPolicyBuildWorkflow", kw)
        self.calls.append(("get_automated_reasoning_policy_build_workflow", dict(kw)))
        self._maybe_fail("get_automated_reasoning_policy_build_workflow")
        try:
            return dict(self.ar_builds[kw["buildWorkflowId"]])
        except KeyError:
            raise client_error("ResourceNotFoundException", "GetAutomatedReasoningPolicyBuildWorkflow")


    def start_automated_reasoning_policy_test_workflow(self, **kw):
        _validate(_BEDROCK, "StartAutomatedReasoningPolicyTestWorkflow", kw)
        self.calls.append(("start_automated_reasoning_policy_test_workflow", copy.deepcopy(kw)))
        self._maybe_fail("start_automated_reasoning_policy_test_workflow")
        self.ar_tests_started.append(copy.deepcopy(kw))
        return {"policyArn": kw["policyArn"]}

    def list_automated_reasoning_policy_test_results(self, **kw):
        _validate(_BEDROCK, "ListAutomatedReasoningPolicyTestResults", kw)
        self.calls.append(("list_automated_reasoning_policy_test_results", dict(kw)))
        self._maybe_fail("list_automated_reasoning_policy_test_results")
        return {"testResults": copy.deepcopy(self.ar_test_results.get(kw["buildWorkflowId"], []))}


class FakeSts:
    def __init__(self, account=ACCOUNT, partition="aws") -> None:
        self.account, self.partition = account, partition

    def get_caller_identity(self):
        return {"Account": self.account, "Arn": f"arn:{self.partition}:sts::{self.account}:assumed-role/ck/session", "UserId": "x"}


class WithoutOps:
    """A client whose SDK lacks some operations (a pinned boto3 that predates them)."""

    def __init__(self, inner, hidden) -> None:
        self._inner, self._hidden = inner, set(hidden)

    def __getattr__(self, name):
        if name in self._hidden:
            raise AttributeError(name)
        return getattr(self._inner, name)


class FakeAudit:
    """GovernAuditService stand-in. `raise_on` / `buffer_on`: action substrings whose append
    raises or lands in the in-memory buffer (not durable)."""

    def __init__(self) -> None:
        self.events: List[Any] = []
        self.buffered: set = set()
        self.raise_on: set = set()
        self.buffer_on: set = set()

    def append(self, req, created_by=None, **kw):
        from models.govern_audit import AuditEvent

        if any(k in req.action for k in self.raise_on):
            raise RuntimeError("audit table down")
        event = AuditEvent(**req.model_dump(), created_by=created_by)
        self.events.append(event)
        if any(k in req.action for k in self.buffer_on):
            self.buffered.add(event.id)
        return event

    def was_buffered(self, event_id):
        return event_id in self.buffered

    @property
    def kinds(self):
        return [e.action.rsplit(".", 1)[-1] for e in self.events]

    def context(self, kind: str):
        import json as _json

        return [_json.loads(e.decision_context) for e in self.events if e.action.endswith("." + kind)]


class FakeRuntime:
    """bedrock-runtime ApplyGuardrail. `verdict(request) -> (action, assessments)`."""

    def __init__(self, verdict=None) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.verdict = verdict or (lambda req: ("NONE", []))
        self.fail: Optional[Exception] = None

    def apply_guardrail(self, **kw):
        _validate(_RUNTIME, "ApplyGuardrail", kw)
        self.calls.append(copy.deepcopy(kw))
        if self.fail:
            raise self.fail
        action, assessments = self.verdict(kw)
        return {"action": action, "assessments": assessments, "outputs": [], "usage": {}}


def _match(expr, item: dict) -> bool:
    """Evaluate the small boto3 condition subset GuardrailService scans with."""
    built = expr.get_expression()
    op, vals = built["operator"], built["values"]
    if op == "AND":
        return all(_match(v, item) for v in vals)
    name = vals[0].name
    if op == "begins_with":
        return str(item.get(name, "")).startswith(vals[1])
    if op == "=":
        return item.get(name) == vals[1]
    raise AssertionError(f"FakeTable cannot evaluate {op}")


class FakeTable:
    """In-memory DynamoDB table keyed by (pk, sk)."""

    def __init__(self) -> None:
        self.items: Dict[tuple, dict] = {}
        self.puts = 0

    def put_item(self, Item, **kw):  # noqa: N803
        if kw.get("ConditionExpression") == "attribute_not_exists(pk)" and (Item["pk"], Item["sk"]) in self.items:
            raise client_error("ConditionalCheckFailedException", "PutItem")
        self.items[(Item["pk"], Item["sk"])] = copy.deepcopy(Item)
        self.puts += 1
        return {}

    def get_item(self, Key, **kw):  # noqa: N803
        it = self.items.get((Key["pk"], Key["sk"]))
        return {"Item": copy.deepcopy(it)} if it else {}

    def scan(self, FilterExpression=None, **kw):  # noqa: N803
        rows = [copy.deepcopy(i) for i in self.items.values() if FilterExpression is None or _match(FilterExpression, i)]
        return {"Items": rows}

    def delete_item(self, Key, **kw):  # noqa: N803
        self.items.pop((Key["pk"], Key["sk"]), None)
        return {}
