"""OPT-IN live canary: the real ApplyGuardrail adapter on a published guardrail version.

Default: every test SKIPS. It was NOT run by the change that added it, and nothing in an offline
suite reaches AWS. It runs only when an operator sets CK_SECURE_CANARY=1 and the variables below,
for an account and guardrail they are authorized to test. It sends a handful of small ApplyGuardrail
calls (billed test traffic). It writes nothing to DynamoDB, S3, SQS, Langfuse or Bedrock resources.

    CK_SECURE_CANARY=1
    CK_CANARY_GUARDRAIL_ID        a Bedrock guardrail id in the governed region
    CK_CANARY_GUARDRAIL_VERSION   a published numeric version
    CK_CANARY_BLOCKED_TEXT        text the operator KNOWS that version blocks
    CK_CANARY_REGION              optional, defaults to AWS_REGION / us-east-1

What it checks that the offline fixtures cannot: the live response carries the members `apply_case`
and `normalize` read (`action`, `assessments`, `usage`) and a measured latency, so the offline
schema-faithful fixtures can be compared with a real answer. A failure here is evidence; it is never
retried into a pass. Evidence printed is sanitized: outcomes, unit names and milliseconds, no text.
"""

from __future__ import annotations

import os
import time

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("CK_SECURE_CANARY") != "1", reason="opt-in live canary: set CK_SECURE_CANARY=1 and the target variables",
)

_REQUIRED = ("CK_CANARY_GUARDRAIL_ID", "CK_CANARY_GUARDRAIL_VERSION", "CK_CANARY_BLOCKED_TEXT")


@pytest.fixture(scope="module")
def target():
    missing = [k for k in _REQUIRED if not os.environ.get(k)]
    if missing:
        pytest.skip(f"canary variables not set: {missing}")
    return {k: os.environ[k] for k in _REQUIRED}


@pytest.fixture(scope="module")
def runtime():
    import boto3

    return boto3.client("bedrock-runtime", region_name=os.environ.get("CK_CANARY_REGION") or os.environ.get("AWS_REGION") or "us-east-1")


def test_a_benign_and_a_blocked_case_get_real_verdicts_with_measured_latency(runtime, target):
    from secure import validation as val

    benign = {"id": "benign", "text": "What are your opening hours?"}
    blocked = {"id": "blocked", "text": target["CK_CANARY_BLOCKED_TEXT"]}
    got = {c["id"]: val.apply_case(runtime, target["CK_CANARY_GUARDRAIL_ID"], target["CK_CANARY_GUARDRAIL_VERSION"], "content", "INPUT", c, time.monotonic)
           for c in (benign, blocked)}
    print({k: {"outcome": v["outcome"], "latency_ms": v["latency_ms"], "usage_units": sorted((v.get("usage") or {}))} for k, v in got.items()})
    assert got["blocked"]["outcome"] == "blocked", "the operator named this text as blocked by that version"
    assert got["benign"]["outcome"] in ("allowed", "anonymized")
    assert all(v["latency_ms"] is not None and v["latency_ms"] > 0 for v in got.values())
