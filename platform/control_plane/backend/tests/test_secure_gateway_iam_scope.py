"""IAM the Secure gateway runtime reads need, scoped as tightly as AWS allows.

Derived from the actual calls in lane E's gateway code (`secure/gateway.py`, `api/routes/llm_gateway.py`):

* `ssm.get_parameter(Name=<binding.config_parameter_arn>)`: a plain String read (no
  WithDecryption), one call per registered binding, in the binding's region. AWS supports
  resource-level scoping, so it is granted only on the exact ARNs passed in
  `SecureConfigParameterArns` (the same list the registry reconcile uses); never a wildcard.
* `bedrock.get_foundation_model_availability(modelId=...)`: per the AWS Service Authorization
  Reference this action has NO resource type and NO condition key, so `Resource: *` is the only
  possible scope. It is read-only and never accepts a marketplace agreement. It is already
  covered by the older `bedrock:Get*` statement; the dedicated statement keeps the dependency
  explicit if that broad statement is ever narrowed.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path

import pytest

AWS_BACKEND = Path(__file__).resolve().parents[2] / "infrastructure" / "aws-backend"
pytestmark = pytest.mark.skipif(not AWS_BACKEND.is_dir(), reason="infrastructure/ is not mounted in this environment")


def _service():
    return json.loads((AWS_BACKEND / "service.json").read_text())


def _all_statements():
    """(policy name, condition or None, statement) for every task-role statement."""
    for pol in _service()["Resources"]["TaskRole"]["Properties"]["Policies"]:
        cond = None
        if "Fn::If" in pol:
            cond, pol, _ = pol["Fn::If"]
        for st in pol["PolicyDocument"]["Statement"]:
            scond = cond
            if "Fn::If" in st:
                scond, st, _ = st["Fn::If"]
            yield pol["PolicyName"], scond, st


def _grants(action: str):
    for name, cond, st in _all_statements():
        actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        if st["Effect"] == "Allow" and any(fnmatch.fnmatchcase(action, a) for a in actions):
            yield name, cond, st


def test_the_availability_probe_has_its_own_explicit_read_only_statement():
    hits = [(n, st) for n, _c, st in _grants("bedrock:GetFoundationModelAvailability") if n == "SecureGatewayModelAvailability"]
    assert len(hits) == 1
    st = hits[0][1]
    assert st["Action"] == ["bedrock:GetFoundationModelAvailability"]
    assert st["Resource"] == "*"  # the action supports no resource type and no condition key
    assert "Condition" not in st


def test_the_availability_grant_adds_no_other_bedrock_action():
    for name, _c, st in _all_statements():
        if name == "SecureGatewayModelAvailability":
            assert st["Action"] == ["bedrock:GetFoundationModelAvailability"]
            assert not any(a.endswith("*") for a in st["Action"])


def test_the_binding_config_read_is_the_exact_arn_list_parameter():
    params = _service()["Parameters"]
    assert params["SecureConfigParameterArns"]["Type"] == "CommaDelimitedList" and params["SecureConfigParameterArns"]["Default"] == ""
    reads = [(n, c, st) for n, c, st in _grants("ssm:GetParameter") if n == "SecureIntegrationReadAdapters"]
    assert len(reads) == 1
    _n, cond, st = reads[0]
    assert cond == "HasSecureConfigParams" and st["Resource"] == {"Ref": "SecureConfigParameterArns"}
    assert st["Action"] == ["ssm:GetParameter"]  # not GetParameters/ByPath/History, no WithDecryption target (no kms:Decrypt)


def test_no_statement_reads_ssm_parameters_on_a_wildcard():
    for name, _c, st in _grants("ssm:GetParameter"):
        res = st["Resource"]
        text = json.dumps(res)
        assert "*" not in text, f"{name} grants ssm:GetParameter on a wildcard: {text}"
    for name, _c, st in _grants("ssm:GetParametersByPath"):
        raise AssertionError(f"{name} allows listing parameters by path")
    for name, _c, st in _grants("kms:Decrypt"):
        raise AssertionError(f"{name} allows kms:Decrypt; the gateway config is a plain String parameter")


# --------------------------------------------------------------------------- Automated Reasoning
#
# Lane F (`services/guardrail_tools_service.py`) calls, on the governed-region `bedrock` client:
#   list_automated_reasoning_policies(maxResults=1)        capability probe (read)
#   create_automated_reasoning_policy(name, token, [description])      no tags passed
#   start_automated_reasoning_policy_build_workflow(policyArn=...)
#   get_automated_reasoning_policy_build_workflow(policyArn=..., buildWorkflowId=...)   (read)
# and, once its test workflow lands, start_automated_reasoning_policy_test_workflow /
# create_automated_reasoning_policy_test_case. Reads are already covered by `bedrock:List*` /
# `bedrock:Get*`; only the writes below need a grant.
#
# OFFICIAL SCOPING (AWS machine-readable service reference for `bedrock`, retrieved 2026-12-23):
#   CreateAutomatedReasoningPolicy             resource types: none; conditions: aws:RequestTag, aws:TagKeys
#   StartAutomatedReasoningPolicyBuildWorkflow resource type automated-reasoning-policy; no action conditions
#   StartAutomatedReasoningPolicyTestWorkflow  resource type automated-reasoning-policy; no action conditions
#   CreateAutomatedReasoningPolicyTestCase     resource type automated-reasoning-policy; no action conditions
#   automated-reasoning-policy ARN: arn:${Partition}:bedrock:${Region}:${Account}:automated-reasoning-policy/${Id}
OFFICIAL = {
    "bedrock:CreateAutomatedReasoningPolicy": None,
    "bedrock:StartAutomatedReasoningPolicyBuildWorkflow": "automated-reasoning-policy",
    "bedrock:StartAutomatedReasoningPolicyTestWorkflow": "automated-reasoning-policy",
    "bedrock:CreateAutomatedReasoningPolicyTestCase": "automated-reasoning-policy",
}
AR_ARN = {"Fn::Sub": "arn:${AWS::Partition}:bedrock:${AWS::Region}:${AWS::AccountId}:automated-reasoning-policy/*"}


def _ar_statements():
    return [(c, st) for n, c, st in _all_statements() if n == "BedrockAutomatedReasoningAuthoring"]


def test_automated_reasoning_authoring_grants_only_the_calls_lane_f_makes():
    sts = _ar_statements()
    assert sts, "BedrockAutomatedReasoningAuthoring is missing"
    actions = {a for _c, st in sts for a in st["Action"]}
    assert actions == set(OFFICIAL)
    assert not any("*" in a for a in actions)
    # nothing destructive or invoke-capable: no delete/update/cancel/export/invoke/tag
    assert not any(any(v in a for v in ("Delete", "Update", "Cancel", "Export", "Invoke", "Tag")) for a in actions)


def test_every_resource_scoped_action_is_limited_to_this_accounts_policies_in_this_region():
    assert _ar_statements(), "BedrockAutomatedReasoningAuthoring is missing"
    for _c, st in _ar_statements():
        for a in st["Action"]:
            if OFFICIAL[a] is not None:
                assert st["Resource"] == AR_ARN, f"{a} must use the automated-reasoning-policy ARN, not {st['Resource']!r}"


def test_create_has_no_resource_type_so_it_is_region_conditioned_not_open():
    (create,) = [st for _c, st in _ar_statements() if "bedrock:CreateAutomatedReasoningPolicy" in st["Action"]]
    assert create["Action"] == ["bedrock:CreateAutomatedReasoningPolicy"]
    assert create["Resource"] == "*"  # the action supports no resource type
    assert create["Condition"] == {"StringEquals": {"aws:RequestedRegion": {"Ref": "AWS::Region"}}}


def test_the_test_workflow_grants_are_off_until_enabled():
    params = _service()["Parameters"]["SecureAutomatedReasoningTestWorkflow"]
    assert params["Default"] == "disabled" and params["AllowedValues"] == ["disabled", "enabled"]
    gated = {a for c, st in _ar_statements() if c == "ArTestWorkflowEnabled" for a in st["Action"]}
    assert gated == {"bedrock:StartAutomatedReasoningPolicyTestWorkflow", "bedrock:CreateAutomatedReasoningPolicyTestCase"}
    ungated = {a for c, st in _ar_statements() if c is None for a in st["Action"]}
    assert ungated == {"bedrock:CreateAutomatedReasoningPolicy", "bedrock:StartAutomatedReasoningPolicyBuildWorkflow"}
    cond = _service()["Conditions"]["ArTestWorkflowEnabled"]
    assert cond == {"Fn::Equals": [{"Ref": "SecureAutomatedReasoningTestWorkflow"}, "enabled"]}


@pytest.mark.parametrize(
    "action",
    ["bedrock:ListAutomatedReasoningPolicies", "bedrock:GetAutomatedReasoningPolicyBuildWorkflow",
     "bedrock:GetAutomatedReasoningPolicyTestResult", "bedrock:ListAutomatedReasoningPolicyTestCases"],
)
def test_the_reads_lane_f_needs_are_already_granted_so_no_new_read_statement_is_added(action):
    assert any(n != "BedrockAutomatedReasoningAuthoring" for n, _c, _st in _grants(action))
    assert action not in {a for _c, st in _ar_statements() for a in st["Action"]}
