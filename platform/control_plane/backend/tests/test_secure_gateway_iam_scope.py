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
# CONTRACT (lane F, final): create sends server-side tags managed-by=control-plane,
# ck:owner=secure-guardrails, ck:purpose=automated-reasoning-authoring and ck:requested-by=<principal>;
# aws:TagKeys is exactly those four. Build/test execution first validates the account, partition and
# governed region and reads the policy and its tags (GetAutomatedReasoningPolicy, ListTagsForResource,
# sts:GetCallerIdentity: all reads already granted). Exact writes: CreateAutomatedReasoningPolicy,
# StartAutomatedReasoningPolicyBuildWorkflow, StartAutomatedReasoningPolicyTestWorkflow.
#
# OFFICIAL SUPPORT (AWS machine-readable service reference for `bedrock`, retrieved 2026-12-23):
#   CreateAutomatedReasoningPolicy   no resource type; action conditions aws:RequestTag/${TagKey}, aws:TagKeys;
#                                    dependent actions (operation table): TagResource
#   TagResource                      resource type automated-reasoning-policy among others;
#                                    action conditions aws:RequestTag/${TagKey}, aws:TagKeys
#   Start...BuildWorkflow, Start...TestWorkflow   resource type automated-reasoning-policy;
#                                    that resource type supports aws:ResourceTag/${TagKey}
#   StartAutomatedReasoningPolicyTestWorkflow     dependent action: InvokeAutomatedReasoningPolicy (read;
#                                    resource types automated-reasoning-policy and ...-version)
#   automated-reasoning-policy ARN:  arn:${Partition}:bedrock:${Region}:${Account}:automated-reasoning-policy/${Id}
OWNERSHIP = {"managed-by": "control-plane", "ck:owner": "secure-guardrails", "ck:purpose": "automated-reasoning-authoring"}
TAG_KEYS = ["ck:owner", "ck:purpose", "ck:requested-by", "managed-by"]
CREATE, TAG, BUILD, TEST, INVOKE = (f"bedrock:{n}" for n in (
    "CreateAutomatedReasoningPolicy", "TagResource", "StartAutomatedReasoningPolicyBuildWorkflow",
    "StartAutomatedReasoningPolicyTestWorkflow", "InvokeAutomatedReasoningPolicy"))
AR_ARN = {"Fn::Sub": "arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:automated-reasoning-policy/*"}
GOVERNED = {"Ref": "SecureGovernedRegions"}
REGION_CONDITION = {"aws:RequestedRegion": GOVERNED}
# Official actions that exist but are deliberately NOT granted (not used by the confirmed contract).
NOT_GRANTED = (
    "bedrock:CreateAutomatedReasoningPolicyTestCase", "bedrock:UpdateAutomatedReasoningPolicyTestCase",
    "bedrock:DeleteAutomatedReasoningPolicyTestCase", "bedrock:CreateAutomatedReasoningPolicyVersion",
    "bedrock:UpdateAutomatedReasoningPolicy", "bedrock:UpdateAutomatedReasoningPolicyAnnotations",
    "bedrock:DeleteAutomatedReasoningPolicy", "bedrock:DeleteAutomatedReasoningPolicyBuildWorkflow",
    "bedrock:CancelAutomatedReasoningPolicyBuildWorkflow", "bedrock:ExportAutomatedReasoningPolicyVersion",
    "bedrock:CallWithBearerToken",
)


def _ar():
    return [st for n, _c, st in _all_statements() if n == "BedrockAutomatedReasoningAuthoring"]


def _by_action(action):
    hits = [st for st in _ar() if action in st["Action"]]
    assert len(hits) == 1, f"expected exactly one {action} statement, found {len(hits)}"
    return hits[0]


def test_exactly_the_confirmed_writes_and_their_dependent_actions_are_granted():
    assert _ar(), "BedrockAutomatedReasoningAuthoring is missing"
    assert {a for st in _ar() for a in st["Action"]} == {CREATE, TAG, BUILD, TEST, INVOKE}
    for a in NOT_GRANTED:
        for name, _c, st in _all_statements():
            assert a not in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]]), f"{name} grants {a}"
    assert all("Fn::If" not in str(st) for st in _ar()), "no switch: every grant is unconditional on a parameter"


def test_create_requires_the_exact_ownership_tags_the_exact_key_set_and_a_governed_region():
    st = _by_action(CREATE)
    assert st["Action"] == [CREATE] and st["Resource"] == "*"  # the action supports no resource type
    cond = st["Condition"]
    assert cond["StringEquals"] == {**REGION_CONDITION, **{f"aws:RequestTag/{k}": v for k, v in OWNERSHIP.items()}}
    assert cond["Null"] == {"aws:RequestTag/ck:requested-by": "false"}  # present; its value is per principal
    assert cond["ForAllValues:StringEquals"] == {"aws:TagKeys": TAG_KEYS}
    assert set(cond) == {"StringEquals", "Null", "ForAllValues:StringEquals"}


def test_the_dependent_tag_action_carries_the_same_request_tag_conditions_on_policy_arns_only():
    st = _by_action(TAG)
    assert st["Action"] == [TAG] and st["Resource"] == AR_ARN
    assert st["Condition"] == _by_action(CREATE)["Condition"]


@pytest.mark.parametrize("action", [BUILD, TEST])
def test_build_and_test_are_limited_to_owned_policies_in_this_account_and_governed_regions(action):
    st = _by_action(action) if action == BUILD else next(s for s in _ar() if TEST in s["Action"])
    assert st["Resource"] == AR_ARN
    assert st["Condition"] == {"StringEquals": {**REGION_CONDITION, **{f"aws:ResourceTag/{k}": v for k, v in OWNERSHIP.items()}}}


def test_the_test_workflow_pairs_with_its_read_only_dependent_invoke_and_build_does_not():
    st = next(s for s in _ar() if TEST in s["Action"])
    assert sorted(st["Action"]) == sorted([TEST, INVOKE])
    assert BUILD not in st["Action"] and INVOKE not in _by_action(BUILD)["Action"]


def test_resources_pin_account_and_partition_and_never_use_a_bare_wildcard():
    for st in _ar():
        res = st["Resource"]
        if res == "*":
            assert st["Action"] == [CREATE]
        else:
            assert res == AR_ARN  # account and partition are exact; the region segment is bounded by the condition
            assert "aws:RequestedRegion" in st["Condition"]["StringEquals"]


def test_governed_regions_are_one_explicit_parameter_defaulting_to_the_configured_region():
    svc = _service()
    p = svc["Parameters"]["SecureGovernedRegions"]
    configured = [e["Value"] for e in svc["Resources"]["Task"]["Properties"]["ContainerDefinitions"][0]["Environment"] if e["Name"] == "GOVERN_AWS_REGION"]
    assert p["Type"] == "CommaDelimitedList" and configured == ["us-east-1"] and p["Default"] == configured[0]


def test_the_existing_guardrail_writes_use_the_governed_regions_not_the_stack_region():
    pol = next(p for p in _service()["Resources"]["TaskRole"]["Properties"]["Policies"] if p.get("PolicyName") == "BedrockGuardrailManagement")
    create, manage = pol["PolicyDocument"]["Statement"]
    assert create["Action"] == ["bedrock:CreateGuardrail"] and create["Condition"] == {"StringEquals": REGION_CONDITION}
    assert sorted(manage["Action"]) == ["bedrock:CreateGuardrailVersion", "bedrock:DeleteGuardrail", "bedrock:UpdateGuardrail"]
    assert manage["Resource"] == {"Fn::Sub": "arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:guardrail/*"}
    assert manage["Condition"] == {"StringEquals": REGION_CONDITION}
    assert "AWS::Region" not in json.dumps(pol)


@pytest.mark.parametrize(
    "action",
    ["bedrock:GetAutomatedReasoningPolicy", "bedrock:ListTagsForResource", "bedrock:GetAutomatedReasoningPolicyBuildWorkflow",
     "bedrock:ListAutomatedReasoningPolicyTestResults", "bedrock:ListAutomatedReasoningPolicies", "sts:GetCallerIdentity"],
)
def test_the_execution_time_ownership_and_result_reads_are_already_granted(action):
    assert any(n != "BedrockAutomatedReasoningAuthoring" for n, _c, _st in _grants(action))
    assert action not in {a for st in _ar() for a in st["Action"]}
