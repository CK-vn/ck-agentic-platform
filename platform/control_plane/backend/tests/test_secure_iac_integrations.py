"""The generated AWS backend stacks carry the two Secure stores and only exact-scoped grants.

Reads the checked-in templates (generate.py output). Regenerate with
`uv run --with python-hcl2 python infrastructure/aws-backend/generate.py --site-url <origin>`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

AWS_BACKEND = Path(__file__).resolve().parents[2] / "infrastructure" / "aws-backend"
pytestmark = pytest.mark.skipif(not AWS_BACKEND.is_dir(), reason="infrastructure/ is not mounted in this environment")


def load(name):
    return json.loads((AWS_BACKEND / name).read_text())


def test_both_secure_stores_are_encrypted_pitr_retained_and_in_the_task_environment():
    core, env = load("core.json")["Resources"], load("table-environment.json")
    for key, suffix in [("SECURE_INTEGRATIONS_TABLE_NAME", "secure-integrations"), ("SECURE_OPERATIONS_TABLE_NAME", "secure-operations")]:
        assert env[key] == f"ck-agentic-platform-{suffix}"
        (res,) = [r for r in core.values() if r["Type"] == "AWS::DynamoDB::Table" and r["Properties"]["TableName"] == env[key]]
        p = res["Properties"]
        assert p["SSESpecification"] == {"SSEEnabled": True}
        assert p["PointInTimeRecoverySpecification"] == {"PointInTimeRecoveryEnabled": True}
        assert [k["AttributeName"] for k in p["KeySchema"]] == ["pk", "sk"]
        assert res["DeletionPolicy"] == res["UpdateReplacePolicy"] == "Retain"
    task = load("service.json")["Resources"]["Task"]["Properties"]["ContainerDefinitions"][0]["Environment"]
    # the service template receives the same mapping through generate.py's env_tables
    assert env["SECURE_INTEGRATIONS_TABLE_NAME"] in json.dumps(task)


def _policies():
    role = load("service.json")["Resources"]["TaskRole"]["Properties"]["Policies"]
    out = {}
    for p in role:
        if "Fn::If" in p:
            cond, then, _ = p["Fn::If"]
            p = {**then, "_condition": cond}
        out[p["PolicyName"]] = p
    return out


def _statements(policy):
    for s in policy["PolicyDocument"]["Statement"]:
        yield (s["Fn::If"][1], s["Fn::If"][0]) if "Fn::If" in s else (s, None)


def test_secrets_ssm_and_ecs_grants_come_from_explicit_parameters_never_wildcards():
    tpl, pol = load("service.json"), _policies()
    read, rollout = pol["SecureIntegrationReadAdapters"], pol["SecureIntegrationConfigRollout"]
    assert read["_condition"] == "HasSecureReads" and rollout["_condition"] == "HasSecureRollout"
    for name in ("SecureGatewaySecretArns", "SecureConfigParameterArns", "SecureRolloutParameterArns", "SecureRolloutServiceArns"):
        assert tpl["Parameters"][name]["Type"] == "CommaDelimitedList" and tpl["Parameters"][name]["Default"] == ""
    seen = {}
    for policy in (read, rollout):
        for stmt, cond in _statements(policy):
            assert stmt["Resource"] != "*" and cond, "every adapter grant must be conditional on an explicit ARN list"
            assert set(stmt["Resource"]) == {"Ref"}, "Resource must be the parameter itself, not a pattern"
            seen[stmt["Resource"]["Ref"]] = stmt["Action"]
    assert seen == {
        "SecureGatewaySecretArns": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
        "SecureConfigParameterArns": ["ssm:GetParameter"],
        "SecureRolloutParameterArns": ["ssm:PutParameter"],
        "SecureRolloutServiceArns": ["ecs:UpdateService"],
    }


def test_read_credentials_and_rollout_writes_are_separate_policies():
    pol = _policies()
    reads = {a for s, _ in _statements(pol["SecureIntegrationReadAdapters"]) for a in s["Action"]}
    writes = {a for s, _ in _statements(pol["SecureIntegrationConfigRollout"]) for a in s["Action"]}
    assert not any(a.startswith(("ssm:Put", "ecs:Update")) for a in reads)
    assert not any(a.startswith("secretsmanager:") for a in writes)


def test_discovery_policy_is_read_only_and_adds_no_secret_or_write_access():
    stmts = [s for s, _ in _statements(_policies()["SecureIntegrationDiscovery"])]
    actions = {a for s in stmts for a in s["Action"]}
    assert actions == {"cloudfront:GetDistribution", "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeLoadBalancers"}
    assert [s["Resource"] for s in stmts if s["Resource"] == "*"] == ["*"]  # ELB Describe has no resource-level scoping


def test_private_gateway_discovery_requires_approved_zone_arns():
    name = "SecurePrivateGatewayZoneArns"
    parameter = load("service.json")["Parameters"][name]
    assert parameter["Type"] == "CommaDelimitedList" and parameter["Default"] == ""
    policy = _policies()["SecurePrivateGatewayDiscovery"]
    assert policy["_condition"] == "HasSecurePrivateGatewayZones"
    zone, listener = [statement for statement, _ in _statements(policy)]
    assert zone["Action"] == ["route53:GetHostedZone", "route53:ListResourceRecordSets"]
    assert zone["Resource"] == {"Ref": name}
    assert listener["Action"] == ["elasticloadbalancing:DescribeListeners", "elasticloadbalancing:DescribeRules"]
    assert listener["Resource"] == "*"


def test_pre_existing_secret_grants_were_not_widened():
    """The three secretsmanager statements that existed before this change are unchanged."""
    allowed = {
        "arn:${AWS::Partition}:secretsmanager:*:${AWS::AccountId}:secret:fdn-*-langfuse*",
        "arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:ck-gw-litellm-*-secrets-*",
    }
    found = set()
    for pol in load("service.json")["Resources"]["TaskRole"]["Properties"]["Policies"]:
        if "Fn::If" in pol or pol["PolicyName"] != "InfrastructureDeploymentPipeline":
            continue
        for s in pol["PolicyDocument"]["Statement"]:
            if any(a.startswith("secretsmanager:") for a in s["Action"]):
                found.add(s["Resource"]["Fn::Sub"])
    assert found == allowed


SECRET_PREFIX_ARN = "arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:ck-secure-input/*"
MANAGED_TAG = {"ck-secure:managed-by": "control-plane"}


def test_backend_created_secret_namespace_has_minimum_tag_conditioned_grants():
    """Lane B stores write-only inputs under `ck-secure-input/` and resolves them by ARN."""
    pol = _policies()["SecureInputSecrets"]
    assert "_condition" not in pol  # always present: it names a fixed namespace, not an optional ARN list
    create, read = list(pol["PolicyDocument"]["Statement"])
    assert sorted(create["Action"]) == ["secretsmanager:CreateSecret", "secretsmanager:TagResource"]
    # DescribeSecret: B verifies a reference's metadata (ARN, tags, kind, owner) before accepting it.
    # AWS documents aws:ResourceTag support for both actions (Service Authorization Reference).
    assert sorted(read["Action"]) == ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"]
    for s in (create, read):
        assert s["Effect"] == "Allow" and s["Resource"] == {"Fn::Sub": SECRET_PREFIX_ARN}
    assert create["Condition"] == {
        "StringEquals": {"aws:RequestTag/ck-secure:managed-by": "control-plane"},
        "ForAllValues:StringEquals": {"aws:TagKeys": ["ck-secure:kind", "ck-secure:managed-by", "ck-secure:owner"]},
    }
    assert read["Condition"] == {"StringEquals": {"aws:ResourceTag/ck-secure:managed-by": "control-plane"}}
    actions = {a for s in (create, read) for a in s["Action"]}
    assert not any(a.split(":")[1].startswith(("Put", "Update", "Delete", "Rotate", "Restore", "Replicate", "Cancel", "List", "Batch", "Get" + "ResourcePolicy")) for a in actions)
