"""Gateway keys in the CloudFormation installation (aws-backend/service.json): the backend may issue
them, and the same stack runs the cleanup that revokes them.

Regenerate with `uv run --with python-hcl2 python infrastructure/aws-backend/generate.py --site-url <origin>`.
The policies are evaluated by the small IAM model of test_secure_gateway_key_cleanup_role; that is
not proof of what live IAM does. Nothing here is applied or deployed.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from secure_alt_deploy_world import ACCOUNT, REGION
from secure_gateway_key_world import (confirm_teardown, deploy, deploy_world, key_row, keys, sm, sweep, world)  # noqa: F401
from test_secure_gateway_key_cleanup_role import P, SECRET, SERVICE, TF, allowed, as_list, resolved

from services import llm_gateway_provisioning as provisioning

BACKEND = Path(__file__).resolve().parents[1]
R = SERVICE["Resources"]
KEY = SECRET + "llm-gateway-foundry-claims-strands-0123-AbCdEf"
TAGS = provisioning._key_tags("claims", "strands", "d-1", {"deployment_id": "gw-1", "endpoint": "https://gw.example"})
OWN = {f"aws:ResourceTag/{k}": [v] for k, v in TAGS.items()}
ASKED = {**{f"aws:RequestTag/{k}": [v] for k, v in TAGS.items()}, "aws:TagKeys": sorted(TAGS)}


def props(name):
    return R[name]["Properties"]


def issuance():
    return resolved(props("GatewayKeyIssuancePolicy")["PolicyDocument"]["Statement"])


def backend_secret_statements():
    """Every Secrets Manager grant of the backend task role, wherever the template puts it. A list
    parameter is empty, as it is by default."""

    def secret_grant(statement):
        return any(a.startswith("secretsmanager:") or a == "*" for a in as_list(statement["Action"]))

    documents = [p["Fn::If"][1] if "Fn::If" in p else p for p in props("TaskRole")["Policies"]]
    documents += [r["Properties"] for r in R.values() if r["Type"] in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy")
                  and {"Ref": "TaskRole"} in r["Properties"].get("Roles", [])]
    out = []
    for document in documents:
        for s in document["PolicyDocument"]["Statement"]:
            if "Fn::If" not in s and secret_grant(s):
                out.append(resolved(s))
    return out


# --- issuance ---------------------------------------------------------------------------------


@pytest.mark.parametrize("request_", [
    ("secretsmanager:CreateSecret", KEY, ASKED), ("secretsmanager:TagResource", KEY, ASKED),
    ("secretsmanager:DescribeSecret", KEY, OWN), ("secretsmanager:DescribeSecret", KEY, {}),  # not there yet: no tags
    ("secretsmanager:GetSecretValue", KEY, OWN), ("secretsmanager:DeleteSecret", KEY, OWN),
], ids=lambda r: r[0])
def test_the_backend_may_issue_and_withdraw_its_own_keys(request_):
    assert allowed(*request_, policy=issuance())


def without(context, name):
    return {k: v for k, v in context.items() if k != name}


FOREIGN = {
    "another account": KEY.replace(ACCOUNT, "999999999999"),
    "another region": KEY.replace(f":{REGION}:", ":eu-west-1:"),
    "another prefix": SECRET + "llm-gateway-foundryx-claims-AbCdEf",
    "another gateway secret": SECRET + "llm-gateway-claims-AbCdEf",
}


@pytest.mark.parametrize("secret", FOREIGN.values(), ids=list(FOREIGN))
@pytest.mark.parametrize("action,context", [
    ("CreateSecret", ASKED), ("TagResource", ASKED), ("DescribeSecret", OWN), ("GetSecretValue", OWN), ("DeleteSecret", OWN)])
def test_no_key_grant_reaches_outside_this_account_region_and_prefix(action, context, secret):
    assert not allowed(f"secretsmanager:{action}", secret, context, backend_secret_statements())


REFUSED = {
    "read an untagged secret": ("GetSecretValue", {}),
    "delete an untagged secret": ("DeleteSecret", {}),
    "read a key another tool manages": ("GetSecretValue", {**OWN, "aws:ResourceTag/managed_by": ["someone"]}),
    "delete a key another tool manages": ("DeleteSecret", {**OWN, "aws:ResourceTag/managed_by": ["someone"]}),
    "read a key of another purpose": ("GetSecretValue", {**OWN, "aws:ResourceTag/purpose": ["other"]}),
    "delete a key of an earlier release": ("DeleteSecret", without(OWN, "aws:ResourceTag/purpose")),
    "create without tags": ("CreateSecret", {}),
    "create under another manager": ("CreateSecret", {**ASKED, "aws:RequestTag/managed_by": ["someone"]}),
    "create for another purpose": ("CreateSecret", {**ASKED, "aws:RequestTag/purpose": ["other"]}),
    **{f"create without {k}": ("CreateSecret", {**without(ASKED, f"aws:RequestTag/{k}"),
                                                "aws:TagKeys": sorted(set(TAGS) - {k})}) for k in TAGS},
    "create with a further tag": ("CreateSecret", {**ASKED, "aws:TagKeys": sorted([*TAGS, "extra"])}),
    "retag without the full set": ("TagResource", {"aws:RequestTag/managed_by": [TAGS["managed_by"]], "aws:TagKeys": ["managed_by"]}),
    "replace a value": ("PutSecretValue", OWN), "change a secret": ("UpdateSecret", OWN), "undelete": ("RestoreSecret", OWN),
    "open to another principal": ("PutResourcePolicy", OWN), "untag": ("UntagResource", OWN),
}


@pytest.mark.parametrize("action,context", REFUSED.values(), ids=list(REFUSED))
def test_what_the_backend_may_not_do_with_a_key_secret(action, context):
    assert not allowed(f"secretsmanager:{action}", KEY, context, backend_secret_statements())


def test_every_secret_call_of_a_deploy_and_its_withdrawal_is_granted(world):
    """The real routes and the real provisioning service: an issue and a revocation."""
    from core.config import settings

    world.ops.clear()
    a = deploy(world)
    secrets = {n: (s["ARN"], s.get("Tags", [])) for s in sm().list_secrets()["SecretList"] for n in (s["Name"], s["ARN"])}
    row = key_row(world, a)
    service = provisioning.LLMGatewayProvisioningService(region=REGION, deployments_table_name=settings.DEPLOYMENTS_TABLE_NAME)
    assert service.revoke_virtual_key(secret_id=row["key_secret_name"], use_case_name=row["key_use_case"],
                                      framework=row["key_framework"], deployment_id=a).outcome == provisioning.KEY_REVOKED
    assert keys() == {}
    seen, missing = set(), []
    for name, operation, body in world.ops:
        if name != "secretsmanager":
            continue
        body = json.loads(ast.literal_eval(body) if body.startswith("b'") else body)
        asked = body.get("SecretId") or body["Name"]
        arn, tags = secrets.get(asked) or (asked if asked.startswith("arn:") else SECRET + asked, [])
        if "llm-gateway-foundry-" not in arn:
            continue
        context = {f"aws:ResourceTag/{t['Key']}": [t["Value"]] for t in tags}
        needed = [operation]
        if operation == "CreateSecret":
            context = {f"aws:RequestTag/{t['Key']}": [t["Value"]] for t in body["Tags"]}
            context["aws:TagKeys"] = [t["Key"] for t in body["Tags"]]
            needed.append("TagResource")  # AWS asks for it when a secret is created with tags
        for op in needed:
            seen.add(op)
            if not allowed(f"secretsmanager:{op}", arn, context, backend_secret_statements()):
                missing.append((op, arn, context))
    assert missing == []
    assert seen >= {"CreateSecret", "TagResource", "DescribeSecret", "GetSecretValue", "DeleteSecret"}


def test_an_older_gateway_is_served_by_listing_its_secret_arn():
    """A gateway made before master keys were references, under another project name. The cleanup
    reads its secret by the module's tag; the backend only when an operator lists the exact ARN."""
    master = SECRET + "llm-gateway-litellm-bbf8-secrets-AbCdEf"
    tags = {"aws:ResourceTag/Module": ["llm-gateway"]}
    assert allowed("secretsmanager:GetSecretValue", master, tags, resolved(props("KeyCleanupRole")["Policies"][0]["PolicyDocument"]["Statement"]))
    assert not allowed("secretsmanager:GetSecretValue", master, tags, backend_secret_statements())
    (listed,) = [p["Fn::If"][1] for p in props("TaskRole")["Policies"]
                 if "Fn::If" in p and p["Fn::If"][1]["PolicyName"] == "SecureIntegrationReadAdapters"]
    condition, grant, _ = listed["PolicyDocument"]["Statement"][0]["Fn::If"]
    assert condition == "HasSecureSecrets" and grant["Resource"] == {"Ref": "SecureGatewaySecretArns"}
    assert "secretsmanager:GetSecretValue" in grant["Action"]


def test_issuance_ships_only_together_with_the_cleanup():
    policy = R["GatewayKeyIssuancePolicy"]
    assert policy["Properties"]["Roles"] == [{"Ref": "TaskRole"}] and "Condition" not in policy
    assert set(policy["DependsOn"]) >= {"KeyCleanupSchedule", "KeyCleanupStoppedAlarm", "KeyCleanupAttentionAlarm"}
    for name, resource in R.items():
        if name.startswith("KeyCleanup"):
            assert "Condition" not in resource, name  # no parameter turns the cleanup off


def test_the_issuance_grant_does_not_use_the_roles_inline_quota():
    """A role's inline policies are limited to 10,240 characters together, and this role's are
    close: a stack update over the limit fails. A managed policy has its own 6,144."""
    policy = R["GatewayKeyIssuancePolicy"]
    assert policy["Type"] == "AWS::IAM::ManagedPolicy" and "ManagedPolicyName" not in policy["Properties"]  # CAPABILITY_IAM
    assert len(re.sub(r"\s", "", json.dumps(resolved(policy["Properties"]["PolicyDocument"])))) <= 6144


def test_no_other_role_of_the_stack_can_touch_an_issued_key():
    for name, resource in R.items():
        if resource["Type"] != "AWS::IAM::Role" or name in ("TaskRole", "KeyCleanupRole"):
            continue
        for p in resource["Properties"].get("Policies", []):
            p = p["Fn::If"][1] if "Fn::If" in p else p
            for s in p["PolicyDocument"]["Statement"]:
                if "Fn::If" in s or not any(a.startswith("secretsmanager:") for a in as_list(s["Action"])):
                    continue
                resources = json.dumps(s["Resource"])
                assert "llm-gateway-foundry" not in resources and '"*"' != resources, (name, s)


def test_only_the_scheduler_role_can_start_the_cleanup_or_hand_out_its_role():
    """No build, worker or viewer path: nothing else in the stack may run a task or pass a role."""
    for name, resource in R.items():
        if resource["Type"] not in ("AWS::IAM::Role", "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy") or name == "KeyCleanupScheduleRole":
            continue
        text = json.dumps(resource["Properties"].get("Policies") or resource["Properties"].get("PolicyDocument"))
        assert not re.search(r'"(iam:PassRole|ecs:RunTask|iam:\*|ecs:\*|scheduler:[^"]*)"', text), name
    trust = props("KeyCleanupRole")["AssumeRolePolicyDocument"]["Statement"]
    assert [s["Principal"] for s in trust] == [{"Service": "ecs-tasks.amazonaws.com"}]
    assert set(trust[0]["Condition"]) == {"StringEquals", "ArnLike"}
    (schedule_trust,) = props("KeyCleanupScheduleRole")["AssumeRolePolicyDocument"]["Statement"]
    assert schedule_trust["Principal"] == {"Service": "scheduler.amazonaws.com"}
    assert resolved(schedule_trust["Condition"]) == {"StringEquals": {"aws:SourceAccount": ACCOUNT}}


# --- the scheduled task -------------------------------------------------------------------------


def container():
    (definition,) = props("KeyCleanupTask")["ContainerDefinitions"]
    return definition


def task_environment():
    return {e["Name"]: resolved(e["Value"]) for e in container()["Environment"]}


def test_the_task_is_the_backend_image_running_the_cleanup_with_its_own_role():
    task = props("KeyCleanupTask")
    assert task["Family"] == f"{P}-key-cleanup" and (task["Cpu"], task["Memory"]) == ("256", "1024")
    assert task["TaskRoleArn"] == {"Fn::GetAtt": ["KeyCleanupRole", "Arn"]}
    assert task["ExecutionRoleArn"] == {"Fn::GetAtt": ["ExecutionRole", "Arn"]}
    assert task["RequiresCompatibilities"] == ["FARGATE"] and task["NetworkMode"] == "awsvpc"
    c = container()
    assert c["Image"] == {"Ref": "ImageUri"} and c["Command"] == ["python", "-m", "cli.gateway_key_cleanup"]
    assert "Secrets" not in c and "EnvironmentFiles" not in c and "PortMappings" not in c
    assert not any(re.search(r"SECRET|PASSWORD|TOKEN|SIGNING|_KEY$", k) for k in task_environment())
    terraform = TF.split('resource "aws_ecs_task_definition" "key_cleanup"')[1].split("logConfiguration")[0]
    assert set(task_environment()) == set(re.findall(r'name\s*= "([A-Z_]+)"', terraform))
    assert task_environment() == {
        "ENVIRONMENT": "production", "AWS_REGION": REGION, "AWS_DEFAULT_REGION": REGION,
        "DEPLOYMENTS_TABLE_NAME": f"{P}-deployments", "GOVERN_AUDIT_TABLE_NAME": f"{P}-govern-audit"}


PROBE = """
import json, sys
from datetime import timedelta
import boto3
from moto import mock_aws

with mock_aws():
    from cli import gateway_key_cleanup as cli
    from core.config import settings
    from services import gateway_key_ledger as ledger

    ddb = boto3.resource("dynamodb", region_name=sys.argv[1])
    tables = {}
    for name in (settings.DEPLOYMENTS_TABLE_NAME, settings.GOVERN_AUDIT_TABLE_NAME):
        tables[name] = ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a in ("pk", "sk")])
    records, audit = tables.values()
    real = ledger.now
    ledger.now = lambda: real() - timedelta(hours=2)
    ledger.open_row(records, deployment_id="lost", use_case="claims", framework="strands", region=sys.argv[1],
                    secret_name="llm-gateway-foundry-never-issued", gateway={},
                    state_machine_arn=sys.argv[2])
    ledger.now = real
    code = cli.main([])
    row = ledger.read(records, "lost")
    print(json.dumps([code, row["key_state"], row["key_reason"], len(audit.scan()["Items"])]))
"""


def test_the_task_environment_is_all_the_cleanup_needs():
    """A start whose answer was lost, run with nothing but the variables of the task: it asks Step
    Functions about the execution named on the key's row, revokes, and writes the audit record.
    No state machine setting is read."""
    env = {**task_environment(), "PATH": os.environ["PATH"], "HOME": "/nonexistent", "PYTHONPATH": str(BACKEND / "src"),
           "AWS_EC2_METADATA_DISABLED": "true", "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
           "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull}
    machine = f"arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:{P}-deployment"
    ran = subprocess.run([sys.executable, "-c", PROBE, REGION, machine], capture_output=True, text=True, timeout=90,
                         cwd=BACKEND / "src", env=env)
    assert ran.returncode == 0, ran.stderr[-1500:]
    summary, result = ran.stdout.strip().splitlines()[-2:]
    assert json.loads(summary)["keys"] == {"absent": 1}
    assert json.loads(result) == [0, "closed", "pipeline_never_started", 1]


def test_the_schedule_runs_it_in_the_stacks_cluster_with_no_way_in():
    schedule = props("KeyCleanupSchedule")
    assert schedule["ScheduleExpression"] == "rate(15 minutes)" and schedule["State"] == "ENABLED"
    assert schedule["FlexibleTimeWindow"] == {"Mode": "OFF"} and schedule["Name"] == f"{P}-key-cleanup"
    target = schedule["Target"]
    assert target["Arn"] == {"Fn::GetAtt": ["Cluster", "Arn"]}
    assert target["RoleArn"] == {"Fn::GetAtt": ["KeyCleanupScheduleRole", "Arn"]}
    assert target["RetryPolicy"] == {"MaximumEventAgeInSeconds": 600, "MaximumRetryAttempts": 2}
    ecs = target["EcsParameters"]
    assert ecs["TaskDefinitionArn"] == {"Ref": "KeyCleanupTask"} and ecs["LaunchType"] == "FARGATE"
    net = ecs["NetworkConfiguration"]["AwsvpcConfiguration"]
    assert net["Subnets"] == {"Fn::Split": [",", {"Ref": "PublicSubnets"}]} and net["AssignPublicIp"] == "ENABLED"
    assert net["SecurityGroups"] == [{"Fn::GetAtt": ["KeyCleanupSg", "GroupId"]}]
    group = props("KeyCleanupSg")
    assert group["VpcId"] == {"Ref": "VpcId"} and "SecurityGroupIngress" not in group
    assert [(e["IpProtocol"], e["FromPort"], e["ToPort"], e["CidrIp"]) for e in group["SecurityGroupEgress"]] \
        == [("tcp", 443, 443, "0.0.0.0/0")]
    assert {"Key": "Name", "Value": f"{P}-key-cleanup-sg"} in group["Tags"]
    assert not any(r["Type"] == "AWS::EC2::SecurityGroupIngress" and "KeyCleanupSg" in json.dumps(r) for r in R.values())


def test_the_alarms_are_those_of_the_terraform_installation(world):
    a = deploy(world)
    confirm_teardown(world, a)
    _, out = sweep()
    assert out["ok"] is True and out["attention"] == 0
    logs = props("KeyCleanupLogs")
    assert logs["LogGroupName"] == f"/ecs/{P}-key-cleanup" and logs["RetentionInDays"] == 90
    assert container()["LogConfiguration"]["Options"]["awslogs-group"] == {"Ref": "KeyCleanupLogs"}
    patterns = {}
    for name in ("KeyCleanupOkMetric", "KeyCleanupAttentionMetric"):
        metric = props(name)
        (change,) = metric["MetricTransformations"]
        assert metric["LogGroupName"] == {"Ref": "KeyCleanupLogs"} and change["MetricNamespace"] == f"{P}-key-cleanup"
        patterns[change["MetricName"]] = (metric["FilterPattern"], change["MetricValue"])
    assert patterns == {
        "SweepsCompleted": ('{ ($.event = "gateway_key_cleanup") && ($.ok IS TRUE) }', "1"),
        "KeysNeedingAttention": ('{ ($.event = "gateway_key_cleanup") && ($.attention = *) }', "$.attention")}
    escaped = TF.replace('\\"', '"')
    assert all(pattern in escaped for pattern, _ in patterns.values())
    for name, resource, metric, statistic, comparison, threshold, missing in (
            ("KeyCleanupStoppedAlarm", "key_cleanup_stopped", "SweepsCompleted", "Sum", "LessThanThreshold", 1, "breaching"),
            ("KeyCleanupAttentionAlarm", "key_cleanup_attention", "KeysNeedingAttention", "Maximum", "GreaterThanThreshold", 0, "missing")):
        alarm = props(name)
        assert (alarm["MetricName"], alarm["Statistic"], alarm["ComparisonOperator"], alarm["Threshold"],
                alarm["TreatMissingData"]) == (metric, statistic, comparison, threshold, missing)
        assert (alarm["Namespace"], alarm["Period"], alarm["EvaluationPeriods"]) == (f"{P}-key-cleanup", 3600, 1)
        assert alarm["AlarmName"] == f"{P}-{resource.replace('_', '-')}"
