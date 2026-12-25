"""The scheduled cleanup's own role against the calls it really makes, in both installations:
modules/ecs/key_cleanup.tf and the KeyCleanupRole of aws-backend/service.json.

The statements are read from those files and evaluated by a small model of IAM. That finds
a call nobody granted and a grant nobody meant; it is not proof of what live IAM does.
"""

from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from secure_alt_deploy_world import ACCOUNT, REGION
from secure_gateway_key_world import (confirm_teardown, deploy, deploy_world, key_row, keys, sm, sweep, world)  # noqa: F401

from services import gateway_key_ledger as ledger

BACKEND = Path(__file__).resolve().parents[1]
TF = (BACKEND.parent / "infrastructure" / "modules" / "ecs" / "key_cleanup.tf").read_text()
P = "ck-agentic-platform"  # the name prefix of the CloudFormation installation, used for both
TABLE = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{P}-deployments"
SECRET = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:"
KNOWN = {"var.name_prefix": P, "var.deployments_table_arn": TABLE, "local.key_cleanup_name": f"{P}-key-cleanup",
         "local.key_cleanup_partition": "aws", "local.key_cleanup_scope": f"{REGION}:{ACCOUNT}",
         "local.key_cleanup_secrets": SECRET[:-1], "aws_ecs_cluster.main.arn": "CLUSTER", "aws_iam_role.key_cleanup.arn": "TASK_ROLE",
         "aws_iam_role.ecs_task_execution.arn": "EXECUTION_ROLE", "data.aws_caller_identity.current.account_id": ACCOUNT}
_TOKEN = re.compile(r'\s+|#[^\n]*|"((?:[^"\\]|\\.)*)"|([\w.:-]+)|([\[\]{}()=,])')


def hcl(text):
    """The value at the start of `text`: strings, lists, objects, concat() and the names in KNOWN."""
    tokens = [(m[1], m[2], m[3]) for m in _TOKEN.finditer(text) if m.lastindex]
    at = 0

    def take():
        nonlocal at
        at += 1
        return tokens[at - 1]

    def value():
        string, word, mark = take()
        if string is not None:
            return re.sub(r"\$\{([^}]+)\}", lambda m: KNOWN[m[1]], string)
        if word == "concat":
            return sum(items(")"), []) if take()[2] == "(" else None
        if word:
            return KNOWN[word]
        return items("]") if mark == "[" else fields()

    def items(end):
        out = []
        while tokens[at][2] != end:
            out.append(value())
            if tokens[at][2] == ",":
                take()
        take()
        return out

    def fields():
        out = {}
        while tokens[at][2] != "}":
            string, word, _ = take()
            assert take()[2] == "="
            out[string or word] = value()
            if tokens[at][2] == ",":
                take()
        take()
        return out

    return value()


KNOWN["local.key_cleanup_attributes"] = hcl(TF.split("key_cleanup_attributes = ")[1])


def statements(role_policy):
    return hcl(TF.split(f'resource "aws_iam_role_policy" "{role_policy}" {{')[1].split("Statement = ")[1])


SERVICE = json.loads((BACKEND.parent / "infrastructure" / "aws-backend" / "service.json").read_text())
_PSEUDO = {"AWS::Partition": "aws", "AWS::Region": REGION, "AWS::AccountId": ACCOUNT}
# The combined secret-policy checks include the optional pilot grant with a configured, exact ARN.
_REFS = {**_PSEUDO, "CodingGitHubSecretArn": SECRET + "coding-pilot-github-AbCdEf"}
_ARNS = {"Cluster": "CLUSTER", "KeyCleanupRole": "TASK_ROLE", "ExecutionRole": "EXECUTION_ROLE"}


def resolved(value):
    """A value of the CloudFormation template as this account would see it."""
    if isinstance(value, list):
        return [resolved(v) for v in value]
    if not isinstance(value, dict):
        return value
    if set(value) == {"Fn::Sub"}:
        return re.sub(r"\$\{([^}]+)\}", lambda m: _PSEUDO[m[1]], value["Fn::Sub"])
    if set(value) == {"Ref"}:
        return _REFS[value["Ref"]]
    if set(value) == {"Fn::GetAtt"}:
        return _ARNS[value["Fn::GetAtt"][0]]
    assert not any(k.startswith("Fn::") for k in value), value
    return {k: resolved(v) for k, v in value.items()}


def cfn_statements(role):
    (policy,) = SERVICE["Resources"][role]["Properties"]["Policies"]
    return resolved(policy["PolicyDocument"]["Statement"])


@pytest.fixture(params=["terraform", "cloudformation"])
def role(request):
    return statements("key_cleanup") if request.param == "terraform" else cfn_statements("KeyCleanupRole")


@pytest.fixture(params=["terraform", "cloudformation"])
def schedule_role(request):
    return statements("key_cleanup_schedule") if request.param == "terraform" else cfn_statements("KeyCleanupScheduleRole")


def as_list(value):
    return value if isinstance(value, list) else [value]


def allowed(action, resource, context=None, policy=None):
    """`context`: condition key -> list of values. A key that is not there is absent from the request."""
    context = context or {}

    def holds(operator, key, wanted):
        present, wanted = context.get(key), as_list(wanted)
        if operator == "Null":
            return (present is None) == (wanted == ["true"])
        like = fnmatch.fnmatchcase if "Like" in operator else str.__eq__
        if operator.startswith("ForAllValues:"):
            return all(any(like(v, w) for w in wanted) for v in present or [])
        if present is None:
            return operator.endswith("IfExists")
        return any(like(present[0], w) for w in wanted)

    return any(action in as_list(s["Action"]) and any(fnmatch.fnmatchcase(resource, r) for r in as_list(s["Resource"]))
               and all(holds(op, k, v) for op, keys_ in s.get("Condition", {}).items() for k, v in keys_.items())
               for s in policy or statements("key_cleanup"))


def names_in(request):
    """Every top-level attribute a DynamoDB write names."""
    text = " ".join(request.get(k, "") for k in ("UpdateExpression", "ConditionExpression"))
    words = set(re.findall(r"(?<![:\w])[A-Za-z_]\w*", text))
    return sorted(set(request["Key"]) | words - {"SET", "REMOVE", "AND", "OR", "list_append", "if_not_exists",
                                                 "attribute_exists", "attribute_not_exists"})


def requests(ops, secrets):
    """(action, resource, context) of each recorded AWS call. `secrets`: how each one looked before."""
    for service, operation, body in ops:
        body = json.loads(ast.literal_eval(body) if body.startswith("b'") else body)
        if service == "secretsmanager":
            asked = body["SecretId"]
            arn, tags = secrets.get(asked) or (asked if asked.startswith("arn:") else SECRET + asked, [])
            yield f"secretsmanager:{operation}", arn, {f"aws:ResourceTag/{t['Key']}": [t["Value"]] for t in tags}
        elif operation == "TransactWriteItems":
            for item in body["TransactItems"]:
                ((kind, inner),) = item.items()
                yield f"dynamodb:{kind}Item", TABLE, write_context(inner)
        else:
            yield f"{service}:{operation}", TABLE, write_context(body) if operation == "UpdateItem" else {}


def write_context(request):
    out = {"dynamodb:LeadingKeys": [request["Key"]["pk"]["S"]], "dynamodb:Attributes": names_in(request)}
    return {**out, "dynamodb:ReturnValues": [request["ReturnValues"]]} if "ReturnValues" in request else out


def test_every_call_of_a_sweep_is_granted(world, role):
    """A failed attempt, a revocation, a key found by its alias, and a record from before key rows."""
    failing, lost, old = deploy(world, "team-a"), deploy(world, "team-b", framework="strands"), deploy(world, "team-c")
    for a in (failing, lost, old):
        confirm_teardown(world, a)
    world.deployments.delete_item(Key={"pk": f"DEPLOY#{old}", "sk": "GWKEY"})
    sm().delete_secret(SecretId=key_row(world, lost)["key_secret_name"], ForceDeleteWithoutRecovery=True)
    secrets = {n: (s["ARN"], s.get("Tags", [])) for s in sm().list_secrets()["SecretList"] for n in (s["Name"], s["ARN"])}
    world.lite.fault("/key/delete", 500)
    world.ops.clear()
    sweep()
    world.clock.advance(hours=2)
    sweep()
    assert keys() == {} and world.lite.keys == {}
    made = list(requests(world.ops, secrets))
    assert {a for a, _, _ in made} == {
        "dynamodb:Scan", "dynamodb:GetItem", "dynamodb:UpdateItem", "secretsmanager:DescribeSecret",
        "secretsmanager:GetSecretValue", "secretsmanager:DeleteSecret"}
    # The test gateway's master key has a name of its own; the real names are in the tests below.
    assert [r for r in made if not allowed(*r, policy=role) and ":ck-gw-master-" not in r[1]] == []


def test_the_role_may_write_exactly_the_names_a_key_row_has():
    names = KNOWN["local.key_cleanup_attributes"]
    assert set(names) == ledger.ATTRIBUTES and len(names) == len(set(names))


ROW = {"dynamodb:LeadingKeys": ["DEPLOY#a"], "dynamodb:Attributes": ["pk", "sk", "key_state"]}
MASTER_KEY = SECRET + "ck-secure-input/deployment/llm-gateway/master_key/1b2c-AbCdEf"
MASTER_TAGS = {"aws:ResourceTag/ck-secure:managed-by": ["control-plane"],
               "aws:ResourceTag/ck-secure:kind": ["deployment/llm-gateway/master_key"]}
OWN = {"aws:ResourceTag/managed_by": ["ava-llm-gateway-provisioning"]}
KEY = SECRET + "llm-gateway-foundry-claims-strands-0123-AbCdEf"
GATEWAY = SECRET + "ava-litellm-1a2b-secrets-AbCdEf"
EXECUTION = f"arn:aws:states:{REGION}:{ACCOUNT}:execution:{P}-deployment:deploy-1"


@pytest.mark.parametrize("request_", [
    ("dynamodb:UpdateItem", TABLE, ROW), ("dynamodb:UpdateItem", TABLE, {**ROW, "dynamodb:ReturnValues": ["UPDATED_NEW"]}),
    ("secretsmanager:GetSecretValue", MASTER_KEY, MASTER_TAGS), ("secretsmanager:DeleteSecret", KEY, OWN),
    ("secretsmanager:DescribeSecret", KEY, {}), ("states:DescribeExecution", EXECUTION, {}),
    ("secretsmanager:GetSecretValue", GATEWAY, {"aws:ResourceTag/Module": ["llm-gateway"]}),
    ("dynamodb:PutItem", TABLE.replace("deployments", "govern-audit"), {}),
], ids=lambda r: r[0])
def test_what_the_role_is_for(request_, role):
    assert allowed(*request_, policy=role)


@pytest.mark.parametrize("request_", [
    # The deployment record: its state, its inputs, replacing it, removing it, or reading it back whole.
    *[("dynamodb:UpdateItem", TABLE, {**ROW, "dynamodb:Attributes": ["pk", "sk", name]})
      for name in ("status", "parameters", "outputs", "destroy_confirmed_at", "execution_arn", "template_id", "approval_id")],
    ("dynamodb:UpdateItem", TABLE, {**ROW, "dynamodb:ReturnValues": ["ALL_OLD"]}),
    ("dynamodb:UpdateItem", TABLE, {**ROW, "dynamodb:LeadingKeys": ["STATE#a"]}),
    ("dynamodb:UpdateItem", TABLE, {"dynamodb:Attributes": ["key_state"]}), ("dynamodb:UpdateItem", TABLE, {"dynamodb:LeadingKeys": ["DEPLOY#a"]}),
    ("dynamodb:PutItem", TABLE, ROW), ("dynamodb:DeleteItem", TABLE, ROW), ("dynamodb:Scan", TABLE.replace("deployments", "approval-requests"), {}),
    # Other secrets, other people's keys, and values under a name that is right with tags that are not.
    ("secretsmanager:GetSecretValue", KEY, {}), ("secretsmanager:DeleteSecret", KEY, {"aws:ResourceTag/managed_by": ["someone"]}),
    ("secretsmanager:GetSecretValue", MASTER_KEY, {**MASTER_TAGS, "aws:ResourceTag/ck-secure:managed-by": ["x"]}),
    ("secretsmanager:DeleteSecret", MASTER_KEY, MASTER_TAGS), ("secretsmanager:DeleteSecret", GATEWAY, {"aws:ResourceTag/Module": ["llm-gateway"]}),
    ("secretsmanager:GetSecretValue", SECRET + "ck-secure-input/identity/oidc/1b2c-AbCdEf", MASTER_TAGS),
    ("secretsmanager:GetSecretValue", SECRET + "prod-database-AbCdEf", OWN), ("secretsmanager:CreateSecret", KEY, OWN),
    ("secretsmanager:PutSecretValue", KEY, OWN), ("secretsmanager:TagResource", KEY, OWN),
    ("states:StartExecution", EXECUTION, {}), ("states:DescribeExecution", EXECUTION.replace(f"{P}-deployment", f"{P}-other"), {}),
], ids=lambda r: f"{r[0]}-{r[1].rsplit(':', 1)[1][:24]}")
def test_what_the_role_is_not_for(request_, role):
    assert not allowed(*request_, policy=role)


def test_both_installations_grant_exactly_the_same():
    for tf, cfn in (("key_cleanup", "KeyCleanupRole"), ("key_cleanup_schedule", "KeyCleanupScheduleRole")):
        assert cfn_statements(cfn) == statements(tf), cfn


def test_the_schedule_may_start_this_one_task_and_nothing_else(schedule_role):
    policy = schedule_role
    task = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task-definition/{P}-key-cleanup:7"
    run = [{**s, "Condition": {}} if "ArnEquals" in s["Condition"] else s for s in policy]
    assert policy[0]["Condition"] == {"ArnEquals": {"ecs:cluster": "CLUSTER"}}
    assert allowed("ecs:RunTask", task, {}, run) and not allowed("ecs:RunTask", task.replace(f"{P}-key-cleanup", P), {}, run)
    passed = {"iam:PassedToService": ["ecs-tasks.amazonaws.com"]}
    assert allowed("iam:PassRole", "TASK_ROLE", passed, policy) and not allowed("iam:PassRole", "BACKEND_ROLE", passed, policy)
    assert not allowed("iam:PassRole", "TASK_ROLE", {"iam:PassedToService": ["lambda.amazonaws.com"]}, policy)
    assert {a for s in policy for a in as_list(s["Action"])} == {"ecs:RunTask", "iam:PassRole"}


def test_the_task_starts_with_only_the_environment_it_is_given():
    """The command and variables in the file, run for real up to the first AWS call, which has no credentials."""
    task = TF.split('resource "aws_ecs_task_definition" "key_cleanup"')[1].split("logConfiguration")[0]
    command = re.search(r"command\s+= (\[.*\])", task)[1]
    names = re.findall(r'name\s*= "([A-Z_]+)"', task)
    assert json.loads(command) == ["python", "-m", "cli.gateway_key_cleanup"]
    assert set(names) == {"ENVIRONMENT", "AWS_REGION", "AWS_DEFAULT_REGION", "DEPLOYMENTS_TABLE_NAME", "GOVERN_AUDIT_TABLE_NAME"}
    env = {n: {"ENVIRONMENT": "prod"}.get(n, REGION if "REGION" in n else "t") for n in names}
    ran = subprocess.run([sys.executable, *json.loads(command)[1:]], capture_output=True, text=True, timeout=60, cwd=BACKEND / "src",
                         env={**env, "PATH": os.environ["PATH"], "HOME": "/nonexistent", "AWS_EC2_METADATA_DISABLED": "true"})
    assert ran.returncode == 1
    assert json.loads(ran.stdout) == {"event": "gateway_key_cleanup", "ok": False, "error": "NoCredentialsError"}, ran.stderr[-800:]


def test_the_alarms_read_what_the_command_prints(world):
    a = deploy(world)
    confirm_teardown(world, a)
    _, out = sweep()
    assert out["event"] == "gateway_key_cleanup" and out["ok"] is True and out["attention"] == 0
    assert '($.event = \\"gateway_key_cleanup\\") && ($.ok IS TRUE)' in TF and '($.attention = *)' in TF
    stopped = TF.split('"key_cleanup_stopped"')[1]
    assert 'treat_missing_data  = "breaching"' in stopped.split("resource ")[0]
