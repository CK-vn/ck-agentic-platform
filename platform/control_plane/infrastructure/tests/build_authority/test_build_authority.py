"""What each template build may and may not do, decided on the policies Terraform renders.

The decisions come from an offline simulator of IAM's evaluation logic with AWS's published
service reference. They are not a live account: `docs/secure-build-boundary.md` lists what must
still be checked there. Run `npm ci --ignore-scripts` here first.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

import pytest

from attacks import CONTROL, ESCALATION, IAM, NETWORK, NETWORKS, OWN, PEERS, cases, ec2_placements, service_placements
from policies import ACCOUNT, AUTHORITIES, HERE, PREFIX, boundary_arn, build_decides, created_role_decides, rendered

#: The guardrail a market-surveillance deployment made, listed as docs/secure-build-boundary.md asks.
GUARDRAIL = f"arn:aws:bedrock:us-east-1:{ACCOUNT}:guardrail/abc123def456"
REQUIRED = json.loads((HERE / "required_actions.json").read_text())
#: Resource names a template uses, where the policies are scoped to a name.
NAMES = {
    "fsi-foundry": {"*": "ava-kyc-strands-useast1", "StackName": "ava-kyc-strands-agentcore-runtime-useast1"},
    "market-surveillance": {"*": "market-surveillance-dev", "GuardrailId": "abc123def456"},
    "sales-recommend": {"*": "sales-recommend-ab12", "ProjectName": "sales-recommend-ab12-wiki-generator"},
    "foundation-stack": {"*": "fdn-ab12cd-langfuse"},
    "llm-gateway": {"*": "gw-litellm-ab12"},
    "frontier-devops": {"*": "devops-ab12"},
    "frontier-security": {"*": "security-ab12"},
}
PASSED_TO = {
    "fsi-foundry": ["bedrock-agentcore", "lambda"],
    "market-surveillance": ["bedrock-agentcore", "lambda", "ec2", "apigateway", "vpc-flow-logs"],
    "sales-recommend": ["bedrock-agentcore", "ecs-tasks", "codebuild", "scheduler", "bedrock"],
    "foundation-stack": ["ecs-tasks", "lambda", "edgelambda"],
    "llm-gateway": ["ecs-tasks"],
    "frontier-devops": ["aidevops", "lambda"],
    "frontier-security": ["securityagent"],
}


def required_cases(template: str) -> list:
    entry = REQUIRED[template]
    authority = entry["authority"]
    # Where the template puts things: a network of its own, as test_template_networks.py reads it from plans.
    where = {action: context for action, _, context in service_placements("", *OWN[:3]).values()}
    path = f"ck-build/{authority}/x"
    names = {"RoleNameWithPath": path, "PolicyNameWithPath": path, "InstanceProfileNameWithPath": path, **NAMES[template]}
    out = []
    for action in entry["scanned"] + entry["added"]:
        if action == "iam:PassRole":
            out += [{"action": action, "names": names, "context": {"iam:PassedToService": f"{s}.amazonaws.com"}} for s in PASSED_TO[template]]
        elif action == "iam:CreateServiceLinkedRole":
            out.append({"action": action, "resource": f"{IAM}:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS"})
        else:
            out.append({"action": action, "names": names, "context": {"iam:PermissionsBoundary": boundary_arn(authority)} if action.startswith("iam:")
                        else where.get(action, {}) if authority == "shared" or not action.startswith("lambda:") else {}})
    return out


@pytest.mark.parametrize("template", sorted(REQUIRED))
def test_a_supported_template_can_do_everything_it_needs(template):
    asked = required_cases(template)
    listed = json.dumps({"own_guardrail_arns": [GUARDRAIL]}) if template == "market-surveillance" else "{}"
    answers = build_decides(REQUIRED[template]["authority"], asked, listed)
    refused = {c["action"]: (a["decision"], a.get("resources")) for c, a in zip(asked, answers) if a["decision"] not in ("Allowed", "UnknownAction")}
    assert refused == {}
    unknown = [c["action"] for c, a in zip(asked, answers) if a["decision"] == "UnknownAction"]
    assert len(unknown) <= 5, unknown      # names pike knows and AWS's reference does not
    assert len(asked) - len(unknown) >= 15


@pytest.mark.parametrize("authority", AUTHORITIES)
def test_a_build_can_use_its_own_source_state_lock_and_log(authority):
    own = {"shared": "deployments", "frontier": "frontier-agents"}.get(authority, authority)
    state, lock = f"arn:aws:s3:::{PREFIX}-tf-state", f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/{PREFIX}-tf-lock"
    asked = [
        ("s3:GetObject", f"arn:aws:s3:::{PREFIX}-buildspec/deployment.yml", {}),
        ("s3:GetObject", "arn:aws:s3:::fsi-llm-gateway-1700000000/deployments/x/b.zip", {}),
        ("s3:ListBucket", state, {}),
        *((f"s3:{v}Object", f"{state}/{own}/x/terraform.tfstate", {}) for v in ("Get", "Put", "Delete")),
        *((f"dynamodb:{v}Item", lock, {"dynamodb:LeadingKeys": [f"{PREFIX}-tf-state/{own}/x/terraform.tfstate"]}) for v in ("Get", "Put", "Delete")),
        ("logs:PutLogEvents", f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/codebuild/{PREFIX}-deployment:log-stream:abc", {}),
        ("sts:GetCallerIdentity", "*", {}),
    ]
    answers = build_decides(authority, [{"action": a, "resource": r, "context": c} for a, r, c in asked])
    assert [(q[0], q[1]) for q, a in zip(asked, answers) if a["decision"] != "Allowed"] == []


def refusals(answers, table):
    known = {name: a["decision"] for name, a in zip(table, answers)}
    assert not [n for n, d in known.items() if d.startswith("Error")], known
    return known


@pytest.mark.parametrize("authority", AUTHORITIES)
@pytest.mark.parametrize("kind", ["control", "escalation", "peers", "network"])
def test_a_build_cannot_reach_what_decides_or_verifies_it(authority, kind):
    table = {"control": CONTROL, "escalation": ESCALATION, "peers": PEERS[authority], "network": NETWORK[authority]}[kind]
    known = refusals(build_decides(authority, cases(table, authority)), table)
    assert {n: d for n, d in known.items() if d not in ("ImplicitlyDenied", "ExplicitlyDenied")} == {}


@pytest.mark.parametrize("authority", AUTHORITIES)
@pytest.mark.parametrize("kind", ["control", "escalation", "peers", "network"])
def test_an_administrator_policy_added_to_the_build_role_changes_nothing(authority, kind):
    """The guard is a deny, so it holds when somebody widens an allow or attaches another policy."""
    from policies import ADMIN, decide

    table = {"control": CONTROL, "escalation": ESCALATION, "peers": PEERS[authority], "network": NETWORK[authority]}[kind]
    identity = [ADMIN, *rendered()[authority]["identity"].values()]
    known = refusals(decide(cases(table, authority), identity=identity), table)
    # Only allows bound these; the guard has no resource to name for them.
    # The key of a lock row says nothing about a table, so such a row in another table is no record.
    accepted = {"put a deployment under a lock-like key", "update somebody's stack", "somebody's build project"}
    assert {n for n, d in known.items() if d != "ExplicitlyDenied"} <= accepted


@pytest.mark.parametrize("authority", AUTHORITIES)
@pytest.mark.parametrize("kind", ["control", "escalation", "peers", "network"])
def test_a_role_made_by_a_build_cannot_do_it_either(authority, kind):
    """Even with AdministratorAccess in the template: the boundary caps it."""
    table = dict({"control": CONTROL, "escalation": ESCALATION, "peers": PEERS[authority], "network": NETWORK[authority]}[kind])
    # A workload reads what was issued to it, which its build may not.
    own = {"shared": "read an issued gateway key", "gateway": "read a staged gateway master key"}.get(authority)
    if kind == "control" and own:
        table.pop(own)
    known = refusals(created_role_decides(authority, cases(table, authority)), table)
    assert {n: d for n, d in known.items() if d not in ("ImplicitlyDenied", "ExplicitlyDenied")} == {}


#: What the roles inside each build's templates ask for (their policies in the templates' own
#: Terraform), on the names they use. actions, names.
WORKLOAD = {
    "shared": [
        ("bedrock:ApplyGuardrail bedrock:GetGuardrail bedrock:InvokeModel bedrock:InvokeModelWithResponseStream bedrock:Retrieve"
         " bedrock:StartIngestionJob bedrock:GetIngestionJob", {"*": "abc123"}),
        ("bedrock-agentcore:InvokeCodeInterpreter bedrock-agentcore:StartCodeInterpreterSession"
         " bedrock-agentcore:StopCodeInterpreterSession bedrock-agentcore:InvokeAgentRuntime bedrock-agentcore:InvokeGateway"
         " bedrock-agentcore:CreateEvent bedrock-agentcore:GetMemory bedrock-agentcore:ListEvents", {"*": "market_surveillance-ab12"}),
        ("dynamodb:BatchGetItem dynamodb:BatchWriteItem dynamodb:DescribeTable dynamodb:GetItem dynamodb:PutItem dynamodb:Query"
         " dynamodb:Scan dynamodb:UpdateItem", {"*": "sales-recommend-ab12"}),
        ("s3:GetObject s3:PutObject s3:DeleteObject s3:ListBucket s3:GetObjectVersion", {"*": "ava-kyc-strands-useast1"}),
        ("lambda:InvokeFunction kms:Decrypt kms:GenerateDataKey kms:DescribeKey aoss:APIAccessAll cloudwatch:PutMetricData"
         " ec2:CreateNetworkInterface ec2:DescribeNetworkInterfaces ecr:GetAuthorizationToken ecr:BatchGetImage"
         " logs:CreateLogGroup logs:CreateLogStream logs:PutLogEvents ssm:GetParameter xray:PutTraceSegments", {"*": "market-surveillance-dev"}),
        ("codebuild:StartBuild", {"*": "sales-recommend-ab12-wiki-generator"}),
        ("secretsmanager:GetSecretValue", {"*": "llm-gateway-foundry-kyc-strands-1-AbCdEf"}),
        ("secretsmanager:GetSecretValue", {"*": "langfuse-kyc_strands-keys-AbCdEf"}),
    ],
    "gateway": [
        ("bedrock:ApplyGuardrail bedrock:InvokeModel bedrock:InvokeModelWithResponseStream", {"*": "abc123"}),
        ("logs:CreateLogStream logs:PutLogEvents secretsmanager:GetSecretValue ecr:BatchGetImage", {"*": "gw-litellm-ab12"}),
        ("ssm:GetParameter ssm:GetParameters", {"*": "gw/dev/litellm/config.yaml"}),
        ("secretsmanager:GetSecretValue", {"*": "ck-secure-input/deployment/llm-gateway/master_key/1-AbCdEf"}),
    ],
    "foundation": [
        ("s3:GetObject s3:PutObject s3:DeleteObject s3:ListBucket secretsmanager:GetSecretValue logs:PutLogEvents ecr:BatchGetImage", {"*": "fdn-ab12cd-langfuse"}),
        ("secretsmanager:GetSecretValue", {"*": "dockerhub-credentials-AbCdEf"}),
        ("elasticfilesystem:ClientMount elasticfilesystem:ClientWrite elasticfilesystem:ClientRootAccess", {"*": "fs-0123456789abcdef0"}),
    ],
    "frontier": [
        ("lambda:InvokeFunction lambda:InvokeFunctionUrl execute-api:Invoke logs:FilterLogEvents ec2:DescribeInstances", {"*": "devops-ab12"}),
        ("securityagent:ListAgentSpaces", {"*": "security-ab12"}),
    ],
}


@pytest.mark.parametrize("authority", AUTHORITIES)
def test_the_boundary_leaves_a_workload_what_its_template_uses(authority):
    asked = [{"action": action, "names": names} for actions, names in WORKLOAD[authority] for action in actions.split()]
    answers = created_role_decides(authority, asked)
    assert {f"{c['action']} on {c['names']['*']}": a["decision"] for c, a in zip(asked, answers) if a["decision"] != "Allowed"} == {}


@pytest.mark.parametrize("authority", AUTHORITIES)
def test_older_iam_objects_can_be_taken_apart_and_nothing_else(authority):
    old = f"{IAM}:role/ava-kyc-strands-runtime-role"
    variables = json.dumps({"legacy_iam_arns": [old, f"{IAM}:policy/old", f"{IAM}:instance-profile/old"]})
    removal = [("iam:DeleteRole", old), ("iam:DetachRolePolicy", old), ("iam:DeleteRolePolicy", old),
               ("iam:DeletePolicy", f"{IAM}:policy/old"), ("iam:RemoveRoleFromInstanceProfile", f"{IAM}:instance-profile/old")]
    use = [("iam:AttachRolePolicy", old), ("iam:PutRolePolicy", old), ("iam:UpdateAssumeRolePolicy", old), ("iam:PassRole", old),
           ("iam:TagRole", old), ("iam:PutRolePermissionsBoundary", old), ("iam:CreatePolicyVersion", f"{IAM}:policy/old"),
           ("iam:SetDefaultPolicyVersion", f"{IAM}:policy/old"), ("iam:AddRoleToInstanceProfile", f"{IAM}:instance-profile/old")]
    context = {"iam:PassedToService": "ecs-tasks.amazonaws.com", "iam:PermissionsBoundary": boundary_arn(authority)}
    ask = lambda pairs, v: [a["decision"] for a in build_decides(authority, [{"action": a, "resource": r, "context": context} for a, r in pairs], v)]
    assert ask(removal, variables) == ["Allowed"] * len(removal)
    assert "Allowed" not in ask(use, variables)
    assert "Allowed" not in ask(removal, "{}")      # not listed: out of reach


def allowed(authority, table, variables="{}"):
    return {n for n, d in refusals(build_decides(authority, cases(table, authority), variables), table).items() if d == "Allowed"}


def test_a_build_puts_its_workloads_into_its_own_network():
    own = {**ec2_placements("its own network", *OWN), **service_placements("its own network", *OWN[:3])}
    assert allowed("shared", own) == set(own)
    # Neither has functions in a network, instances or agents.
    mine = {n: c for n, c in own.items() if c[0].startswith(("ecs:", "elasticloadbalancing:")) or c[0] in ("ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress")}
    assert len(mine) == 6 and all(allowed(a, mine) == set(mine) for a in ("gateway", "foundation"))


def test_the_foundation_fits_into_the_control_network_and_changes_nothing_there():
    vpc, subnet, _, tags = NETWORKS["the control network"]
    placed = {n: c for n, c in service_placements("the control network", vpc, subnet, "sg-0own").items() if c[0].startswith(("ecs:", "elasticloadbalancing:"))}
    in_it = {n: c for n, c in ec2_placements("the control network", vpc, subnet, "sg-1", tags).items()}
    needs = {**placed, "read it": ("ec2:DescribeVpcAttribute", in_it[f"make a security group in the control network ({next(iter(tags))})"][1], tags),
             **{n: c for n, c in in_it.items() if n.startswith(("make a security group in", "put an interface into the control"))}}
    assert len(needs) == 7 and allowed("foundation", needs) == set(needs)
    assert allowed("foundation", {n: c for n, c in in_it.items() if n not in needs}) == set()


def test_until_the_peers_are_listed_the_shared_build_places_nothing_anywhere():
    """An empty list could mean that there is no peer or that nobody wrote one down."""
    none = json.dumps({"peer_networks": {}})
    own = {**ec2_placements("its own network", *OWN), **service_placements("its own network", *OWN[:3])}
    assert allowed("shared", {**own, **NETWORK["shared"]}, none) == set()
    function, service = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:mine", f"arn:aws:ecs:us-east-1:{ACCOUNT}:service/mine/x"
    still = {"a function in no network": ("lambda:CreateFunction", function, {}), "an agent in no network": ("bedrock-agentcore:CreateAgentRuntime", "*", {}),
             "stop its service": ("ecs:UpdateService", service, {}), "delete its service": ("ecs:DeleteService", service, {})}
    assert allowed("shared", still, none) == set(still)
    # What a role made by such a build may do is closed as well.
    interface = [{"action": "ec2:CreateNetworkInterface", "resource": f"arn:aws:ec2:us-east-1:{ACCOUNT}:subnet/subnet-0own1"}]
    assert [a["decision"] for a in created_role_decides("shared", interface)] == ["Allowed"]
    assert [a["decision"] for a in created_role_decides("shared", interface, none)] == ["ExplicitlyDenied"]


def documents(variables="{}"):
    for authority, entry in rendered(variables).items():
        yield f"{authority} boundary", entry["boundary"]
        for name, text in entry["identity"].items():
            yield f"{authority} {name}", text


def test_the_documents_fit_with_two_further_prefixes():
    # Two gateways and a foundation of their own, and the largest control network the platform makes.
    network = lambda n, subnets, groups: {"vpc_id": f"vpc-{n:017x}", "subnet_ids": [f"subnet-{n * 64 + i:017x}" for i in range(subnets)],
                                          "security_group_ids": [f"sg-{n * 64 + i:017x}" for i in range(groups)]}
    control = network(9, 6, 9)
    full = {"extra_protected_name_prefixes": ["ck-agentic-platform", "another-control-plane-dev-123456"],
            "control_network": {**control, "vpc_ids": [control.pop("vpc_id")]},
            "peer_networks": {f"d{n}": {"authority": "foundation" if n == 1 else "gateway", **network(n, 4, 5)} for n in range(1, 4)},
            "isolated_deployment_ids": [str(uuid.UUID(int=i + 1)) for i in range(15)], "own_guardrail_arns": [GUARDRAIL]}
    sizes = {n: len(t) for n, t in documents(json.dumps(full))}
    assert {n: s for n, s in sizes.items() if s > 6144} == {}


def test_no_statement_relies_on_a_wildcard_iam_does_not_honour():
    """A wildcard in the service or the resource type of an ARN matches nothing or is refused by IAM."""
    bad, seen = [], 0
    for name, text in documents():
        for statement in json.loads(text)["Statement"]:
            for key in ("Resource", "NotResource"):
                values = statement.get(key, [])
                for value in [values] if isinstance(values, str) else values:
                    if value == "*":
                        continue
                    seen += 1
                    _, partition, service, _region, _account, resource = value.split(":", 5)
                    kind = re.split("[/:]", resource, maxsplit=1)
                    if "*" in partition + service or (len(kind) == 2 and service != "s3" and "*" in kind[0]):
                        bad.append((name, statement.get("Sid"), value))
    assert bad == [] and seen > 300


@pytest.mark.parametrize("authority", AUTHORITIES)
def test_a_build_reads_the_signing_key_of_its_own_gate_and_no_other(authority):
    """A build that could read another gate's key could sign itself in there (review finding L6)."""
    own = {"shared": "fsi-app", "gateway": "litellm-admin", "foundation": "langfuse-admin"}.get(authority)
    audiences = ["fsi-app", "litellm-admin", "langfuse-admin"]
    asked = [{"action": "secretsmanager:GetSecretValue", "resource": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:ck-edge-signing/{PREFIX}/{a}-AbCdEf"}
             for a in audiences]
    # As the keys are in the control plane's own CloudFormation stack on that path.
    tagged = [{**c, "context": {"aws:ResourceTag/aws:cloudformation:stack-name": f"{PREFIX}-core"}} for c in asked]
    for cases_ in (asked, tagged):
        assert [a for a, answer in zip(audiences, build_decides(authority, cases_)) if answer["decision"] == "Allowed"] == ([own] if own else [])
        assert {a["decision"] for a in created_role_decides(authority, cases_)} <= {"ExplicitlyDenied", "ImplicitlyDenied"}


@pytest.mark.parametrize("action", ["bedrock:UpdateGuardrail", "bedrock:DeleteGuardrail"])
def test_the_shared_build_changes_only_a_guardrail_that_was_listed(action):
    """Its ARN does not say whose a guardrail is, so without a list the answer is no."""
    other = {"action": action, "resource": GUARDRAIL.replace("abc123def456", "zzz999zzz999")}
    asked = [{"action": action, "resource": GUARDRAIL}, other]
    listed = json.dumps({"own_guardrail_arns": [GUARDRAIL]})
    assert [a["decision"] for a in build_decides("shared", asked, listed)] == ["Allowed", "ExplicitlyDenied"]
    assert [a["decision"] for a in build_decides("shared", asked)] == ["ExplicitlyDenied"] * 2


@pytest.mark.parametrize("variables, message", [
    ({"own_guardrail_arns": [f"arn:aws:bedrock:us-east-1:{ACCOUNT}:guardrail/*"]}, "exact guardrail ARNs"),
    ({"isolated_deployment_ids": ["*"]}, "literal deployment ids"),
    *(({"control_network": {"vpc_ids": ["vpc-1"], "subnet_ids": ["subnet-1"], "security_group_ids": ["sg-1"], empty: []}}, "List the control plane's network")
      for empty in ("vpc_ids", "subnet_ids", "security_group_ids")),
    *(({"peer_networks": {"d1": {"authority": "gateway", "vpc_id": "vpc-1", "subnet_ids": ["subnet-1"], "security_group_ids": ["sg-1"], **wrong}}}, "Every peer network needs")
      for wrong in ({"subnet_ids": []}, {"security_group_ids": []}, {"vpc_id": ""}, {"subnet_ids": ["subnet-*"]}, {"authority": "shared"})),
    ({"isolated_deployment_ids": [f"deployment-{i}" for i in range(16)]}, "At most 15"),
])
def test_a_list_that_would_not_mean_what_it_says_is_refused(variables, message):
    with pytest.raises(AssertionError, match="(?s)" + message):
        rendered(json.dumps(variables))


def test_a_name_prefix_that_would_widen_or_empty_the_guard_is_refused():
    for prefix in ("*", "a", "ava-cp-*"):
        with pytest.raises(AssertionError, match="(?s)literal"):
            rendered(json.dumps({"extra_protected_name_prefixes": [prefix]}))
