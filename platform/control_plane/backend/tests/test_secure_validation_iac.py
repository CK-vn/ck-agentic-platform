"""Secure T09 infrastructure: the generated queue, worker, schedule and their least-privilege grants.

Reads the checked-in templates (generate.py output). Regenerate with
`uv run --with python-hcl2 python infrastructure/aws-backend/generate.py --site-url <origin>`; cfn-lint must stay clean.
Nothing here is applied or deployed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

CP = Path(__file__).resolve().parents[2]
AWS_BACKEND = CP / "infrastructure" / "aws-backend"
pytestmark = pytest.mark.skipif(not AWS_BACKEND.is_dir(), reason="infrastructure/ is not mounted in this environment")


def load(name):
    return json.loads((AWS_BACKEND / name).read_text())


@pytest.fixture(scope="module")
def svc():
    return load("service.json")


def res(svc, name):
    return svc["Resources"][name]["Properties"]


def policies(svc, role="SecureWorkerRole"):
    out = {}
    for p in res(svc, role)["Policies"]:
        if "Fn::If" in p:
            p = {**p["Fn::If"][1], "_condition": p["Fn::If"][0]}
        out[p["PolicyName"]] = p
    return out


def stmts(policy):
    return policy["PolicyDocument"]["Statement"]


# ---------------------------------------------------------------------------------------- store


def test_the_operations_table_keeps_its_contract_and_gains_a_ttl_attribute():
    t = [r for r in load("core.json")["Resources"].values() if r["Type"] == "AWS::DynamoDB::Table" and r["Properties"]["TableName"].endswith("secure-operations")]
    (res_,) = t
    p = res_["Properties"]
    assert [k["AttributeName"] for k in p["KeySchema"]] == ["pk", "sk"]
    assert p["SSESpecification"] == {"SSEEnabled": True} and p["PointInTimeRecoverySpecification"] == {"PointInTimeRecoveryEnabled": True}
    assert res_["DeletionPolicy"] == res_["UpdateReplacePolicy"] == "Retain"
    assert p["TimeToLiveSpecification"] == {"AttributeName": "ttl", "Enabled": True}
    other = [r for r in load("core.json")["Resources"].values() if r["Type"] == "AWS::DynamoDB::Table" and r["Properties"]["TableName"].endswith("secure-integrations")][0]
    assert "TimeToLiveSpecification" not in other["Properties"]  # the registry store is untouched


# ---------------------------------------------------------------------------------------- queues


def test_queue_and_dlq_settings_match_the_job_state_machine(svc):
    q, dlq = res(svc, "SecureJobsQueue"), res(svc, "SecureJobsDlq")
    assert q["VisibilityTimeout"] == 1800 and q["VisibilityTimeout"] >= 6 * res(svc, "SecureWorker")["Timeout"]  # a redelivery cannot overlap a live lease
    assert q["RedrivePolicy"] == {"deadLetterTargetArn": {"Fn::GetAtt": ["SecureJobsDlq", "Arn"]}, "maxReceiveCount": 3}
    assert q["SqsManagedSseEnabled"] is True and dlq["SqsManagedSseEnabled"] is True
    assert dlq["MessageRetentionPeriod"] == 1209600 and dlq["VisibilityTimeout"] >= res(svc, "SecureWorker")["Timeout"]
    assert svc["Resources"]["SecureJobsDlq"]["DeletionPolicy"] == "Retain"
    for name in ("SecureJobsQueuePolicy", "SecureJobsDlqPolicy"):
        (deny,) = stmts({"PolicyDocument": res(svc, name)["PolicyDocument"]})
        assert deny["Effect"] == "Deny" and deny["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}


def test_the_api_can_only_enqueue(svc):
    pol = {p["PolicyName"]: p for p in res(svc, "TaskRole")["Policies"] if "PolicyName" in p}["SecureJobsEnqueue"]
    (s,) = stmts(pol)
    assert s["Action"] == ["sqs:SendMessage"] and s["Resource"] == {"Fn::GetAtt": ["SecureJobsQueue", "Arn"]}
    env = {e["Name"]: e["Value"] for e in res(svc, "Task")["ContainerDefinitions"][0]["Environment"]}
    assert env["SECURE_JOBS_QUEUE_URL"] == {"Ref": "SecureJobsQueue"} and env["SECURE_JOBS_BUCKET"] == {"Ref": "ArtifactsBucket"}
    assert env["SECURE_JOBS_WORKER_ENABLED"] == {"Fn::If": ["HasSecureWorker", "true", "false"]}  # no worker, no admission


# ---------------------------------------------------------------------------------------- worker


def test_the_worker_exists_only_when_an_image_is_supplied_and_matches_the_design(svc):
    assert svc["Parameters"]["SecureWorkerImageUri"]["Default"] == ""
    assert svc["Conditions"]["HasSecureWorker"] == {"Fn::Not": [{"Fn::Equals": [{"Ref": "SecureWorkerImageUri"}, ""]}]}
    for name in ("SecureWorker", "SecureWorkerRole", "SecureWorkerLogs", "SecureWorkerJobsMapping", "SecureWorkerDlqMapping", "SecureWorkerSchedule", "SecureWorkerSchedulePermission"):
        assert svc["Resources"][name]["Condition"] == "HasSecureWorker", name
    fn = res(svc, "SecureWorker")
    assert fn["PackageType"] == "Image" and fn["ImageConfig"] == {"Command": ["secure.worker.handler"]}
    assert (fn["Timeout"], fn["ReservedConcurrentExecutions"], fn["Architectures"]) == (300, 2, ["x86_64"])
    assert "VpcConfig" not in fn  # public authenticated endpoints: no VPC dependency
    assert svc["Resources"]["SecureWorker"]["DependsOn"] == "SecureWorkerLogs"
    from importlib import import_module
    import sys

    sys.path.insert(0, str(CP / "backend" / "src"))
    assert callable(getattr(import_module("secure.worker"), "handler"))


def test_each_queue_is_a_batch_of_one_that_reports_item_failures(svc):
    sources = {}
    for name in ("SecureWorkerJobsMapping", "SecureWorkerDlqMapping"):
        m = res(svc, name)
        assert m["BatchSize"] == 1 and m["FunctionResponseTypes"] == ["ReportBatchItemFailures"] and m["ScalingConfig"] == {"MaximumConcurrency": 2}
        sources[name] = m["EventSourceArn"]["Fn::GetAtt"][0]
    assert sources == {"SecureWorkerJobsMapping": "SecureJobsQueue", "SecureWorkerDlqMapping": "SecureJobsDlq"}


def test_the_schedule_is_five_minutes_with_a_fixed_input_and_a_source_scoped_permission(svc):
    rule = res(svc, "SecureWorkerSchedule")
    assert rule["ScheduleExpression"] == "rate(5 minutes)" and rule["State"] == "ENABLED"
    (target,) = rule["Targets"]
    assert json.loads(target["Input"]) == {"source": "aws.events", "detail-type": "Scheduled Event"}
    perm = res(svc, "SecureWorkerSchedulePermission")
    assert perm["Principal"] == "events.amazonaws.com" and perm["SourceArn"] == {"Fn::GetAtt": ["SecureWorkerSchedule", "Arn"]}


def test_worker_environment_carries_names_and_flags_never_credentials(svc):
    env = res(svc, "SecureWorker")["Environment"]["Variables"]
    assert env["SECURE_JOBS_WORKER_ENABLED"] == "true" and env["USE_DEV_AUTH"] == "false"
    assert {"SECURE_OPERATIONS_TABLE_NAME", "SECURE_INTEGRATIONS_TABLE_NAME", "GOVERN_AUDIT_TABLE_NAME", "GUARDRAILS_TABLE_NAME"} <= set(env)
    assert not [k for k in env if any(w in k.upper() for w in ("KEY", "SECRET", "PASSWORD", "TOKEN"))]
    assert "AWS_REGION" not in env  # reserved by Lambda


# ---------------------------------------------------------------------------------------- least privilege


def test_worker_grants_are_exact_per_source_table_bucket_prefix_and_queue(svc):
    pol = policies(svc)
    assert set(pol) == {"SecureJobsQueues", "SecureJobsOperationsStore", "SecureJobsRegistryRead", "SecureJobsAudit", "SecureJobsPayloads",
                        "SecureJobsGuardrailRuntime", "SecureTempDraftCleanup", "SecureJobsLangfuseScores", "SecureWorkerLogs"}
    (q_read, q_send) = stmts(pol["SecureJobsQueues"])
    assert sorted(q_read["Action"]) == ["sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ReceiveMessage"]
    assert q_read["Resource"] == [{"Fn::GetAtt": ["SecureJobsQueue", "Arn"]}, {"Fn::GetAtt": ["SecureJobsDlq", "Arn"]}]
    assert q_send["Action"] == ["sqs:SendMessage"] and q_send["Resource"] == {"Fn::GetAtt": ["SecureJobsQueue", "Arn"]}  # re-send only to the jobs queue
    tables = {n: stmts(pol[n])[0] for n in ("SecureJobsOperationsStore", "SecureJobsRegistryRead", "SecureJobsAudit")}
    assert sorted(tables["SecureJobsOperationsStore"]["Action"]) == ["dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem"]
    assert sorted(tables["SecureJobsRegistryRead"]["Action"]) == ["dynamodb:GetItem", "dynamodb:Query"]  # the registry is read, never written
    assert tables["SecureJobsAudit"]["Action"] == ["dynamodb:PutItem"]
    for name, suffix in (("SecureJobsOperationsStore", "secure-operations"), ("SecureJobsRegistryRead", "secure-integrations"), ("SecureJobsAudit", "govern-audit")):
        assert tables[name]["Resource"]["Fn::Sub"].endswith(f":table/ck-agentic-platform-{suffix}")
    (payload,) = stmts(pol["SecureJobsPayloads"])
    assert payload["Action"] == ["s3:GetObject"] and payload["Resource"]["Fn::Sub"].endswith("${ArtifactsBucket}/secure-jobs/datasets/*")


def test_bedrock_grants_are_bounded_to_the_governed_regions_and_the_cleanup_is_the_only_delete(svc):
    pol = policies(svc)
    (apply_,) = stmts(pol["SecureJobsGuardrailRuntime"])
    assert apply_["Action"] == ["bedrock:ApplyGuardrail"] and apply_["Condition"] == {"StringEquals": {"aws:RequestedRegion": {"Ref": "SecureGovernedRegions"}}}
    assert apply_["Resource"]["Fn::Sub"].endswith(":guardrail/*") and ":${AWS::AccountId}:" in apply_["Resource"]["Fn::Sub"]
    actions = {a: s for s in stmts(pol["SecureTempDraftCleanup"]) for a in s["Action"]}
    assert set(actions) == {"dynamodb:Scan", "dynamodb:GetItem", "dynamodb:PutItem", "bedrock:ListGuardrails", "bedrock:GetGuardrail", "bedrock:DeleteGuardrail"}
    for a in ("bedrock:ListGuardrails", "bedrock:GetGuardrail", "bedrock:DeleteGuardrail"):
        assert actions[a]["Condition"] == {"StringEquals": {"aws:RequestedRegion": {"Ref": "SecureGovernedRegions"}}}
    assert actions["dynamodb:Scan"]["Resource"]["Fn::Sub"].endswith("table/ck-agentic-platform-guardrails")
    # No other policy may delete or create a guardrail, or touch Automated Reasoning.
    everything = json.dumps({k: v for k, v in pol.items() if k != "SecureTempDraftCleanup"})
    assert "DeleteGuardrail" not in everything and "CreateGuardrail" not in everything and "AutomatedReasoning" not in everything


def test_langfuse_scores_use_project_secret_arns_never_the_gateway_master_key_secrets(svc):
    p = policies(svc)["SecureJobsLangfuseScores"]
    assert p["_condition"] == "HasSecureWorkerLangfuse"
    (s,) = stmts(p)
    assert s["Action"] == ["secretsmanager:GetSecretValue"] and s["Resource"] == {"Ref": "SecureWorkerLangfuseSecretArns"}
    assert svc["Parameters"]["SecureWorkerLangfuseSecretArns"]["Default"] == ""
    assert "SecureGatewaySecretArns" not in json.dumps(res(svc, "SecureWorkerRole"))  # the list that holds master keys
    secret_actions = {a for pol in policies(svc).values() for s in stmts(pol) for a in s["Action"] if a.startswith("secretsmanager:")}
    assert secret_actions == {"secretsmanager:GetSecretValue"}


def test_no_worker_statement_uses_a_wildcard_resource_except_the_one_iam_cannot_scope(svc):
    wild = [(name, s["Action"]) for name, pol in policies(svc).items() for s in stmts(pol) if s["Resource"] == "*"]
    assert wild == [("SecureTempDraftCleanup", ["bedrock:ListGuardrails"])]  # ListGuardrails has no resource-level scoping
    assert "AWSLambdaBasicExecutionRole" not in json.dumps(res(svc, "SecureWorkerRole"))  # logs are scoped to its own group
    (logs,) = stmts(policies(svc)["SecureWorkerLogs"])
    assert logs["Action"] == ["logs:CreateLogStream", "logs:PutLogEvents"] and logs["Resource"] == {"Fn::Sub": "${SecureWorkerLogs.Arn}:*"}


def test_the_worker_image_definition_runs_the_same_handler_the_template_names():
    text = (CP / "backend" / "Dockerfile.secure-worker").read_text()
    assert 'CMD ["secure.worker.handler"]' in text and "public.ecr.aws/lambda/python:3.12" in text
    assert "NOT BUILT, PUSHED OR DEPLOYED" in text
