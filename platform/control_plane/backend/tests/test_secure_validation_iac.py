"""Secure T09 infrastructure: the generated queues, the two Lambda functions, the schedule and their least-privilege grants.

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


def actions(svc, role):
    return {a for pol in policies(svc, role).values() for s in stmts(pol) for a in s["Action"]}


# ---------------------------------------------------------------------------------------- store and bucket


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


def test_dataset_objects_expire_after_their_rows_and_only_under_the_jobs_prefix():
    bucket = load("core.json")["Resources"]["Artifacts"]
    assert bucket["DeletionPolicy"] == "Retain" and bucket["Properties"]["VersioningConfiguration"] == {"Status": "Enabled"}
    rules = {r["Id"]: r for r in bucket["Properties"]["LifecycleConfiguration"]["Rules"]}
    assert set(rules) == {"secure-jobs-datasets-retention", "secure-jobs-delete-markers"}
    keep = rules["secure-jobs-datasets-retention"]
    assert keep["Prefix"] == "secure-jobs/" and keep["Status"] == "Enabled"
    from importlib import import_module
    import sys

    sys.path.insert(0, str(CP / "backend" / "src"))
    jobs = import_module("secure.jobs")
    assert keep["ExpirationInDays"] == jobs.JobConfig().dataset_ttl_days + 1  # the object outlives its row by a day, never the reverse
    assert keep["NoncurrentVersionExpiration"] == {"NoncurrentDays": 7} and keep["AbortIncompleteMultipartUpload"] == {"DaysAfterInitiation": 7}
    assert rules["secure-jobs-delete-markers"]["ExpiredObjectDeleteMarker"] is True and rules["secure-jobs-delete-markers"]["Prefix"] == "secure-jobs/"
    assert all(r["Prefix"] == "secure-jobs/" for r in rules.values())  # no other prefix of the artifacts bucket gains an expiry


# ---------------------------------------------------------------------------------------- queues


def test_queue_and_dlq_settings_match_the_job_state_machine(svc):
    q, dlq = res(svc, "SecureJobsQueue"), res(svc, "SecureJobsDlq")
    assert q["VisibilityTimeout"] == 1800 and q["VisibilityTimeout"] >= 6 * res(svc, "SecureWorker")["Timeout"]  # a redelivery cannot overlap a live lease
    assert q["RedrivePolicy"] == {"deadLetterTargetArn": {"Fn::GetAtt": ["SecureJobsDlq", "Arn"]}, "maxReceiveCount": 3}
    assert q["SqsManagedSseEnabled"] is True and dlq["SqsManagedSseEnabled"] is True
    assert dlq["MessageRetentionPeriod"] == 1209600
    assert svc["Resources"]["SecureJobsDlq"]["DeletionPolicy"] == "Retain"
    for name in ("SecureJobsQueuePolicy", "SecureJobsDlqPolicy"):
        (deny,) = stmts({"PolicyDocument": res(svc, name)["PolicyDocument"]})
        assert deny["Effect"] == "Deny" and deny["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}


def test_the_api_can_only_enqueue_and_only_delete_key_references_it_staged(svc):
    pol = {p["PolicyName"]: p for p in res(svc, "TaskRole")["Policies"] if "PolicyName" in p}["SecureJobsEnqueue"]
    (s,) = stmts(pol)
    assert s["Action"] == ["sqs:SendMessage"] and s["Resource"] == {"Fn::GetAtt": ["SecureJobsQueue", "Arn"]}
    task_policies = {(p["Fn::If"][1] if "Fn::If" in p else p)["PolicyName"]: p for p in res(svc, "TaskRole")["Policies"]}
    cleanup = task_policies["SecureGatewayKeyRefCleanup"]
    assert cleanup["Fn::If"][0] == "HasSecureGatewayInference"
    (d,) = stmts(cleanup["Fn::If"][1])
    assert d["Action"] == ["secretsmanager:DeleteSecret"] and d["Resource"]["Fn::Sub"].endswith("secret:ck-secure-input/secure-gateway-inference-key/*")
    assert d["Condition"]["StringEquals"] == {"aws:ResourceTag/ck-secure:managed-by": "control-plane", "aws:ResourceTag/ck-secure:kind": "secure-gateway-inference-key"}
    env = {e["Name"]: e["Value"] for e in res(svc, "Task")["ContainerDefinitions"][0]["Environment"]}
    assert env["SECURE_JOBS_QUEUE_URL"] == {"Ref": "SecureJobsQueue"} and env["SECURE_JOBS_BUCKET"] == {"Ref": "ArtifactsBucket"}
    assert env["SECURE_JOBS_WORKER_ENABLED"] == {"Fn::If": ["HasSecureWorker", "true", "false"]}  # no worker, no admission
    assert env["SECURE_JOBS_GATEWAY_INFERENCE"] == {"Fn::If": ["HasSecureGatewayInference", "true", "false"]}


# ---------------------------------------------------------------------------------------- functions and the concurrency budget


def test_the_functions_exist_only_when_an_image_is_supplied_and_match_the_design(svc):
    assert svc["Parameters"]["SecureWorkerImageUri"]["Default"] == ""
    assert svc["Conditions"]["HasSecureWorker"] == {"Fn::Not": [{"Fn::Equals": [{"Ref": "SecureWorkerImageUri"}, ""]}]}
    conditional = ("SecureWorker", "SecureWorkerRole", "SecureWorkerLogs", "SecureWorkerJobsMapping", "SecureMaintenance", "SecureMaintenanceRole",
                   "SecureMaintenanceLogs", "SecureMaintenanceSchedule", "SecureMaintenanceSchedulePermission")
    for name in conditional:
        assert svc["Resources"][name]["Condition"] == "HasSecureWorker", name
    jobs_fn, maint = res(svc, "SecureWorker"), res(svc, "SecureMaintenance")
    assert jobs_fn["PackageType"] == maint["PackageType"] == "Image"
    assert jobs_fn["Code"] == maint["Code"] == {"ImageUri": {"Ref": "SecureWorkerImageUri"}}  # one image, two commands
    assert jobs_fn["ImageConfig"] == {"Command": ["secure.worker.handler"]} and maint["ImageConfig"] == {"Command": ["secure.worker.maintenance_handler"]}
    assert jobs_fn["Timeout"] == 300
    assert "VpcConfig" not in jobs_fn and "VpcConfig" not in maint  # public authenticated endpoints: no VPC dependency
    from importlib import import_module
    import sys

    sys.path.insert(0, str(CP / "backend" / "src"))
    worker = import_module("secure.worker")
    assert callable(worker.handler) and callable(worker.maintenance_handler)


def test_reserved_concurrency_covers_every_source_so_nothing_can_starve_or_inflate_a_receive_count(svc):
    """The budget the generator documents: jobs function 2 == its mapping's maximum concurrency 2, maintenance 1, total 3."""
    jobs_fn, maint = res(svc, "SecureWorker"), res(svc, "SecureMaintenance")
    mappings = [r for r in svc["Resources"].values() if r["Type"] == "AWS::Lambda::EventSourceMapping"]
    assert len(mappings) == 1  # the DLQ is polled by the maintenance function, not an event source
    (m,) = mappings
    assert m["Properties"]["EventSourceArn"] == {"Fn::GetAtt": ["SecureJobsQueue", "Arn"]} and m["Properties"]["FunctionName"] == {"Ref": "SecureWorker"}
    assert m["Properties"]["ScalingConfig"]["MaximumConcurrency"] == jobs_fn["ReservedConcurrentExecutions"] == 2
    assert m["Properties"]["BatchSize"] == 1 and m["Properties"]["FunctionResponseTypes"] == ["ReportBatchItemFailures"]
    assert maint["ReservedConcurrentExecutions"] == 1
    assert sum(r["Properties"]["ReservedConcurrentExecutions"] for r in svc["Resources"].values() if r["Type"] == "AWS::Lambda::Function") == 3
    # EventBridge invokes the maintenance function only: it can never take a slot from the jobs function.
    rule = res(svc, "SecureMaintenanceSchedule")
    assert [t["Arn"] for t in rule["Targets"]] == [{"Fn::GetAtt": ["SecureMaintenance", "Arn"]}]
    assert rule["ScheduleExpression"] == "rate(5 minutes)" and maint["Timeout"] < 300  # a run ends before the next one starts
    assert json.loads(rule["Targets"][0]["Input"]) == {"source": "aws.events", "detail-type": "Scheduled Event"}
    perm = res(svc, "SecureMaintenanceSchedulePermission")
    assert perm["Principal"] == "events.amazonaws.com" and perm["SourceArn"] == {"Fn::GetAtt": ["SecureMaintenanceSchedule", "Arn"]}
    assert perm["FunctionName"] == {"Ref": "SecureMaintenance"}


def test_function_environments_carry_names_and_flags_never_credentials(svc):
    for fn in ("SecureWorker", "SecureMaintenance"):
        env = res(svc, fn)["Environment"]["Variables"]
        assert env["SECURE_JOBS_WORKER_ENABLED"] == "true" and env["USE_DEV_AUTH"] == "false"
        assert env["SECURE_JOBS_GATEWAY_INFERENCE"] == {"Fn::If": ["HasSecureGatewayInference", "true", "false"]}
        assert not [k for k in env if any(w in k.upper() for w in ("KEY", "SECRET", "PASSWORD", "TOKEN"))]
        assert "AWS_REGION" not in env  # reserved by Lambda
    worker = res(svc, "SecureWorker")["Environment"]["Variables"]
    assert {"SECURE_OPERATIONS_TABLE_NAME", "SECURE_INTEGRATIONS_TABLE_NAME", "GOVERN_AUDIT_TABLE_NAME", "APPROVAL_REQUESTS_TABLE_NAME", "APPROVAL_POLICIES_TABLE_NAME"} <= set(worker)
    maint = res(svc, "SecureMaintenance")["Environment"]["Variables"]
    assert {"SECURE_OPERATIONS_TABLE_NAME", "GUARDRAILS_TABLE_NAME", "SECURE_JOBS_DLQ_URL"} <= set(maint)
    assert "SECURE_JOBS_DLQ_URL" not in worker  # the jobs function never reads the DLQ


# ---------------------------------------------------------------------------------------- least privilege


def test_the_jobs_function_reads_one_queue_and_proves_its_approval_read_only(svc):
    pol = policies(svc)
    assert set(pol) == {"SecureJobsQueue", "SecureJobsOperationsStore", "SecureJobsRegistryRead", "SecureJobsAudit", "SecureJobsApprovalCheck", "SecureJobsPayloads",
                        "SecureJobsGuardrailRuntime", "SecureJobsLangfuseScores", "SecureJobsGatewayKeyRead", "SecureWorkerLogs"}
    (q,) = stmts(pol["SecureJobsQueue"])
    assert sorted(q["Action"]) == ["sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ReceiveMessage"] and q["Resource"] == {"Fn::GetAtt": ["SecureJobsQueue", "Arn"]}
    tables = {n: stmts(pol[n])[0] for n in ("SecureJobsOperationsStore", "SecureJobsRegistryRead", "SecureJobsAudit")}
    assert sorted(tables["SecureJobsOperationsStore"]["Action"]) == ["dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem"]
    assert sorted(tables["SecureJobsRegistryRead"]["Action"]) == ["dynamodb:GetItem", "dynamodb:Query"]  # the registry is read, never written
    assert tables["SecureJobsAudit"]["Action"] == ["dynamodb:PutItem"]
    for name, suffix in (("SecureJobsOperationsStore", "secure-operations"), ("SecureJobsRegistryRead", "secure-integrations"), ("SecureJobsAudit", "govern-audit")):
        assert tables[name]["Resource"]["Fn::Sub"].endswith(f":table/ck-agentic-platform-{suffix}")
    req, polc = stmts(pol["SecureJobsApprovalCheck"])
    assert req["Action"] == ["dynamodb:GetItem"] and req["Resource"]["Fn::Sub"].endswith("table/ck-agentic-platform-approval-requests")
    assert polc["Action"] == ["dynamodb:Scan"] and polc["Resource"]["Fn::Sub"].endswith("table/ck-agentic-platform-approval-policies")  # no write to either
    (payload,) = stmts(pol["SecureJobsPayloads"])
    assert payload["Action"] == ["s3:GetObject"] and payload["Resource"]["Fn::Sub"].endswith("${ArtifactsBucket}/secure-jobs/datasets/*")
    (apply_,) = stmts(pol["SecureJobsGuardrailRuntime"])
    assert apply_["Action"] == ["bedrock:ApplyGuardrail"] and apply_["Condition"] == {"StringEquals": {"aws:RequestedRegion": {"Ref": "SecureGovernedRegions"}}}
    allowed = actions(svc, "SecureWorkerRole")
    assert not [a for a in allowed if a.startswith(("sqs:Send", "bedrock:Delete", "bedrock:Create", "dynamodb:Scan", "s3:Put", "s3:Delete")) and a != "dynamodb:Scan"]
    assert "sqs:SendMessage" not in allowed and "secretsmanager:DeleteSecret" not in allowed and "dynamodb:Scan" in allowed  # Scan only on approval-policies, asserted above


def test_gateway_key_access_is_opt_in_scoped_to_one_prefix_read_only_and_never_master(svc):
    key = policies(svc)["SecureJobsGatewayKeyRead"]
    assert key["_condition"] == "HasSecureGatewayInference" and svc["Parameters"]["SecureWorkerGatewayInference"]["Default"] == "false"
    assert svc["Parameters"]["SecureWorkerGatewayInference"]["AllowedValues"] == ["true", "false"]
    assert svc["Conditions"]["HasSecureGatewayInference"] == {"Fn::Equals": [{"Ref": "SecureWorkerGatewayInference"}, "true"]}
    (s,) = stmts(key)
    assert sorted(s["Action"]) == ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"]
    assert s["Resource"]["Fn::Sub"].endswith("secret:ck-secure-input/secure-gateway-inference-key/*")
    assert s["Condition"]["StringEquals"] == {"aws:ResourceTag/ck-secure:managed-by": "control-plane", "aws:ResourceTag/ck-secure:kind": "secure-gateway-inference-key"}
    assert "SecureGatewaySecretArns" not in json.dumps(res(svc, "SecureWorkerRole"))  # the list that holds the gateway master keys
    assert "SecureGatewaySecretArns" not in json.dumps(res(svc, "SecureMaintenanceRole"))
    assert "secretsmanager:CreateSecret" not in actions(svc, "SecureWorkerRole") | actions(svc, "SecureMaintenanceRole")


def test_langfuse_scores_use_project_secret_arns_never_the_gateway_master_key_secrets(svc):
    p = policies(svc)["SecureJobsLangfuseScores"]
    assert p["_condition"] == "HasSecureWorkerLangfuse"
    (s,) = stmts(p)
    assert s["Action"] == ["secretsmanager:GetSecretValue"] and s["Resource"] == {"Ref": "SecureWorkerLangfuseSecretArns"}
    assert svc["Parameters"]["SecureWorkerLangfuseSecretArns"]["Default"] == ""


def test_the_maintenance_function_owns_the_dlq_the_resend_the_cleanup_and_nothing_else(svc):
    pol = policies(svc, "SecureMaintenanceRole")
    assert set(pol) == {"SecureMaintenanceQueues", "SecureJobsOperationsStore", "SecureTempDraftCleanup", "SecureMaintenanceKeyRefCleanup", "SecureWorkerLogs"}
    dlq, send = stmts(pol["SecureMaintenanceQueues"])
    assert sorted(dlq["Action"]) == ["sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ReceiveMessage"] and dlq["Resource"] == {"Fn::GetAtt": ["SecureJobsDlq", "Arn"]}
    assert send["Action"] == ["sqs:SendMessage"] and send["Resource"] == {"Fn::GetAtt": ["SecureJobsQueue", "Arn"]}  # re-send only to the jobs queue
    cleanup = {a: s for s in stmts(pol["SecureTempDraftCleanup"]) for a in s["Action"]}
    assert set(cleanup) == {"dynamodb:Scan", "dynamodb:GetItem", "dynamodb:PutItem", "bedrock:ListGuardrails", "bedrock:GetGuardrail", "bedrock:DeleteGuardrail"}
    for a in ("bedrock:ListGuardrails", "bedrock:GetGuardrail", "bedrock:DeleteGuardrail"):
        assert cleanup[a]["Condition"] == {"StringEquals": {"aws:RequestedRegion": {"Ref": "SecureGovernedRegions"}}}
    assert cleanup["dynamodb:Scan"]["Resource"]["Fn::Sub"].endswith("table/ck-agentic-platform-guardrails")
    kr = pol["SecureMaintenanceKeyRefCleanup"]
    assert kr["_condition"] == "HasSecureGatewayInference"
    (d,) = stmts(kr)
    assert d["Action"] == ["secretsmanager:DeleteSecret"] and d["Resource"]["Fn::Sub"].endswith("secret:ck-secure-input/secure-gateway-inference-key/*")
    allowed = actions(svc, "SecureMaintenanceRole")
    assert not [a for a in allowed if a.startswith(("bedrock:ApplyGuardrail", "s3:", "secretsmanager:Get"))]  # it never evaluates, reads a dataset or reads a key
    # No other policy of either role may delete or create a guardrail, or touch Automated Reasoning.
    everything = json.dumps({k: v for n in ("SecureWorkerRole", "SecureMaintenanceRole") for k, v in policies(svc, n).items() if k != "SecureTempDraftCleanup"})
    assert "DeleteGuardrail" not in everything and "CreateGuardrail" not in everything and "AutomatedReasoning" not in everything


def test_no_statement_uses_a_wildcard_resource_except_the_one_iam_cannot_scope(svc):
    wild = [(role, name, s["Action"]) for role in ("SecureWorkerRole", "SecureMaintenanceRole") for name, pol in policies(svc, role).items() for s in stmts(pol) if s["Resource"] == "*"]
    assert wild == [("SecureMaintenanceRole", "SecureTempDraftCleanup", ["bedrock:ListGuardrails"])]  # ListGuardrails has no resource-level scoping
    for role in ("SecureWorkerRole", "SecureMaintenanceRole"):
        assert "AWSLambdaBasicExecutionRole" not in json.dumps(res(svc, role))  # logs are scoped to each function's own group
    (logs,) = stmts(policies(svc)["SecureWorkerLogs"])
    assert logs["Action"] == ["logs:CreateLogStream", "logs:PutLogEvents"] and logs["Resource"] == {"Fn::Sub": "${SecureWorkerLogs.Arn}:*"}
    (mlogs,) = stmts(policies(svc, "SecureMaintenanceRole")["SecureWorkerLogs"])
    assert mlogs["Resource"] == {"Fn::Sub": "${SecureMaintenanceLogs.Arn}:*"}


def test_the_worker_image_definition_matches_the_backend_runtime_and_the_lock():
    text = (CP / "backend" / "Dockerfile.secure-worker").read_text()
    assert 'CMD ["secure.worker.handler"]' in text
    assert "public.ecr.aws/lambda/python:3.11" in text and "python:3.12" not in text  # the backend image is python:3.11-slim
    backend = (CP / "backend" / "Dockerfile").read_text()
    assert "FROM python:3.11-slim" in backend
    # The hashed CI lock is the only install path: no build arg can switch to unhashed requirements (the earlier ARG REQUIREMENTS default is gone).
    assert "ARG REQUIREMENTS" not in text
    assert "COPY platform/control_plane/backend/requirements.lock /opt/requirements.lock" in text
    assert "pip install --no-cache-dir --require-hashes -r /opt/requirements.lock" in text
    assert "NOT BUILT, PUSHED OR DEPLOYED" in text
