"""World for the R1/R2 alternative-deploy regressions (not a test module).

Real routes, real approval store code, real `DeploymentService`, real provisioning
services and real boto3 request serialization against moto (DynamoDB, S3, Secrets
Manager, STS). Fakes exist only at the edges moto cannot serve: Step Functions, Cloud
Control, CodeCommit, and the LiteLLM HTTP calls. Every AWS operation is
recorded by a botocore hook, so "no write" means no write request was ever sent.
"""

from __future__ import annotations

import io
import json
import zipfile
from types import SimpleNamespace

import boto3
from botocore.exceptions import ClientError
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_gate_fakes import install_gate, policy

from api.routes import applications, approval_requests, deployments, frontier_agents, llm_gateway
from core import aws_clients, rbac
from core.rbac import Role
from models.deployment import Deployment, DeploymentStatus

REGION, ACCOUNT = "us-east-1", "123456789012"
REQUESTER, APPROVER = "alice@example.com", "bob@example.com"
UC, FRAMEWORK = "kyc_banking", "langchain_langgraph"
HOST, ENDPOINT = "https://langfuse.example.com", "https://gateway.example.com"
SHARED_SECRET = "fdn-abc123-langfuse-secrets"
#: Values that may exist in Secrets Manager only.
MASTER, VIRTUAL, LF_KEY, SHARED_KEY = (
    "sk-master-Zq7Granite0001", "sk-virtual-Ferret0002", "sk-lf-Marble0003", "sk-lf-Basalt0004")
VAULT_ONLY = (MASTER, VIRTUAL, LF_KEY, SHARED_KEY)
APP_TYPE = "AWS::SecurityAgent::Application"
READS = ("Get", "List", "Describe", "Head", "Scan", "Query", "BatchGet")


def client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": f"User: arn:aws:sts::{ACCOUNT}:assumed-role/task is not authorized"}}, op)


class CloudControl:
    """`apps` is the account state: [(identifier, domain)]. `error` makes reads fail."""

    def __init__(self):
        self.apps, self.error, self.get_error, self.pages, self.before_list = [], None, None, None, None

    def list_resources(self, TypeName, **kw):  # noqa: N803
        assert TypeName == APP_TYPE
        if self.before_list:
            self.before_list()
        if self.error:
            raise self.error
        if self.pages is not None:
            i = int(kw.get("NextToken") or 0)
            page = {"ResourceDescriptions": [{"Identifier": a} for a, _ in self.pages[i]]}
            return {**page, "NextToken": str(i + 1)} if i + 1 < len(self.pages) else page
        return {"ResourceDescriptions": [{"Identifier": a} for a, _ in self.apps]}

    def get_resource(self, TypeName, Identifier):  # noqa: N803
        if self.get_error:
            raise self.get_error
        rows = dict(self.apps or [a for p in (self.pages or []) for a in p])
        props = {"ApplicationId": Identifier}
        if rows[Identifier] is not None:
            props["Domain"] = rows[Identifier]
        return {"ResourceDescription": {"Identifier": Identifier, "Properties": json.dumps(props)}}


class Sfn:
    def __init__(self):
        self.inputs = []

    def start_execution(self, stateMachineArn, name, input):  # noqa: N803, A002
        self.inputs.append(json.loads(input))
        return {"executionArn": f"arn:aws:states:{REGION}:{ACCOUNT}:execution:x:{name}"}


class CodeCommit:
    class exceptions:  # noqa: N801
        class RepositoryDoesNotExistException(Exception):
            pass

    commit = "c0ffee01" * 5

    def get_branch(self, **kw):
        return {"branch": {"commitId": self.commit}}

    def get_repository(self, **kw):
        return {}


def _http(body):
    return SimpleNamespace(status_code=200, status=200, truncated=False, text="", json=lambda: body,
                           raise_for_status=lambda: None)


class World:
    def __init__(self, monkeypatch):
        self.ops, self.cc, self.sfn, self.codecommit = [], CloudControl(), Sfn(), CodeCommit()
        edges = {"cloudcontrol": self.cc, "stepfunctions": self.sfn, "codecommit": self.codecommit}

        def record(client):
            client.meta.events.register("before-call", lambda model, params, **kw: self.ops.append(
                (model.service_model.service_name, model.name, str(params.get("body") or ""))))
            return client

        def resource(service, region=None, *a, **k):
            r = boto3.resource(service, region_name=region or REGION)
            record(r.meta.client)
            return r

        monkeypatch.setattr(aws_clients, "client", lambda service, region=None, *a, **k: edges.get(service) or record(
            boto3.client(service, region_name=region or REGION)))
        monkeypatch.setattr(aws_clients, "resource", resource)
        monkeypatch.setattr(aws_clients, "process_cached", lambda key, build: build())

        ddb = boto3.resource("dynamodb", region_name=REGION)
        self.deployments = ddb.create_table(
            TableName="deployments", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("pk", "sk")])
        self.approvals = ddb.create_table(
            TableName="approvals", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}])
        self.s3 = boto3.client("s3", region_name=REGION)

        from core.config import settings

        for mod in (applications, frontier_agents, llm_gateway, deployments):
            monkeypatch.setattr(mod, "settings", settings)
        arn = f"arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:"
        for k, v in {"STATE_MACHINE_ARN": arn + "x", "FRONTIER_AGENTS_STATE_MACHINE_ARN": arn + "f",
                     "DEPLOYMENTS_TABLE_NAME": "deployments", "AWS_REGION": REGION}.items():
            monkeypatch.setattr(settings, k, v, raising=False)
        # The gate writes through a recorded resource too: "no write" covers approval rows.
        gate_table = resource("dynamodb").Table("approvals")
        self.policies = install_gate(monkeypatch, [policy(sla_hours=4)], table=gate_table).policies
        monkeypatch.setattr(approval_requests, "_table", lambda: gate_table)
        monkeypatch.setattr(approval_requests, "_invalidate_model_spine", lambda *a, **k: None)
        monkeypatch.setattr(rbac, "_extract_role", lambda _r: Role.ADMIN)
        self._vendor_edges(monkeypatch)

        app = FastAPI()
        for mod in (applications, frontier_agents, llm_gateway, approval_requests, deployments):
            app.include_router(mod.router)
        self.http = TestClient(app, raise_server_exceptions=False)

    def _vendor_edges(self, monkeypatch):
        from core import safe_fetch

        monkeypatch.setattr(safe_fetch, "fetch_internal", lambda url, **kw: _http({"key": VIRTUAL}))

    # --- state -----------------------------------------------------------------------

    def seed_secret(self, name, value, tags=None, region=REGION):
        sm = boto3.client("secretsmanager", region_name=region)
        return sm.create_secret(Name=name, SecretString=json.dumps(value),
                                Tags=[{"Key": k, "Value": v} for k, v in (tags or {}).items()])["ARN"]

    def seed_deployment(self, template_id, outputs, deployment_id, created_at="2026-12-01T00:00:00"):
        from secure import build_boundary
        from services.deployment_service import DeploymentService

        d = Deployment(deployment_id=deployment_id, state_root=build_boundary.state_root(template_id), deployment_name=template_id, template_id=template_id,
                       status=DeploymentStatus.DEPLOYED, s3_bucket="b", aws_region=REGION, outputs=outputs,
                       created_at=created_at)
        self.deployments.put_item(Item=DeploymentService("deployments", REGION)._to_item(d))

    def seed_project(self, use_case=UC, value=None, tags=None):
        """The dedicated Langfuse keys of `use_case`, as an operator stores them."""
        return self.seed_secret(
            f"langfuse-{use_case}-keys",
            value if value is not None else {"langfuse_public_key": "pk-lf-project", "langfuse_secret_key": LF_KEY},
            {"managed_by": "fsi-agent-kit", "use_case": use_case} if tags is None else tags)

    def seed_platform(self, projects=(UC, "tpl-1")):
        """One foundation stack and one gateway, as the platform's own deploys leave them.
        `projects`: the use cases that have Langfuse keys of their own ("tpl-1" is the name of
        the catalog-template deployment)."""
        for use_case in projects:
            self.seed_project(use_case)
        self.seed_secret(SHARED_SECRET, {"langfuse_secret_key": SHARED_KEY, "langfuse_public_key": "pk-lf-shared"})
        self.seed_deployment("foundation-stack", {"langfuse_host": HOST, "langfuse_secret_name": SHARED_SECRET,
                                                  "vpc_id": "vpc-1"}, "fdn-1")
        master = self.seed_secret("ck-gw-master", {"master_key": MASTER})
        self.seed_deployment("llm-gateway", {"gateway_endpoint": ENDPOINT, "master_key_secret_arn": master}, "gw-1")
        self.ops.clear()

    # --- observations ----------------------------------------------------------------

    def writes(self):
        """Every mutating AWS request sent since the last clear, approval rows included."""
        return [(s, o) for s, o, _ in self.ops if not o.startswith(READS)] + [("states", "StartExecution")] * len(self.sfn.inputs)

    def effects(self):
        """Mutations other than the approval record itself."""
        out = [(s, o) for s, o, b in self.ops
               if not o.startswith(READS) and not (s == "dynamodb" and '"TableName": "approvals"' in b)]
        return out + [("states", "StartExecution")] * len(self.sfn.inputs)

    def finish(self, deployment_id=None):
        """The state leases the state machine releases when a run ends (test_secure_state_lease.py)."""
        for i in self.deployments.scan()["Items"]:
            if i["sk"] == "LOCK" and deployment_id in (None, i.get("holder_deployment_id")):
                self.deployments.delete_item(Key={"pk": i["pk"], "sk": i["sk"]})

    def approval_rows(self):
        return self.approvals.scan()["Items"]

    def deployed_rows(self):
        return [i for i in self.deployments.scan()["Items"]
                if i["sk"] == "META" and i["deployment_id"] not in ("fdn-1", "gw-1", "gw-2")]

    def persisted(self, caplog=None):
        """Every durable byte the backend produced, archives unpacked, plus its log lines."""
        out = [json.dumps(self.approval_rows() + self.deployments.scan()["Items"], default=str), json.dumps(self.sfn.inputs)]
        for b in self.s3.list_buckets()["Buckets"]:
            for o in self.s3.list_objects_v2(Bucket=b["Name"]).get("Contents", []):
                data = self.s3.get_object(Bucket=b["Name"], Key=o["Key"])["Body"].read()
                if o["Key"].endswith(".zip"):
                    with zipfile.ZipFile(io.BytesIO(data)) as z:
                        data = b"\n".join(z.read(n) for n in z.namelist())
                out.append(data.decode("utf-8", "replace"))
        if caplog is not None:
            out += [r.getMessage() + str(r.exc_text or "") for r in caplog.records
                    if not r.name.startswith(("botocore", "boto3", "urllib3", "s3transfer"))]
        return "\n".join(out)

    # --- requests --------------------------------------------------------------------

    PATHS = {"foundry": "/applications/foundry/deploy", "foundry_git": "/applications/foundry/deploy-from-git",
             "frontier": "/frontier-agents/deploy", "llm_gateway": "/llm-gateway/deploy", "create": "/deployments"}

    @staticmethod
    def body(op, params=None, **over):
        base = {
            "foundry": {"deployment_name": "kyc-1", "use_case_name": UC, "framework": FRAMEWORK},
            "foundry_git": {"deployment_name": "kyc-1", "use_case_name": UC, "framework": FRAMEWORK, "codecommit_repo": "r"},
            "frontier": {"deployment_name": "devops-1", "agent_id": "aws-devops"},
            "llm_gateway": {"project_name": "gw"},
            "create": {"deployment_name": "tpl-1", "template_id": "payments-fraud", "iac_type": "terraform"},
        }[op]
        return {**base, **({"parameters": params} if params is not None else {}), **over}

    def post(self, op, params=None, key="idem-r1-0001", principal=REQUESTER, **over):
        return self.http.post(self.PATHS[op], json=self.body(op, params, **over),
                              headers={"x-test-principal": principal, "Idempotency-Key": key})

    def approve(self, rid=None):
        rid = rid or self.approval_rows()[0]["request_id"]
        return self.http.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
