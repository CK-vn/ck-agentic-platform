"""F3/F8/F9: a destroy tears down or refuses. It never deploys, and it never reports
`destroyed` for work that did not happen.

Route tests use the real routes, approval code and packagers against moto. Build tests run
the real CodeBuild commands (`secure_executor_harness`) with recording tool stubs.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import zipfile

import boto3
import pytest
from moto import mock_aws

from secure_alt_deploy_world import ENDPOINT, FRAMEWORK, REGION, UC, World, _http
from secure_executor_harness import Job
from secure_gate_fakes import policy
from services.pipeline_inputs import FoundryPipelineInput

ALICE = "alice@example.com"


@pytest.fixture
def world(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform()
        w.posts = []
        from core import safe_fetch

        def fetch(url, **kw):
            w.posts.append(url)
            return _http({"key": f"sk-virtual-{len(w.posts)}"})

        monkeypatch.setattr(safe_fetch, "fetch_internal", fetch)
        yield w


def auto_approve(world):
    world.policies.policies = [policy(mode="auto_approve")]


def require_approval(world):
    world.policies.policies = [policy(sla_hours=4)]


def set_status(world, deployment_id, status):
    world.deployments.update_item(
        Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"}, UpdateExpression="SET #s=:s",
        ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":s": status})
    if status in ("deployed", "destroyed", "failed"):
        world.finish(deployment_id)  # the run that wrote this has ended


def destroy(world, deployment_id, key="idem-destroy-0001"):
    return world.http.post(f"/deployments/{deployment_id}/destroy",
                           headers={"x-test-principal": ALICE, "Idempotency-Key": key})


def approve_last(world):
    row = [r for r in world.approval_rows() if r["status"] == "pending"][-1]
    return world.approve(row["request_id"])


def foundry(world, name="team-a", key="idem-foundry-0001"):
    """A deployed Foundry record made by the real route; returns its id."""
    auto_approve(world)
    before = {r["deployment_id"] for r in world.deployed_rows()}
    r = world.post("foundry", key=key, deployment_name=name)
    assert r.status_code < 300, r.text
    did = next(r["deployment_id"] for r in world.deployed_rows() if r["deployment_id"] not in before)
    set_status(world, did, "deployed")
    require_approval(world)
    return did


def legacy_sibling(world, monkeypatch, name, key):
    """A second live record on the same state, as a release without state leases could leave it."""
    from services import state_lock

    with monkeypatch.context() as m:
        m.setattr(state_lock, "_owners", lambda *a: [])
        return foundry(world, name, key)


def seed_record(world, deployment_id, template_id, parameters=None, **over):
    from models.deployment import Deployment, DeploymentStatus
    from services.deployment_service import DeploymentService

    fields = {"deployment_name": "old", "iac_type": "terraform", "status": DeploymentStatus.DEPLOYED, "s3_bucket": "b",
              "s3_key": "k.zip", "aws_region": REGION, "outputs": {}, "created_at": "2026-01-01T00:00:00", **over}
    d = Deployment(deployment_id=deployment_id, template_id=template_id, parameters=parameters or {}, **fields)
    world.deployments.put_item(Item=DeploymentService("deployments", REGION)._to_item(d))


def assert_refused(world, r, code):
    """409 with a machine-readable code, before any approval row, upload or execution."""
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == code, r.text
    assert world.approval_rows() == []
    assert world.effects() == []


def clean(world):
    world.ops.clear()
    world.sfn.inputs.clear()
    for row in world.approval_rows():
        world.approvals.delete_item(Key={"request_id": row["request_id"]})


# --- the build -------------------------------------------------------------------------


def archive(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return b.getvalue()


def execution(data, action="destroy", iac_type="terraform", template_id="foundry-kyc_banking", region=REGION, **parameters):
    params = {"USE_CASE_ID": UC, "FRAMEWORK": FRAMEWORK, **parameters}
    return {"deployment_id": "d-1", "template_id": template_id, "deployment_name": "n", "iac_type": iac_type,
            "framework_id": FRAMEWORK, "aws_region": region, "s3_bucket": "b", "s3_key": "k",
            "s3_sha256": hashlib.sha256(data).hexdigest(),
            "parameters": FoundryPipelineInput.from_dict(params).to_sfn_parameters(), "action": action}


MULTI_STAGE = {"infra/main.tf": "# infra\n", "runtime/main.tf": "# runtime\n", "ui_iac/main.tf": "# ui\n",
               "ui/app/package.json": "{}"}


def state(job, stage, *resources, region=REGION):
    (job.root / "tfstate").mkdir(exist_ok=True)
    outputs = {"aws_region": {"value": region}} if stage == "infra" else {}
    (job.root / "tfstate" / f"{stage}.json").write_text(json.dumps({"outputs": outputs, "resources": [
        {"mode": "managed", "type": t, "name": n, "instances": [{"attributes": a}]} for t, n, a in resources]}))


def full_states(job):
    state(job, "ui_iac", ("aws_s3_bucket", "ui", {"bucket": "ui-bucket"}))
    state(job, "runtime", ("aws_cloudformation_stack", "agentcore_runtime", {"name": "rt"}))
    state(job, "infra", ("aws_iam_role", "agentcore_runtime", {"name": "role"}))


def destroyed_stages(job):
    log = job.root / "destroyed"
    return log.read_text().split() if log.exists() else []


def assert_no_deploy(job):
    assert job.calls("terraform", "apply") == []
    assert [c for c in job.calls("terraform", "plan") if "-destroy" not in c] == []
    assert job.calls("cdk", "deploy") == []
    assert job.calls("aws", "cloudformation", "deploy") == []
    assert job.calls("docker", "build") == []
    assert job.calls("docker", "push") == []


def assert_failed_closed(job, p):
    assert p.returncode != 0, p.stdout
    assert_no_deploy(job)
    assert not (job.root / "outputs.json").exists() or '"destroyed"' not in (job.root / "outputs.json").read_text()
    assert [c for c in job.calls("aws", "s3", "cp") if c[-1].endswith("/outputs.json")] == []


@pytest.mark.parametrize("fault", [None, "fail-list", "fail-state-cp", "resources"])
def test_a_stage_the_bundle_cannot_destroy_must_be_proven_empty(tmp_path, fault):
    """A bundle without ui_iac may only be torn down when the UI state is known to hold nothing."""
    data = archive({k: v for k, v in MULTI_STAGE.items() if not k.startswith("ui")})
    job = Job(tmp_path / "job")
    full_states(job)
    if fault == "fail-list":
        (job.root / "fail-list").touch()
    elif fault:
        state(job, "ui_iac", ("aws_s3_bucket", "ui", {"bucket": "ui-bucket"}))
        (job.root / "tfstate" / "ui_iac.json").rename(job.root / "orphan-ui.json")
        if fault == "fail-state-cp":
            (job.root / "fail-state-cp").touch()
    p = job.run(data, execution(data))
    if fault is None:
        assert p.returncode == 0, p.stderr
        assert destroyed_stages(job) == ["runtime", "infra"]
    else:
        assert_failed_closed(job, p)
        assert destroyed_stages(job) == []


def test_multi_stage_destroy_runs_in_reverse_order_and_deploys_nothing(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    full_states(job)
    p = job.run(data, execution(data))
    assert p.returncode == 0, p.stderr
    assert destroyed_stages(job) == ["ui_iac", "runtime", "infra"]
    assert_no_deploy(job)
    assert job.outputs()["status"] == "destroyed"
    keys = [a for c in job.calls("terraform", "init") for a in c if a.startswith("-backend-config=key=")]
    assert keys == [f"-backend-config=key=foundry/{UC}/{FRAMEWORK}/{s}/terraform.tfstate" for s in ("ui", "runtime", "infra")]


def test_multi_stage_destroy_empties_only_what_its_own_state_owns(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    full_states(job)
    state(job, "infra", ("aws_s3_bucket", "data", {"bucket": "data-bucket"}),
          ("aws_ecr_repository", "agentcore", {"name": "agent-repo"}))
    (job.root / "versions").mkdir()
    (job.root / "versions" / "data-bucket").write_text(json.dumps({"Versions": [{"Key": "k", "VersionId": "1"}]}))
    (job.root / "images").mkdir()
    (job.root / "images" / "agent-repo").write_text('[{"imageDigest": "sha256:aa"}]')
    p = job.run(data, execution(data))
    assert p.returncode == 0, p.stderr
    assert [c[c.index("--bucket") + 1] for c in job.calls("aws", "s3api", "delete-objects")] == ["data-bucket"]
    assert [c[c.index("--repository-name") + 1] for c in job.calls("aws", "ecr", "batch-delete-image")] == ["agent-repo"]


def test_multi_stage_destroy_keeps_the_account_wide_resources(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    full_states(job)
    state(job, "runtime", ("aws_cloudformation_stack", "agentcore_runtime", {}),
          ("aws_xray_resource_policy", "agentcore_observability", {}), ("aws_cloudwatch_dashboard", "fleet", {}))
    p = job.run(data, execution(data))
    assert p.returncode == 0, p.stderr
    removed = {c[-1] for c in job.calls("terraform", "state", "rm")}
    assert removed == {"aws_xray_resource_policy.agentcore_observability", "aws_cloudwatch_dashboard.fleet"}


def test_a_failed_stage_stops_the_teardown(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    full_states(job)
    (job.root / "fail-runtime").touch()
    p = job.run(data, execution(data))
    assert_failed_closed(job, p)
    assert destroyed_stages(job) == ["ui_iac", "runtime"]


def test_a_retry_destroys_only_what_is_left(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    state(job, "infra", ("aws_iam_role", "agentcore_runtime", {"name": "role"}))
    p = job.run(data, execution(data))
    assert p.returncode == 0, p.stderr
    assert destroyed_stages(job) == ["infra"]


def test_no_terraform_state_at_all_is_not_a_destroy(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    p = job.run(data, execution(data))
    assert_failed_closed(job, p)
    assert destroyed_stages(job) == []


def test_state_from_another_region_is_left_alone(tmp_path):
    data = archive(MULTI_STAGE)
    job = Job(tmp_path / "job")
    full_states(job)
    state(job, "infra", ("aws_iam_role", "agentcore_runtime", {}), region="eu-west-1")
    p = job.run(data, execution(data))
    assert_failed_closed(job, p)
    assert destroyed_stages(job) == []


#: The script records that it ran. It must not run for a destroy.
DEPLOY_ONLY = "#!/bin/bash\ntouch \"$HOME/deploy-script-ran\"\n"


@pytest.mark.parametrize("iac_type, files", [
    ("bash", {"deploy.sh": DEPLOY_ONLY}),
    ("terraform", {"deploy.sh": DEPLOY_ONLY, "main.tf": "# t\n"}),
    ("cdk", {"cdk.json": "{}"}),
    ("cloudformation", {"template.yaml": "Resources: {}\n"}),
    ("bash", {"main.tf": "# t\n"}),
])
def test_a_bundle_without_a_teardown_fails_and_runs_nothing(tmp_path, iac_type, files):
    data = archive(files)
    job = Job(tmp_path / "job")
    p = job.run(data, execution(data, iac_type=iac_type, template_id="t1"))
    assert_failed_closed(job, p)
    assert not (job.root / "deploy-script-ran").exists()
    assert job.calls("cdk") == [] and job.calls("terraform", "destroy") == []
    assert job.calls("aws", "cloudformation") == []


def test_single_directory_terraform_is_destroyed_not_applied(tmp_path):
    data = archive({"iac/terraform/main.tf": "# t\n"})
    job = Job(tmp_path / "job")
    state(job, "terraform", ("aws_s3_bucket", "b", {}))
    p = job.run(data, execution(data, template_id="t1"))
    assert p.returncode == 0, p.stderr
    assert destroyed_stages(job) == ["terraform"]
    assert_no_deploy(job)


def test_the_reviewed_teardown_script_is_run_and_its_failure_fails_the_build(tmp_path):
    data = archive({"deploy.sh": DEPLOY_ONLY, "destroy.sh": "#!/bin/bash\nexit 3\n"})
    job = Job(tmp_path / "job")
    p = job.run(data, execution(data, iac_type="bash", template_id="t1"))
    assert p.returncode != 0
    assert "Running destroy.sh" in p.stdout and not (job.root / "deploy-script-ran").exists()


def test_the_real_foundry_bundle_is_torn_down_by_the_real_build(world, tmp_path):
    did = foundry(world)
    assert destroy(world, did).status_code == 202
    assert approve_last(world).status_code == 200
    sent = world.sfn.inputs[-1]
    assert sent["action"] == "destroy"
    data = world.s3.get_object(Bucket=sent["s3_bucket"], Key=sent["s3_key"])["Body"].read()
    job = Job(tmp_path / "job")
    state(job, "runtime", ("aws_cloudformation_stack", "agentcore_runtime", {}))
    state(job, "infra", ("aws_iam_role", "agentcore_runtime", {}))
    p = job.run(data, sent)
    assert p.returncode == 0, p.stderr
    assert destroyed_stages(job) == ["runtime", "infra"]
    assert_no_deploy(job)


# --- refused before approval ------------------------------------------------------------


@pytest.mark.parametrize("template_id, iac_type", [("market-surveillance", "terraform"), ("case-management", "bash")])
def test_a_template_without_a_teardown_is_refused_before_approval(world, template_id, iac_type):
    seed_record(world, "old-1", template_id, iac_type=iac_type)
    assert_refused(world, destroy(world, "old-1"), "destroy_unsupported")


@pytest.mark.parametrize("over, parameters", [
    ({"aws_region": "us-east-1 "}, {}),
    ({"iac_type": "../x"}, {}),
    ({}, {"FRAMEWORK": "a b"}),
    ({}, {"USE_CASE_ID": "../other"}),
    ({}, {"ENABLE_TRACING": "yes"}),
])
def test_identifiers_the_build_would_refuse_are_refused_before_approval(world, over, parameters):
    seed_record(world, "old-1", "foundry-kyc_banking", parameters, **over)
    assert_refused(world, destroy(world, "old-1"), "destroy_identifiers_invalid")


def test_a_legacy_raw_secret_record_is_refused_not_run(world):
    seed_record(world, "old-1", "shopping-concierge-agent", {"project_name": "p", "serp_api_key": "raw-legacy-key-0001"},
                iac_type="cdk")
    r = destroy(world, "old-1")
    assert_refused(world, r, "destroy_manual_teardown_required")
    assert "raw-legacy-key-0001" not in r.text


def test_a_foundry_record_without_a_platform_bundle_is_refused(world):
    seed_record(world, "old-1", "foundry-kyc_banking", {"USE_CASE_ID": UC, "FRAMEWORK": FRAMEWORK}, s3_key=None)
    assert_refused(world, destroy(world, "old-1"), "destroy_manual_teardown_required")


def test_deployments_that_share_one_terraform_state_are_not_destroyed_one_by_one(world, monkeypatch):
    a = foundry(world, "team-a", "idem-aaaa-0001")
    b = legacy_sibling(world, monkeypatch, "team-b", "idem-bbbb-0001")
    clean(world)
    r = destroy(world, a)
    assert_refused(world, r, "destroy_shared_state")
    assert b in json.dumps(r.json())


def test_a_failed_sibling_does_not_block_the_live_one_but_cannot_destroy_it(world, monkeypatch):
    a = foundry(world, "team-a", "idem-aaaa-0001")
    b = legacy_sibling(world, monkeypatch, "team-b", "idem-bbbb-0001")
    set_status(world, b, "failed")
    clean(world)
    assert_refused(world, destroy(world, b, "idem-destroy-0002"), "destroy_shared_state")
    assert destroy(world, a).status_code == 202


def test_the_executor_checks_again_after_approval(world, monkeypatch):
    a = foundry(world, "team-a", "idem-aaaa-0001")
    assert destroy(world, a).status_code == 202
    legacy_sibling(world, monkeypatch, "team-b", "idem-bbbb-0001")
    world.sfn.inputs.clear()
    assert approve_last(world).status_code >= 400
    assert world.sfn.inputs == []


# --- the gateway key is revoked only after a confirmed teardown -------------------------


def key_secrets():
    sm = boto3.client("secretsmanager", region_name=REGION)
    return [s["Name"] for s in sm.list_secrets()["SecretList"] if s["Name"].startswith("llm-gateway-foundry")]


def revocations(world):
    return [u for u in world.posts if u == f"{ENDPOINT}/key/delete"]


def start_destroy(world):
    did = foundry(world)
    assert destroy(world, did).status_code == 202
    assert approve_last(world).status_code == 200
    return did


def status(world, did):
    return world.http.get(f"/deployments/{did}/status", headers={"x-test-principal": ALICE})


def test_starting_a_teardown_keeps_the_key(world):
    did = start_destroy(world)
    assert status(world, did).json()["status"] == "destroying"
    assert revocations(world) == [] and len(key_secrets()) == 1


def test_a_failed_teardown_keeps_the_key(world):
    did = start_destroy(world)
    set_status(world, did, "failed")
    assert status(world, did).status_code == 200
    assert revocations(world) == [] and len(key_secrets()) == 1


def confirm(world, did):
    """What the state machine writes after the teardown build succeeded, then the schedule, twice."""
    from services import gateway_key_cleanup

    set_status(world, did, "destroyed")
    world.deployments.update_item(Key={"pk": f"DEPLOY#{did}", "sk": "META"}, UpdateExpression="SET destroy_confirmed_at=:t",
                                  ExpressionAttributeValues={":t": "2026-12-24T03:00:00.000Z"})
    return [gateway_key_cleanup.sweep() for _ in range(2)]


def test_a_confirmed_teardown_revokes_the_key_once(world):
    did = start_destroy(world)
    set_status(world, did, "destroyed")
    assert status(world, did).status_code == 200
    assert revocations(world) == [] and len(key_secrets()) == 1  # a read does nothing
    assert confirm(world, did)[0] == {"revoked": 1}
    assert len(revocations(world)) == 1 and key_secrets() == []


def test_a_key_another_deployment_owns_is_never_revoked(world):
    did = start_destroy(world)
    set_status(world, did, "destroyed")
    other = foundry(world, "team-a", "idem-again-0001")  # same use case and name: its own key
    assert len(key_secrets()) == 2
    rows = {r["deployment_id"]: r for r in world.deployed_rows()}
    stolen = {**rows[did]["parameters"],
              "LLM_GATEWAY_API_KEY_SECRET_ARN": rows[other]["parameters"]["LLM_GATEWAY_API_KEY_SECRET_ARN"]}
    world.deployments.put_item(Item={**rows[did], "parameters": stolen})
    confirm(world, did)
    assert revocations(world) == [] and len(key_secrets()) == 2
    history = status(world, did).json()["status_history"]
    assert [h["status"] for h in history if "was not revoked" in str(h["message"])] == ["destroyed"]


# --- F8 ---------------------------------------------------------------------------------


def create_ms(world, key, **parameters):
    return world.post("create", parameters, template_id="market-surveillance", key=key)


def test_market_surveillance_refuses_a_project_name_it_would_ignore(world):
    auto_approve(world)
    r = create_ms(world, "idem-ms-0001", project_name="team-a")
    assert r.status_code == 400, r.text
    assert "project_name" in r.text
    assert world.effects() == []


def test_market_surveillance_deploys_once_per_account(world):
    auto_approve(world)
    assert create_ms(world, "idem-ms-0001").status_code == 201
    did = world.deployed_rows()[0]["deployment_id"]
    set_status(world, did, "deployed")
    # One Terraform state per account, whatever the region.
    for key, over in (("idem-ms-0002", {}), ("idem-ms-0003", {"aws_region": "us-west-2"})):
        r = world.post("create", {}, template_id="market-surveillance", key=key, **over)
        assert r.status_code == 409, r.text
        assert did in r.text
    assert len(world.deployed_rows()) == 1


def test_market_surveillance_replay_of_the_request_that_deployed_is_not_a_second_deployment(world):
    auto_approve(world)
    assert create_ms(world, "idem-ms-0001").status_code == 201
    r = create_ms(world, "idem-ms-0001")
    assert r.status_code == 201, r.text
    assert len(world.deployed_rows()) == 1


def test_a_stored_project_name_is_not_redeployed_silently(world):
    auto_approve(world)
    seed_record(world, "ms-old", "market-surveillance", {"project_name": "team-a"}, iac_type="terraform")
    r = world.http.post("/deployments/ms-old/redeploy", json={},
                        headers={"x-test-principal": ALICE, "Idempotency-Key": "idem-ms-re-1"})
    assert r.status_code == 409, r.text
    assert "project_name" in r.text
    assert world.effects() == [] and world.approval_rows() == []


@pytest.mark.parametrize("name", ["team-a", 'x"; touch "$HOME/pwned"; echo "', "$(touch $HOME/pwned)", "`touch $HOME/pwned`"])
def test_market_surveillance_script_refuses_an_approved_value_it_cannot_use(tmp_path, name):
    from core.config import settings

    script = open(f"{settings.REFERENCE_IMPLEMENTATIONS_DIR}/market-surveillance/deploy.sh").read()
    data = archive({"deploy.sh": script, "scripts/deploy-backend.sh": "#!/bin/bash\ntouch \"$HOME/backend-ran\"\n",
                    "deploy.auto.tfvars.json": json.dumps({"project_name": name, "aws_region": REGION})})
    job = Job(tmp_path / "job")
    p = job.run(data, execution(data, action="deploy", iac_type="bash", template_id="market-surveillance"))
    assert p.returncode != 0
    assert "project_name" in p.stdout + p.stderr
    assert not (job.root / "backend-ran").exists() and not (job.root / "pwned").exists()


# --- a teardown script must not swallow the failures it reports on ------------------------


def shopping_concierge_teardown(job):
    """The script as an administrator runs it by hand: the pipeline no longer builds this template."""
    from core.config import settings

    script = open(f"{settings.REFERENCE_IMPLEMENTATIONS_DIR}/shopping-concierge-agent/destroy.sh").read()
    files = {"destroy.sh": script, "amplify/x": "", "infrastructure/frontend-stack/x": "",
             "infrastructure/agent-stack/x": "", "infrastructure/mcp-servers/x": "",
             "deploy.auto.tfvars.json": json.dumps({"project_name": "p1", "aws_region": REGION})}
    for name, text in files.items():
        (job.work / name).parent.mkdir(parents=True, exist_ok=True)
        (job.work / name).write_text(job.private(text))
    return subprocess.run(["bash", "destroy.sh"], cwd=job.work, capture_output=True, text=True, timeout=60,
                          env=job.env(DEPLOYMENT_ID="d-1", DEPLOYMENT_NAME="n", AWS_TARGET_REGION=REGION))


@pytest.mark.parametrize("failure", ["fail-cdk", "fail-wait"])
def test_shopping_concierge_teardown_fails_when_a_stack_will_not_delete(tmp_path, failure):
    job = Job(tmp_path / "job")
    (job.root / failure).touch()
    assert shopping_concierge_teardown(job).returncode != 0
    assert job.calls("npx", "cdk", "destroy")                      # it got as far as deleting


def test_shopping_concierge_teardown_succeeds_when_every_stack_deletes(tmp_path):
    job = Job(tmp_path / "job")
    p = shopping_concierge_teardown(job)
    assert p.returncode == 0, p.stdout + p.stderr
    assert job.calls("aws", "cloudformation", "wait", "stack-delete-complete")


# --- the inventory an operator runs before a rollout --------------------------------------


def test_the_inventory_says_what_each_record_needs_and_prints_no_value(world):
    from cli import teardown_inventory

    did = foundry(world)
    seed_record(world, "surv", "market-surveillance", {"project_name": "team-a"})
    seed_record(world, "shop", "shopping-concierge-agent", {"serp_api_key": "sk-raw-value"}, iac_type="cdk")
    seed_record(world, "gone", "payments-fraud", status="destroyed", s3_key="old/x.zip")
    clean(world)
    rows = {r["deployment_id"]: r for r in teardown_inventory.inventory()}
    assert rows[did]["destroy"] == "supported" and rows[did]["bundle_bound"] is True
    assert rows["surv"]["destroy"] == "destroy_unsupported"
    assert rows["surv"]["fixed_project_name_mismatch"] is True and rows["surv"]["bundle_bound"] is False
    assert rows["shop"]["destroy"] == "destroy_manual_teardown_required"
    assert rows["shop"]["legacy_secret_fields"] == ["serp_api_key"]
    assert rows["gone"]["destroy"] == "destroyed_unverified" and rows["gone"]["s3_key"] == "old/x.zip"
    assert "sk-raw-value" not in json.dumps(list(rows.values()))
    assert world.effects() == []


def test_only_a_confirmed_destroy_is_inventoried_as_destroyed(world):
    """N3: an earlier release could write `destroyed` while the resources kept running."""
    from cli import teardown_inventory

    seed_record(world, "old", "foundry-kyc_banking", status="destroyed")
    seed_record(world, "new", "foundry-kyc_banking", status="destroyed", destroy_confirmed_at="2026-12-24T00:00:00+00:00")
    rows = {r["deployment_id"]: r["destroy"] for r in teardown_inventory.inventory()}
    assert (rows["old"], rows["new"]) == ("destroyed_unverified", "destroyed")
