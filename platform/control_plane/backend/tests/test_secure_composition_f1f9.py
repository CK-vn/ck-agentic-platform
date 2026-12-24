"""The F1-F9 lanes composed: real route, real approval, the stored bundle, the real buildspec with stubbed
tools, then the real destroy. Each lane tests its own piece; this file tests the places where they meet.
The tools and AWS are fakes; no live gateway, registry or account is involved."""

import hashlib
import io
import shutil
import zipfile

import pytest

from secure_executor_harness import Job
from secure_gate_fakes import policy
from test_secure_destroy_teardown import (approve_last, assert_no_deploy, confirm, destroy, destroyed_stages,  # noqa: F401
                                          require_approval, set_status, state, world)
from test_secure_guardrail_enforcement import TEMPLATE_DIR, released_template
from secure_alt_deploy_world import REQUESTER

DIGEST = "sha256:" + "1a" * 32
RELEASE = "litellm-overlay-release.json"


def stored_bundle(world, sent):
    return world.s3.get_object(Bucket=sent["s3_bucket"], Key=sent["s3_key"])["Body"].read()


def with_file(data, name, content):
    """The same archive with one member replaced."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(out, "w") as target:
        assert name in source.namelist()
        for member in source.namelist():
            target.writestr(member, content if member == name else source.read(member))
    return out.getvalue()


def assert_ran_nothing(job, p):
    assert p.returncode != 0, p.stdout
    assert job.calls("terraform", "apply") == [] and job.calls("terraform", "destroy") == []


def test_an_approved_foundry_deployment_is_built_torn_down_and_only_then_loses_its_key(world, tmp_path):
    require_approval(world)
    assert world.post("foundry", deployment_name="team-a").status_code == 202
    assert world.sfn.inputs == [] and world.posts == []          # nothing before the approval
    assert approve_last(world).status_code == 200
    sent = world.sfn.inputs[-1]
    did = world.deployed_rows()[0]["deployment_id"]
    data = stored_bundle(world, sent)
    assert sent["s3_sha256"] == hashlib.sha256(data).hexdigest()

    swapped = Job(tmp_path / "swapped")
    assert_ran_nothing(swapped, swapped.run(with_file(data, zipfile.ZipFile(io.BytesIO(data)).namelist()[0], b"# x\n"), sent))

    build = Job(tmp_path / "deploy")
    p = build.run(data, sent)
    assert p.returncode == 0, p.stderr
    set_status(world, did, "deployed")

    assert destroy(world, did).status_code == 202
    assert approve_last(world).status_code == 200
    teardown = world.sfn.inputs[-1]
    assert teardown["action"] == "destroy"
    bundle = stored_bundle(world, teardown)
    assert teardown["s3_sha256"] == hashlib.sha256(bundle).hexdigest()
    job = Job(tmp_path / "destroy")
    state(job, "runtime", ("aws_cloudformation_stack", "agentcore_runtime", {}))
    state(job, "infra", ("aws_iam_role", "agentcore_runtime", {}))
    p = job.run(bundle, teardown)
    assert p.returncode == 0, p.stderr
    assert destroyed_stages(job) == ["runtime", "infra"]
    assert_no_deploy(job)

    def revocations():
        return [url for url in world.posts if url.endswith("/key/delete")]

    path = f"/deployments/{did}/status"
    headers = {"x-test-principal": REQUESTER}
    assert world.http.get(path, headers=headers).status_code == 200
    assert revocations() == []                                    # the record is not yet `destroyed`
    confirm(world, did)                                           # what the state machine writes on success, then the schedule
    assert world.http.get(path, headers=headers).status_code == 200
    assert len(revocations()) == 1


@pytest.fixture
def released_gateway_catalog(monkeypatch, tmp_path):
    """The catalog as it is after an administrator released an image: a real record in the template, not a
    patched-out admission check."""
    from api.routes import deployments
    from core.config import settings
    from services.template_catalog import TemplateCatalog

    root = tmp_path / "catalog" / "llm-gateway"
    shutil.copytree(TEMPLATE_DIR, root, ignore=shutil.ignore_patterns("runtime", RELEASE, ".terraform"))
    released_template(root, DIGEST)
    catalog = TemplateCatalog(templates_dir=str(root.parent))

    def release():
        monkeypatch.setattr(deployments, "get_catalog", lambda: catalog)
        monkeypatch.setattr(settings, "TEMPLATES_DIR", str(root.parent))   # the platform's own templates

    return release


def gateway_create(world, key):
    return world.post("create", {"project_name": "gw-new"}, key=key, template_id="llm-gateway")


def test_a_gateway_needs_a_release_runs_only_the_approved_one_and_can_always_be_destroyed(
        world, released_gateway_catalog, monkeypatch, tmp_path):
    from api.routes import deployments

    from core.config import settings

    committed, committed_dir = deployments.get_catalog, settings.TEMPLATES_DIR
    world.policies.policies = [policy(sla_hours=4)]
    refused = gateway_create(world, "idem-gw-0001")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "overlay_not_released", refused.text
    assert world.approval_rows() == [] and world.sfn.inputs == [] and world.deployed_rows() == []

    released_gateway_catalog()
    r = gateway_create(world, "idem-gw-0002")
    assert r.status_code == 202, r.text
    assert approve_last(world).status_code == 200
    sent = world.sfn.inputs[-1]
    data = stored_bundle(world, sent)
    assert sent["s3_sha256"] == hashlib.sha256(data).hexdigest()
    record = zipfile.ZipFile(io.BytesIO(data)).read(RELEASE)
    assert DIGEST.encode() in record

    # Another released image put into the stored archive after the approval: the build stops at the digest.
    swapped = Job(tmp_path / "swapped")
    other = with_file(data, RELEASE, record.replace(DIGEST.encode(), b"sha256:" + b"2b" * 32))
    assert_ran_nothing(swapped, swapped.run(other, sent))

    build = Job(tmp_path / "deploy")
    p = build.run(data, sent)
    assert p.returncode == 0, p.stderr
    assert build.calls("terraform", "apply")

    # The release is withdrawn again: destroying what is already deployed still works.
    monkeypatch.setattr(deployments, "get_catalog", committed)
    monkeypatch.setattr(settings, "TEMPLATES_DIR", committed_dir)
    did = world.deployed_rows()[0]["deployment_id"]
    set_status(world, did, "deployed")
    assert destroy(world, did).status_code == 202
    assert approve_last(world).status_code == 200
    teardown = world.sfn.inputs[-1]
    job = Job(tmp_path / "destroy")
    state(job, "terraform", ("aws_ecs_cluster", "litellm", {}))
    p = job.run(stored_bundle(world, teardown), teardown)
    assert p.returncode == 0, p.stderr
    assert destroyed_stages(job) == ["terraform"]
    assert_no_deploy(job)
