"""F7: a build runs exactly the bytes the server packaged for the approved command.

The server hashes the bundle in memory as it uploads it, the hash travels in the execution
input, and the build checks it before unzipping. An object replaced in S3 does not run.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import zipfile
from decimal import Decimal

import pytest
import yaml

from secure_alt_deploy_world import REGION
from secure_executor_harness import CONTROL_PLANE, MODULES, Job
from test_secure_destroy_teardown import (  # noqa: F401 - `world` is a fixture
    approve_last, archive, auto_approve, destroy, execution, foundry, require_approval, set_status, world)

ALICE = "alice@example.com"
TEMPLATE = "sales-recommend"
PLANTED = "#!/bin/bash\ntouch \"$HOME/planted-ran\"\n"


def stored(world, sent):
    return world.s3.get_object(Bucket=sent["s3_bucket"], Key=sent["s3_key"])["Body"].read()


def assert_bound(world, sent):
    assert re.fullmatch(r"[0-9a-f]{64}", sent["s3_sha256"]), sent
    assert hashlib.sha256(stored(world, sent)).hexdigest() == sent["s3_sha256"]


def create(world, key="idem-create-0001"):
    """A deployed standard-template record made by the real route: (id, execution input)."""
    from api.routes import deployments

    auto_approve(world)
    params = {p.name: REGION if "region" in p.name else "x1"
              for p in deployments.get_catalog().get_template(TEMPLATE).metadata.parameters or [] if p.required}
    r = world.post("create", params, template_id=TEMPLATE, key=key)
    assert r.status_code == 201, r.text
    did = r.json()["deployment_id"]
    set_status(world, did, "deployed")
    require_approval(world)
    return did, world.sfn.inputs[-1]


def destroyed_input(world, did):
    assert destroy(world, did).status_code == 202
    assert approve_last(world).status_code == 200
    return world.sfn.inputs[-1]


def test_a_new_deployment_names_the_bytes_it_uploaded(world):
    _did, sent = create(world)
    assert_bound(world, sent)


def test_a_redeploy_names_the_bytes_it_uploaded(world):
    did, _ = create(world)
    precise = Decimal("0.12345678901234567890123456789012345678")
    world.deployments.update_item(
        Key={"pk": f"DEPLOY#{did}", "sk": "META"},
        UpdateExpression="SET #params.instance_count = :count, #params.thresholds = :thresholds",
        ExpressionAttributeNames={"#params": "parameters"},
        ExpressionAttributeValues={":count": Decimal("1"), ":thresholds": [precise]},
    )
    r = world.http.post(f"/deployments/{did}/redeploy", headers={"x-test-principal": ALICE, "Idempotency-Key": "idem-re-0001"})
    assert r.status_code == 202, r.text
    assert approve_last(world).status_code == 200
    sent = world.sfn.inputs[-1]
    assert_bound(world, sent)
    with zipfile.ZipFile(io.BytesIO(stored(world, sent))) as bundle:
        tfvars = json.loads(bundle.read("deploy.auto.tfvars.json"), parse_float=Decimal)
    assert type(tfvars["instance_count"]) is int and tfvars["instance_count"] == 1
    assert tfvars["thresholds"] == [precise]


def test_a_destroy_names_the_bytes_it_uploaded(world):
    did, _ = create(world)
    sent = destroyed_input(world, did)
    assert sent["action"] == "destroy"
    assert_bound(world, sent)


def test_a_foundry_deploy_names_the_bytes_it_uploaded(world):
    foundry(world)
    assert_bound(world, world.sfn.inputs[0])


def test_a_foundry_destroy_never_runs_an_object_left_in_s3(world):
    """The reviewer's case: the bundle is replaced after the request and before approval."""
    did = foundry(world)
    first = world.sfn.inputs[-1]
    assert destroy(world, did).status_code == 202
    world.s3.put_object(Bucket=first["s3_bucket"], Key=first["s3_key"], Body=archive({"destroy.sh": PLANTED}))
    assert approve_last(world).status_code == 200
    sent = world.sfn.inputs[-1]
    assert_bound(world, sent)
    names = zipfile.ZipFile(io.BytesIO(stored(world, sent))).namelist()
    assert "destroy.sh" not in names and "infra/main.tf" in names


@pytest.mark.parametrize("action", ["deploy", "destroy"])
def test_the_build_refuses_a_replaced_bundle(world, tmp_path, action):
    did, sent = create(world)
    if action == "destroy":
        sent = destroyed_input(world, did)
    planted = archive({"deploy.sh": PLANTED, "destroy.sh": PLANTED})
    job = Job(tmp_path / "job")
    p = job.run(planted, sent)
    assert p.returncode != 0
    assert "does not match" in p.stdout + p.stderr
    assert not (job.root / "planted-ran").exists()
    assert [c for c in job.calls("terraform") if c != ["terraform", "--version"]] == []
    assert not job.work.exists() or not any(job.work.iterdir())


@pytest.mark.parametrize("digest", ["", "abc", "Z" * 64])
def test_the_build_refuses_a_bundle_without_a_usable_digest(tmp_path, digest):
    data = archive({"deploy.sh": PLANTED})
    job = Job(tmp_path / "job")
    p = job.run(data, execution(data, action="deploy", iac_type="bash", template_id="t1"), ARCHIVE_SHA256=digest)
    assert p.returncode != 0
    assert not (job.root / "planted-ran").exists()


def test_a_destroy_whose_packaging_fails_does_not_fall_back_to_the_stored_bundle(world, monkeypatch):
    from services.s3_delivery_service import S3DeliveryService

    did, _ = create(world)
    assert destroy(world, did).status_code == 202
    world.sfn.inputs.clear()

    def broken(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(S3DeliveryService, "deliver_template", broken)
    assert approve_last(world).status_code >= 400
    assert world.sfn.inputs == []
    assert world.deployed_rows()[0]["status"] == "deployed"


# --- the state machine and every route that starts it --------------------------------


def test_the_state_machines_pass_the_digest_to_the_build():
    sfn = (MODULES / "step_functions" / "main.tf").read_text()
    defaults = sfn.split("NormalizeBuildInput = {", 1)[1].split("InvokeCodeBuild = {", 1)[0]
    # CodeCommit inputs carry no bundle; the JSONPath lookup still needs the key.
    assert '\\"s3_sha256\\":\\"\\"' in defaults
    for text in (sfn, (MODULES / "frontier_agents_pipeline" / "main.tf").read_text()):
        assert '{ Name = "ARCHIVE_SHA256", "Value.$" = "$.s3_sha256", Type = "PLAINTEXT" }' in text


def test_every_execution_input_that_names_a_bundle_names_its_digest():
    src = CONTROL_PLANE / "backend" / "src"
    found = []
    for path in [*(src / "api" / "routes").glob("*.py"), src / "services" / "pipeline_service.py"]:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Dict):
                keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
                if {"s3_key", "action"} <= keys:
                    found.append((path.name, "s3_sha256" in keys))
    assert {n for n, _ in found} >= {"applications.py", "app_factory.py", "frontier_agents.py", "pipeline_service.py"}
    assert [n for n, ok in found if not ok] == []


# --- the Frontier Agents pipeline ------------------------------------------------------

FRONTIER = yaml.safe_load((MODULES / "frontier_agents_pipeline" / "buildspec.yml").read_text())


@pytest.mark.parametrize("digest, ok", [("match", True), ("other", False), ("", False)])
def test_the_frontier_build_checks_the_bundle_too(tmp_path, digest, ok):
    data = archive({"template.yaml": "Resources: {}\n"})
    (tmp_path / "upload.zip").write_bytes(data)
    (tmp_path / "bin").mkdir()
    aws = tmp_path / "bin" / "aws"
    aws.write_text('#!/bin/sh\ncp "$UPLOAD" "$4"\n')
    aws.chmod(0o755)
    script = "set -e\n" + "\n".join(FRONTIER["phases"]["pre_build"]["commands"])
    proc = subprocess.run(
        [shutil.which("bash"), "-c", script.replace("/tmp/", f"{tmp_path}/")], cwd=tmp_path, capture_output=True, text=True,
        timeout=60, env={"PATH": f"{tmp_path}/bin:{os.environ['PATH']}", "UPLOAD": str(tmp_path / "upload.zip"),
                         "ARCHIVE_BUCKET": "b", "ARCHIVE_KEY": "k",
                         "ARCHIVE_SHA256": {"match": hashlib.sha256(data).hexdigest(), "other": "0" * 64, "": ""}[digest]})
    assert (proc.returncode == 0) is ok, proc.stdout + proc.stderr
    assert (tmp_path / "workspace" / "template.yaml").exists() is ok
