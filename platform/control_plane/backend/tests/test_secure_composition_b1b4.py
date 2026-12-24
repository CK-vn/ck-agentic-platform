"""The network rules of the build boundary (B2, M4) together with the operator's ways out (B1, B4).

Each side has its own tests. These follow an operator through both: a record nobody can build
stops every shared build until it is confirmed destroyed, and a gateway the platform will no
longer destroy is removed by hand, purged and then confirmed. Real routes and commands against
moto; Step Functions, the audit store and Terraform are stand-ins. The last two tests hold the
operator documents to the stacks and commands they describe.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.config import settings
from secure import audit
from test_secure_build_boundary import redeploy
from test_secure_destroy_teardown import assert_refused, clean, destroy, seed_record, world  # noqa: F401
from test_secure_state_migration import BUCKET, ID, LOCKS, NEW, Bench, tfstate

CONFIRM = ["--reason", "removed by hand, ticket 7", "--checked-no-resources"]


@pytest.fixture
def operator(world, monkeypatch):  # noqa: F811
    """What `cli.confirm_destroyed` reads besides the records and the state."""
    definition = {"States": {"InvokeCodeBuild": {"Parameters": {"EnvironmentVariablesOverride": [
        {"Name": "STATE_BUCKET", "Type": "PLAINTEXT", "Value": BUCKET}]}}}}
    monkeypatch.setattr(world.sfn, "describe_state_machine",
                        lambda stateMachineArn: {"definition": json.dumps(definition)}, raising=False)
    monkeypatch.setattr(settings, "GOVERN_AUDIT_TABLE_NAME", "govern-audit", raising=False)
    monkeypatch.setattr(audit, "service_provider", lambda: SimpleNamespace(
        append=lambda req, created_by: SimpleNamespace(id="e"), was_buffered=lambda _id: False))


def confirm(capsys, deployment_id, *args):
    from cli import confirm_destroyed

    capsys.readouterr()
    code = confirm_destroyed.main([deployment_id, "--lock-table", LOCKS, *args])
    return code, json.loads(capsys.readouterr().out)


def status(world, deployment_id):  # noqa: F811
    return world.deployments.get_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"})["Item"]["status"]


def test_confirming_an_unlisted_failed_gateway_lets_shared_templates_build_again(
        world, operator, tmp_path, monkeypatch, capsys):  # noqa: F811
    bench = Bench(world, tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "BUILD_PEER_DEPLOYMENT_IDS", f"fdn-1,gw-1,{ID}")
    seed_record(world, "gw-broken", "llm-gateway", {"project_name": "b"}, state_root="gateway", status="failed")
    r = world.post("create", {}, template_id="sales-recommend")
    assert_refused(world, r, "peer_networks_not_listed")
    assert r.json()["detail"]["deployment_ids"] == ["gw-broken"]
    before = bench.versions()

    code, out = confirm(capsys, "gw-broken", *CONFIRM)

    assert code == 0 and out["confirmed"], out
    assert status(world, "gw-broken") == "destroyed" and bench.versions() == before
    assert world.post("create", {}, template_id="sales-recommend").status_code == 202


def test_a_gateway_in_the_control_vpc_leaves_by_hand_purge_and_confirmation(
        world, operator, released_gateway_image, tmp_path, monkeypatch, capsys):  # noqa: F811
    bench = Bench(world, tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "BUILD_PEER_DEPLOYMENT_IDS", "fdn-1,gw-1")
    monkeypatch.setattr(settings, "CONTROL_PLANE_VPC_ID", "vpc-control")
    world.deployments.update_item(
        Key={"pk": f"DEPLOY#{ID}", "sk": "META"}, UpdateExpression="SET #p = :p",
        ExpressionAttributeNames={"#p": "parameters"},
        ExpressionAttributeValues={":p": {"project_name": "gw", "existing_vpc_id": "vpc-control"}})
    assert bench.plan() == 0 and bench.cli("apply", bench.plan_file) == 0
    clean(world)  # the move's own writes are not an effect of the requests below

    # The platform builds nothing more for it, and it still closes the shared build.
    assert_refused(world, redeploy(world, ID), "gateway_needs_its_own_vpc")
    assert_refused(world, destroy(world, ID), "gateway_needs_its_own_vpc")
    assert_refused(world, world.post("create", {}, template_id="sales-recommend"), "peer_networks_not_listed")

    # An administrator destroys it by hand; Terraform records an empty state at the new location.
    bench.put(NEW, tfstate(serial=4, resources=[]))
    code, out = confirm(capsys, ID, *CONFIRM)
    assert code == 2 and not out["confirmed"] and status(world, ID) == "deployed", out
    assert any("was deleted" in why for why in out["refusals"]), out["refusals"]

    assert bench.cli("purge", bench.plan_file) == 0
    code, out = confirm(capsys, ID)
    assert code == 0 and out["refusals"] == [], out
    (moved,) = [s for s in out["states"] if s["key"] == NEW]
    assert moved["last_nonempty"]["types"] == ["aws_ecr_repository", "aws_secretsmanager_secret", "random_password"]

    code, out = confirm(capsys, ID, *CONFIRM)
    assert code == 0 and out["confirmed"], out
    assert status(world, ID) == "destroyed"
    assert world.post("create", {}, template_id="sales-recommend").status_code == 202


# --- the two operator documents name what the code and the stacks have ---------------------------

ROOT = Path(__file__).resolve().parents[2]
DOCS = [ROOT / "docs" / f"secure-{name}.md" for name in ("teardown-runbook", "build-boundary")]


def _words(pattern):
    return {word for doc in DOCS for word in re.findall(pattern, doc.read_text())}


def test_every_terraform_variable_the_documents_name_exists_in_both_stacks():
    named = _words(r"`(build_[a-z_]+_(?:ids|arns|prefixes|networks)|isolated_deployment_ids|protected_identifiers)`")
    assert named >= {"build_peer_networks", "build_isolated_deployment_ids", "protected_identifiers"}
    for stack, elsewhere in (
            ("infrastructure/variables.tf", {"protected_identifiers", "build_peer_deployment_ids"}),
            ("infrastructure/aws-backend/pipeline/main.tf", {"build_extra_protected_name_prefixes"})):
        have = set(re.findall(r'^(?:variable|output) "([a-z_]+)"', (ROOT / stack).read_text(), re.M))
        assert named - elsewhere - have == set(), stack


def test_every_operator_command_in_the_documents_exists():
    """A renamed module or flag would leave an operator with a command that does not run."""
    used = {}
    for doc in DOCS:
        text = re.sub(r"\\\n\s*", " ", doc.read_text())
        for module, rest in re.findall(r"python -m (cli\.[a-z_]+)([^`\n#]*)", text):
            used.setdefault(module, set()).update(re.findall(r"--[a-z][a-z-]+", rest))
    assert set(used) >= {"cli.migrate_state", "cli.confirm_destroyed", "cli.state_locks", "cli.teardown_inventory"}
    for module, flags in used.items():
        source = (ROOT / "backend" / "src" / f"{module.replace('.', '/')}.py").read_text()
        assert sorted(f for f in flags if f'"{f}"' not in source) == [], module
