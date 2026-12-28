"""Independent review F6: an image is trusted for its bytes, never for the ECR tag it sits under.

The digest that may run is committed to git (`templates/llm-gateway/litellm-overlay-release.json`), which no template
build can write. These tests run the REAL provisioner script from `ecr.tf` and the REAL release script against a stub
registry (`aws`/`docker` are the only fakes) in which somebody else has already pushed an image.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

BACKEND = Path(__file__).resolve().parent.parent
CONTROL_PLANE = BACKEND.parent
TEMPLATE = CONTROL_PLANE / "templates" / "llm-gateway"
MODULE = "iac/terraform/modules/litellm"
RECORD = "litellm-overlay-release.json"
RELEASE_SCRIPT = BACKEND / "scripts" / "release-litellm-overlay.sh"
REPOSITORY_CFN = CONTROL_PLANE / "infrastructure" / "litellm-overlay" / "repository.yaml"
RELEASED, PLANTED = "sha256:" + "1a" * 32, "sha256:" + "ee" * 32
REGISTRY = "111122223333.dkr.ecr.us-east-1.amazonaws.com"

pytestmark = pytest.mark.skipif(not TEMPLATE.is_dir() or not (BACKEND / "scripts").is_dir(), reason="needs a host checkout")


@pytest.fixture
def template(tmp_path):
    dst = tmp_path / "template"
    shutil.copytree(TEMPLATE, dst, ignore=shutil.ignore_patterns(".terraform*", "__pycache__", ".pytest_cache"))
    return dst


def source_tag(template: Path) -> str:
    from secure import guardrails as sg

    return sg.expected_image_tag(str(template))


def release(template: Path, digest: str = RELEASED, **changes) -> dict:
    record = {"repository": "ck-secure-litellm-overlay", "source_tag": source_tag(template), "digest": digest, **changes}
    (template / RECORD).write_text(json.dumps(record))
    return record


# ----------------------------------------------------------------------------- a registry somebody else can push to


def stub_registry(tmp_path: Path, *, images: dict, denied: bool = False, pushed: str = RELEASED, push_exit: int = 0,
                  media_type: str = "application/vnd.docker.distribution.manifest.v2+json"):
    """`images`: digest -> tag. Answers describe-images by digest or by tag, as ECR does."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    log, state = tmp_path / "calls.log", tmp_path / "images.json"
    log.write_text("")
    state.write_text(json.dumps(images))
    context_file = tmp_path / "build-context"
    (bin_ / "aws").write_text(f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
open({str(log)!r}, "a").write("aws " + " ".join(a) + "\\n")
if "get-caller-identity" in a: print("111122223333"); sys.exit(0)
if "get-login-password" in a: print("test-only"); sys.exit(0)
if "describe-images" in a:
    if {denied!r}: sys.stderr.write("AccessDeniedException\\n"); sys.exit(254)
    images = json.load(open({str(state)!r}))
    want = next(x for x in a if x.startswith(("imageDigest=", "imageTag=")))
    kind, value = want.split("=", 1)
    hit = [d for d, t in images.items() if (d if kind == "imageDigest" else t) == value]
    if not hit: sys.stderr.write("ImageNotFoundException\\n"); sys.exit(254)
    print(hit[0] if "--query" in a else json.dumps({{"imageDetails": [{{"imageDigest": hit[0]}}]}})); sys.exit(0)
if "batch-get-image" in a:
    if {denied!r}: sys.stderr.write("AccessDeniedException\\n"); sys.exit(254)
    images = json.load(open({str(state)!r}))
    digest = next(x.split("=", 1)[1] for x in a if x.startswith("imageDigest="))
    print(digest + "\\t" + {media_type!r} if digest in images else "None"); sys.exit(0)
sys.exit(99)
""")
    (bin_ / "docker").write_text(f"""#!/usr/bin/env python3
import json, sys, shutil
from pathlib import Path
a = sys.argv[1:]
open({str(log)!r}, "a").write("docker " + " ".join(a) + "\\n")
context_file = Path({str(context_file)!r})
if a[0] == "build": context_file.write_text(a[-1])
if a[0] == "cp" and a[1].startswith("fakectr:/etc/litellm/"):
    shutil.copyfile(Path(context_file.read_text()) / a[1].rsplit("/", 1)[-1], a[2])
if a[0] == "login": sys.stdin.read()
if a[0] == "push":
    if {push_exit!r}: sys.exit({push_exit!r})
    tag = a[-1].rsplit(":", 1)[1]
    images = json.load(open({str(state)!r})); images[{pushed!r}] = tag
    json.dump(images, open({str(state)!r}, "w"))
    print(tag + ": digest: " + {pushed!r} + " size: 4833")
if a[0] == "create": print("fakectr")
if a[:2] == ["image", "inspect"]:
    print("sha256:local-id")
""")
    for f in bin_.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    return {**env, "PATH": f"{bin_}{os.pathsep}{env['PATH']}", "DOCKER": str(bin_ / "docker")}, log


def evaluate(template: Path) -> dict:
    """The few expressions ecr.tf and ecs.tf need to name the image, from the template's own files."""
    record = json.loads((template / RECORD).read_text()) if (template / RECORD).is_file() else {}
    pin = json.loads((template / "runtime" / "litellm-upstream.json").read_text())
    v = {"data.aws_region.current.region": "us-east-1", "data.aws_caller_identity.current.account_id": "111122223333",
         "aws_ecr_repository.litellm.repository_url": f"{REGISTRY}/gw-litellm", "aws_ecr_repository.litellm.name": "gw-litellm",
         "local.image_tag": source_tag(template), "local.runtime_dir": str(template / "runtime"),
         **{f"local.upstream.{k}": x for k, x in pin.items() if isinstance(x, str)},
         **{f"local.release.{k}": x for k, x in record.items()}}
    v["local.overlay_image"] = f"{REGISTRY}/{record.get('repository')}@{record.get('digest')}"
    return v


def fill(text: str, values: dict) -> str:
    return re.sub(r"\$\{([^}]+)\}", lambda m: str(values[m.group(1).strip()]), text)


def provision(template: Path, env: dict):
    command = re.search(r"command\s*=\s*<<-EOT\n(.*?)\n\s*EOT\n", (template / MODULE / "ecr.tf").read_text(), re.S).group(1)
    return subprocess.run(["/bin/sh", "-c", fill(command, evaluate(template))], capture_output=True, text=True, env=env)


def task_image(template: Path) -> str:
    """What the task definition runs, as ecs.tf writes it."""
    expr = re.search(r'^\s*image\s*=\s*(.+)$', (template / MODULE / "ecs.tf").read_text(), re.M).group(1).strip()
    return fill(expr[1:-1], evaluate(template)) if expr.startswith('"') else evaluate(template)[expr]


# ----------------------------------------------------------------------------- the reviewer's attack


def test_an_image_planted_under_the_predicted_tag_is_never_accepted_or_run(template, tmp_path):
    """Review F6: another build with ecr rights pushes its image under the tag anybody can compute from git."""
    release(template)
    env, log = stub_registry(tmp_path, images={PLANTED: source_tag(template)})
    r = provision(template, env)
    assert r.returncode != 0, f"the planted image was accepted: {r.stdout}"
    assert "docker" not in log.read_text()
    assert task_image(template).endswith("@" + RELEASED)  # ECS could not resolve to the planted bytes either


def test_the_released_digest_is_accepted_whatever_else_is_in_the_registry(template, tmp_path):
    release(template)
    env, log = stub_registry(tmp_path, images={PLANTED: source_tag(template), RELEASED: "any-label"})
    for _ in range(2):  # a repeat deployment is the same read-only check
        r = provision(template, env)
        assert r.returncode == 0, r.stderr
    calls = log.read_text()
    assert f"imageDigest={RELEASED}" in calls and "imageTag=" not in calls
    assert "docker" not in calls and "put-image" not in calls  # a template build neither builds nor pushes this image


@pytest.mark.parametrize("registry", [{"images": {}}, {"images": {RELEASED: "x"}, "denied": True}], ids=["not-published-here", "permission-denied"])
def test_an_image_that_cannot_be_confirmed_stops_the_deploy(template, tmp_path, registry):
    release(template)
    env, log = stub_registry(tmp_path, **registry)
    r = provision(template, env)
    assert r.returncode != 0 and RELEASED in r.stderr
    assert "docker" not in log.read_text()


def test_the_task_definition_names_a_digest_and_no_tag(template):
    release(template)
    assert task_image(template) == f"{REGISTRY}/ck-secure-litellm-overlay@{RELEASED}"


# ----------------------------------------------------------------------------- the release record


def test_the_record_is_bound_to_the_reviewed_sources(template):
    from secure import litellm_pin

    release(template)
    assert litellm_pin.released_overlay(template) == ("ck-secure-litellm-overlay", source_tag(template), RELEASED)
    module = template / "runtime" / "ck_secure_guardrails.py"
    module.write_text(module.read_text() + "\n# changed\n")
    with pytest.raises(litellm_pin.PinError) as e:
        litellm_pin.released_overlay(template)
    assert e.value.code == "overlay_release_stale"


@pytest.mark.parametrize("digest", ["", None, "latest", "sha256:1a1a", "sha256:" + "AA" * 32, RELEASED + "\n"])
def test_a_record_without_an_exact_digest_is_not_a_release(template, digest):
    from secure import litellm_pin

    release(template, digest=digest)
    with pytest.raises(litellm_pin.PinError) as e:
        litellm_pin.released_overlay(template)
    assert e.value.code == "overlay_not_released"


def test_a_missing_or_malformed_record_is_not_a_release(template):
    from secure import litellm_pin

    for text in (None, "not json", "[]", json.dumps({"digest": RELEASED, "source_tag": "x", "repository": "Bad Repo:tag"})):
        (template / RECORD).unlink(missing_ok=True)
        if text is not None:
            (template / RECORD).write_text(text)
        with pytest.raises(litellm_pin.PinError):
            litellm_pin.released_overlay(template)


def test_the_committed_record_is_either_a_release_of_these_sources_or_no_release():
    """Whoever changes the runtime must release again (or clear the digest): a stale record is never committed."""
    from secure import litellm_pin

    record = json.loads((TEMPLATE / RECORD).read_text())
    assert record["source_tag"] == source_tag(TEMPLATE)
    if record["digest"]:
        assert litellm_pin.released_overlay(TEMPLATE)[2] == record["digest"]


# ----------------------------------------------------------------------------- readback: bytes, not labels


@pytest.mark.parametrize("image,verdict", [
    (f"{REGISTRY}/ck-secure-litellm-overlay@{RELEASED}", "matches"),
    (f"{REGISTRY}/ck-secure-litellm-overlay:label@{RELEASED}", "matches"),
    (f"{REGISTRY}/ck-secure-litellm-overlay@{PLANTED}", "mismatch"),
    (f"{REGISTRY}/gw-litellm:TAG", "mismatch"),
    (f"{REGISTRY}/gw-litellm:TAG@sha256:1a1a", "mismatch"),
    ("", "unknown"),
], ids=["digest", "tag-and-digest", "other-digest", "expected-tag-only", "malformed-digest", "no-image"])
def test_readback_compares_the_running_digest(template, image, verdict):
    from secure import guardrails as sg

    release(template)
    image = image.replace("TAG", source_tag(template))

    class Ecs:
        def describe_services(self, **_):
            return {"services": [{"deployments": [{"status": "PRIMARY", "taskDefinition": "td", "rolloutState": "COMPLETED", "runningCount": 1, "desiredCount": 1}]}]}

        def describe_task_definition(self, **_):
            return {"taskDefinition": {"containerDefinitions": [{"name": "litellm", "image": image}]}}

    obs = sg.runtime_observation(Ecs(), SimpleNamespace(cluster_arn="c", service_arn="s"), RELEASED, None)
    assert obs["image"] == verdict


# ----------------------------------------------------------------------------- the release script


def release_repo(tmp_path: Path, template: Path) -> Path:
    root = tmp_path / "repo"
    cp = root / "platform" / "control_plane"
    shutil.copytree(template, cp / "templates" / "llm-gateway")
    (cp / "backend" / "src" / "secure").mkdir(parents=True)
    shutil.copytree(BACKEND / "scripts", cp / "backend" / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(BACKEND / "src" / "secure" / "litellm_pin.py", cp / "backend" / "src" / "secure")
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "-A", "-f"], ["-c", "core.hooksPath=/dev/null", "commit", "-qm", "t"]):
        subprocess.run(git + args, check=True, capture_output=True)
    return cp


def run_release(tmp_path, template, *regions, **registry):
    cp = release_repo(tmp_path, template)
    env, log = stub_registry(tmp_path, **{"images": {}, **registry})
    r = subprocess.run(["bash", str(cp / "backend" / "scripts" / RELEASE_SCRIPT.name), *(regions or ("us-east-1",))], capture_output=True, text=True, env=env)
    return r, log.read_text().splitlines(), json.loads((cp / "templates" / "llm-gateway" / RECORD).read_text())


def test_a_release_pushes_the_verified_image_and_records_the_digest_docker_reported(template, tmp_path):
    r, calls, record = run_release(tmp_path, template, images={PLANTED: source_tag(template)})
    assert r.returncode == 0, r.stderr
    assert record == {"repository": "ck-secure-litellm-overlay", "source_tag": source_tag(template), "digest": RELEASED}
    kinds = [c.split()[1] for c in calls if c.startswith("docker ")]
    assert kinds.index("build") < kinds.index("start") < kinds.index("push") and kinds.count("build") == 1  # what was probed is what is pushed
    assert any(c.startswith("docker push --platform linux/amd64 ") for c in calls)
    assert not [c for c in calls if "imageTag=" in c]  # the digest never comes from looking a tag up


def test_a_failed_probe_releases_nothing(template, tmp_path):
    cp = release_repo(tmp_path, template)
    env, log = stub_registry(tmp_path, images={})
    docker = tmp_path / "bin" / "docker"
    docker.write_text(docker.read_text().replace('if a[0] == "login"', 'if a[0] == "start": sys.exit(1)\nif a[0] == "login"'))
    before = (cp / "templates" / "llm-gateway" / RECORD).read_text()
    r = subprocess.run(["bash", str(cp / "backend" / "scripts" / RELEASE_SCRIPT.name), "us-east-1"], capture_output=True, text=True, env=env)
    assert r.returncode != 0 and " push " not in log.read_text()
    assert (cp / "templates" / "llm-gateway" / RECORD).read_text() == before


@pytest.mark.parametrize("registry", [
    {"push_exit": 1},
    {"denied": True},
    {"media_type": "application/vnd.oci.image.index.v1+json"},
], ids=["push-refused", "lookup-refused", "image-index"])
def test_a_failed_release_preserves_the_previous_record(template, tmp_path, registry):
    prior = release(template, digest="sha256:" + "2a" * 32)
    r, _, record = run_release(tmp_path, template, **registry)
    assert r.returncode != 0 and record == prior


def test_a_release_covers_every_region_named(template, tmp_path):
    r, calls, _ = run_release(tmp_path, template, "us-east-1", "eu-west-1")
    assert r.returncode == 0, r.stderr
    pushes = [c.split()[-1].split("/")[0] for c in calls if c.startswith("docker push ")]
    assert pushes == [REGISTRY, REGISTRY.replace("us-east-1", "eu-west-1")]


# ----------------------------------------------------------------------------- who may push


def test_only_release_principals_push_and_the_shared_build_role_cannot_tamper():
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda loader, suffix, node: {suffix: loader.construct_scalar(node)})
    cfn = yaml.load(REPOSITORY_CFN.read_text(), Loader)
    repo = cfn["Resources"]["Repository"]
    p = repo["Properties"]
    assert p["ImageTagMutability"] == "IMMUTABLE" and repo["DeletionPolicy"] == "Retain"
    by_sid = {s["Sid"]: s for s in p["RepositoryPolicyText"]["Statement"]}
    push, tamper = by_sid["OnlyReleasePrincipalsPush"], by_sid["SharedBuildRoleCannotTamper"]
    assert push["Effect"] == tamper["Effect"] == "Deny" and push["Principal"] == tamper["Principal"] == "*"
    assert push["Condition"] == {"ArnNotLike": {"aws:PrincipalArn": {"Ref": "ReleasePrincipalArns"}}}
    assert tamper["Condition"] == {"ArnLike": {"aws:PrincipalArn": {"Ref": "SharedBuildRoleArns"}}}
    assert {"ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload"} <= set(push["Action"])
    assert {"ecr:SetRepositoryPolicy", "ecr:DeleteRepositoryPolicy", "ecr:DeleteRepository", "ecr:BatchDeleteImage",
            "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy"} <= set(tamper["Action"])
    assert cfn["Parameters"]["RepositoryName"]["Default"] == json.loads((TEMPLATE / RECORD).read_text())["repository"]


# ----------------------------------------------------------------------------- the API refuses before anybody approves


@pytest.fixture
def world(monkeypatch):
    from moto import mock_aws

    for k, v in {"AWS_DEFAULT_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"}.items():
        monkeypatch.setenv(k, v)
    from secure_alt_deploy_world import World

    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform()
        yield w


def _requests(world):
    headers = lambda key: {"x-test-principal": "alice@example.com", "Idempotency-Key": key}  # noqa: E731
    return {
        "create": lambda: world.post("create", {"project_name": "gw"}, key="idem-f6-create", template_id="llm-gateway"),
        "llm_gateway": lambda: world.post("llm_gateway", key="idem-f6-gateway"),
        "redeploy": lambda: world.http.post("/deployments/gw-1/redeploy", headers=headers("idem-f6-redeploy")),
    }


def _use_template(monkeypatch, template):
    from api.routes import deployments
    from core.config import settings
    from services.template_catalog import TemplateCatalog

    root = template.parent / "templates"
    root.mkdir()
    shutil.move(template, root / "llm-gateway")
    catalog = TemplateCatalog(templates_dir=str(root))
    monkeypatch.setattr(deployments, "get_catalog", lambda: catalog)
    monkeypatch.setattr(settings, "TEMPLATES_DIR", str(root))              # the platform's own templates


@pytest.mark.parametrize("op", ["create", "llm_gateway", "redeploy"])
def test_a_gateway_deploy_without_a_released_image_is_refused_before_approval(world, template, monkeypatch, op):
    release(template, digest="")
    _use_template(monkeypatch, template)
    r = _requests(world)[op]()
    assert r.status_code == 409 and r.json()["detail"]["code"] == "overlay_not_released", r.text
    assert world.approval_rows() == [] and world.writes() == []


@pytest.mark.parametrize("op", ["create", "llm_gateway", "redeploy"])
def test_a_gateway_deploy_with_a_released_image_goes_to_approval(world, template, monkeypatch, op):
    release(template)
    _use_template(monkeypatch, template)
    r = _requests(world)[op]()
    assert r.status_code == 202, r.text
    assert len(world.approval_rows()) == 1 and world.effects() == []


def test_a_release_changed_after_approval_does_not_run(world, template, monkeypatch):
    """Whoever approved the deploy approved one digest: another one needs another approval."""
    from api.routes import deployments

    release(template)
    _use_template(monkeypatch, template)
    assert _requests(world)["redeploy"]().status_code == 202
    release(Path(deployments.get_catalog().get_template("llm-gateway").path), digest=PLANTED)
    r = world.approve()
    assert world.effects() == [], r.text
    assert world.approval_rows()[0].get("execution_state") != "succeeded"


def test_a_gateway_can_be_destroyed_without_a_released_image(world, template, monkeypatch):
    release(template, digest="")
    _use_template(monkeypatch, template)
    r = world.http.post("/deployments/gw-1/destroy", headers={"x-test-principal": "alice@example.com", "Idempotency-Key": "idem-f6-destroy"})
    assert r.status_code == 202, r.text
    assert "overlay" not in r.text
