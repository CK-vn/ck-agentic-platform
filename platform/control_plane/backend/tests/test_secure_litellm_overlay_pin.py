"""Secure review R3: the gateway image production builds is the exact upstream image that was reviewed.

One pin, `templates/llm-gateway/runtime/litellm-upstream.json`, decides the bytes. These tests run the REAL
provisioner script out of `modules/litellm/ecr.tf` and the REAL `verify-litellm-overlay-image.sh` against a
recording `docker`/`aws` (the only fakes), and compare the base image each one would build FROM. Nothing here
builds an image: the image proof is the verifier itself, run with a Docker daemon.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent.parent
CONTROL_PLANE = BACKEND.parent
TEMPLATE = CONTROL_PLANE / "templates" / "llm-gateway"
SCRIPTS = BACKEND / "scripts"
PIN = "runtime/litellm-upstream.json"
ECR = "iac/terraform/modules/litellm/ecr.tf"
#: The reviewed release, written out once here on purpose: moving the pin must be a visible, reviewed test change.
REVIEWED_VERSION = "v1.106.6"
REVIEWED_DIGEST = "sha256:7ef0e78fe00ad5ea7ea45666cc1d1f02cb7076aee69091543bf397de52db33ce"
REVIEWED_BASE = f"ghcr.io/berriai/litellm-database:{REVIEWED_VERSION}@{REVIEWED_DIGEST}"
OTHER_DIGEST = "sha256:" + "ab" * 32
REPO_URL = "111122223333.dkr.ecr.us-east-1.amazonaws.com/gw-litellm"

pytestmark = pytest.mark.skipif(not TEMPLATE.is_dir() or not SCRIPTS.is_dir(), reason="needs a host checkout")


@pytest.fixture
def template(tmp_path):
    dst = tmp_path / "template"
    shutil.copytree(TEMPLATE, dst, ignore=shutil.ignore_patterns(".terraform*", "__pycache__", ".pytest_cache"))
    return dst


def set_pin(template: Path, **changes) -> None:
    path = template / PIN
    pin = json.loads(path.read_text())
    for k, v in changes.items():
        if v is None:
            pin.pop(k)
        else:
            pin[k] = v
    path.write_text(json.dumps(pin, indent=2) + "\n")


# ----------------------------------------------------------------------------- what Terraform computes and runs


def terraform_locals(template: Path) -> dict:
    """Evaluate the image identity from ecr.tf's own text: the files it hashes, in its order, and its tag expression."""
    text = (template / ECR).read_text()
    files = re.findall(r'filesha256\("\$\{local\.runtime_dir\}/([^"]+)"\)', text)
    assert files, "ecr.tf hashes no runtime file"
    inner = "".join(hashlib.sha256((template / "runtime" / f).read_bytes()).hexdigest() for f in files)
    values = {"var.litellm_version": REVIEWED_VERSION, "local.runtime_dir": str(template / "runtime"),
              "local.runtime_sha": hashlib.sha256(inner.encode()).hexdigest()[:12],
              "aws_ecr_repository.litellm.repository_url": REPO_URL, "aws_ecr_repository.litellm.name": "gw-litellm",
              "data.aws_region.current.region": "us-east-1", "data.aws_caller_identity.current.account_id": "111122223333"}
    if (template / PIN).is_file():
        values.update({f"local.upstream.{k}": v for k, v in json.loads((template / PIN).read_text()).items() if isinstance(v, str)})
    expr = re.search(r'^\s*image_tag\s*=\s*"(.*-ck-.*)"\s*$', text, re.M).group(1)
    values["local.image_tag"] = interpolate(expr, values)
    return values


def interpolate(text: str, values: dict) -> str:
    return re.sub(r"\$\{([^}]+)\}", lambda m: values[m.group(1).strip()], text)  # KeyError: an expression this test does not model


def fake_cli(tmp_path: Path, *, tag_exists: bool = False, push: int = 0) -> tuple:
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    log.write_text("")
    (bin_ / "docker").write_text(f"""#!/bin/sh
echo "docker $*" >> {log}
case "$1" in
  image) echo "id=sha256:fake" ;;
  create) echo fakectr ;;
  login) cat >/dev/null ;;
  push) exit {push} ;;
esac
exit 0
""")
    (bin_ / "aws").write_text(f"""#!/bin/sh
echo "aws $*" >> {log}
case "$*" in
  *describe-images*) exit {0 if tag_exists else 254} ;;
esac
echo test-only
""")
    for f in bin_.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "DOCKER": str(bin_ / "docker")}
    return env, log


def production_build(template: Path, tmp_path: Path, **kw):
    """Run the push_image provisioner exactly as Terraform would hand it to the shell."""
    command = re.search(r"command\s*=\s*<<-EOT\n(.*?)\n\s*EOT\n", (template / ECR).read_text(), re.S).group(1)
    env, log = fake_cli(tmp_path, **kw)
    r = subprocess.run(["/bin/sh", "-c", interpolate(command, terraform_locals(template))], capture_output=True, text=True, env=env)
    return r, log.read_text().splitlines()


def base_image(build_line: str, dockerfile: Path) -> str:
    """The FROM reference this `docker build` resolves to. An unset ARG resolves to nothing, as Docker does it."""
    args = dict(a.split("=", 1) for a in re.findall(r"--build-arg (\S+)", build_line))
    (ref,) = re.findall(r"^FROM (\S+)", dockerfile.read_text(), re.M)
    return re.sub(r"\$([A-Z_]+)", lambda m: args.get(m.group(1), ""), ref)


def builds(calls: list) -> list:
    return [c for c in calls if c.startswith("docker build ")]


# ----------------------------------------------------------------------------- the verifier, in a repository of its own


def verifier_repo(tmp_path: Path, template: Path) -> Path:
    """The working tree's verifier + runtime files, committed to a throwaway repository (the verifier reads git refs only)."""
    root = tmp_path / "repo"
    cp = root / "platform" / "control_plane"
    shutil.copytree(template / "runtime", cp / "templates" / "llm-gateway" / "runtime")
    (cp / "backend" / "scripts").mkdir(parents=True)
    (cp / "backend" / "src" / "secure").mkdir(parents=True)
    for f in ("verify-litellm-overlay-image.sh", "litellm_overlay_probe.py"):
        shutil.copy(SCRIPTS / f, cp / "backend" / "scripts" / f)
    reader = BACKEND / "src" / "secure" / "litellm_pin.py"
    if reader.is_file():
        shutil.copy(reader, cp / "backend" / "src" / "secure" / reader.name)
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "-A", "-f"], ["-c", "core.hooksPath=/dev/null", "commit", "-qm", "t"]):
        subprocess.run(git + args, check=True, capture_output=True)
    return cp / "backend" / "scripts" / "verify-litellm-overlay-image.sh"


def verifier_build(template: Path, tmp_path: Path, args=(), **extra_env):
    script = verifier_repo(tmp_path, template)
    env, log = fake_cli(tmp_path)
    r = subprocess.run(["bash", str(script), *args], capture_output=True, text=True, env={**env, **extra_env})
    return r, log.read_text().splitlines()


# ----------------------------------------------------------------------------- one pin, same bytes everywhere


def test_production_and_the_verifier_build_from_the_same_reviewed_digest(template, tmp_path):
    prod, prod_calls = production_build(template, tmp_path)
    assert prod.returncode == 0, prod.stderr
    (prod_line,) = builds(prod_calls)
    ver, ver_calls = verifier_build(template, tmp_path)
    assert ver.returncode == 0, ver.stderr
    (ver_line,) = builds(ver_calls)
    dockerfile = template / "runtime" / "Dockerfile"
    assert base_image(prod_line, dockerfile) == base_image(ver_line, dockerfile) == REVIEWED_BASE
    assert "--platform linux/amd64" in prod_line and "--platform linux/amd64" in ver_line


def test_production_follows_a_new_reviewed_digest_and_so_does_the_verifier(template, tmp_path):
    set_pin(template, digest=OTHER_DIGEST)
    _, prod_calls = production_build(template, tmp_path)
    _, ver_calls = verifier_build(template, tmp_path)
    dockerfile = template / "runtime" / "Dockerfile"
    assert {base_image(builds(c)[0], dockerfile) for c in (prod_calls, ver_calls)} == {REVIEWED_BASE.replace(REVIEWED_DIGEST, OTHER_DIGEST)}


def test_the_expected_tag_is_the_tag_terraform_pushes_and_the_verifier_names(template, tmp_path):
    from secure import guardrails as sg

    tag = sg.expected_image_tag(str(template), REVIEWED_VERSION)
    assert tag == terraform_locals(template)["local.image_tag"]
    _, calls = production_build(template, tmp_path)
    assert f"docker push {REPO_URL}:{tag}" in calls
    ver, _ = verifier_build(template, tmp_path)
    assert f"production image tag = {tag}" in ver.stdout


def test_a_new_upstream_digest_is_a_new_tag_everywhere(template):
    from secure import guardrails as sg

    before = sg.expected_image_tag(str(template), REVIEWED_VERSION), terraform_locals(template)["local.image_tag"]
    set_pin(template, digest=OTHER_DIGEST)
    after = sg.expected_image_tag(str(template), REVIEWED_VERSION), terraform_locals(template)["local.image_tag"]
    assert before[0] == before[1] and after[0] == after[1] and before[0] != after[0]


def test_the_digest_is_written_in_the_pin_and_nowhere_else():
    pin = json.loads((TEMPLATE / PIN).read_text())
    assert (pin["version"], pin["digest"]) == (REVIEWED_VERSION, REVIEWED_DIGEST)
    assert re.findall(r"^FROM (\S+?):", (TEMPLATE / "runtime" / "Dockerfile").read_text(), re.M) == [pin["image"]]
    for consumer in (TEMPLATE / "runtime" / "Dockerfile", TEMPLATE / "runtime" / "ck_secure_guardrails.py", TEMPLATE / ECR,
                     SCRIPTS / "verify-litellm-overlay-image.sh", SCRIPTS / "litellm_overlay_probe.py",
                     BACKEND / "src" / "secure" / "guardrails.py", BACKEND / "src" / "secure" / "litellm_pin.py"):
        assert not re.search(r"sha256:[0-9a-f]{64}|\b[0-9a-f]{64}\b", consumer.read_text()), f"{consumer.name} carries its own digest"


# ----------------------------------------------------------------------------- mutable, missing, mismatched pins


BAD_PINS = {
    "no-digest": {"digest": None}, "tag-as-digest": {"digest": "v1.106.6"}, "empty-digest": {"digest": ""},
    "short-digest": {"digest": "sha256:7ef0e78f"}, "uppercase-digest": {"digest": "sha256:" + "AB" * 32},
    "digest-with-suffix": {"digest": OTHER_DIGEST + "\n"}, "floating-version": {"version": "main-latest"},
    "no-version": {"version": None}, "sdk-of-another-release": {"sdk_version": "1.106.5"},
    "another-image": {"image": "ghcr.io/berriai/litellm"}, "no-sdk-bytes": {"sdk_files_sha256": None}, "empty-sdk-bytes": {"sdk_files_sha256": {}},
}


@pytest.mark.parametrize("change", BAD_PINS.values(), ids=BAD_PINS.keys())
def test_a_mutable_or_incomplete_pin_has_no_expected_tag_and_is_never_verified(template, tmp_path, change):
    from secure import guardrails as sg

    set_pin(template, **change)
    with pytest.raises(ValueError):
        sg.expected_image_tag(str(template), REVIEWED_VERSION)
    r, calls = verifier_build(template, tmp_path)
    assert r.returncode == 2 and "pin" in r.stderr and builds(calls) == []


def test_a_missing_pin_is_refused(template, tmp_path):
    from secure import guardrails as sg

    (template / PIN).unlink()
    with pytest.raises((OSError, ValueError)):
        sg.expected_image_tag(str(template), REVIEWED_VERSION)
    r, calls = verifier_build(template, tmp_path)
    assert r.returncode == 2 and builds(calls) == []


def test_a_version_other_than_the_pinned_one_is_refused(template):
    from secure import guardrails as sg

    with pytest.raises(ValueError):
        sg.expected_image_tag(str(template), "v1.106.5")


def test_the_verifier_cannot_be_pointed_at_other_bytes_than_the_ref_pins(template, tmp_path):
    r, calls = verifier_build(template, tmp_path, args=["--build-arg", f"LITELLM_DIGEST={OTHER_DIGEST}"],
                              LITELLM_VERSION="v9.9.9", LITELLM_DIGEST=OTHER_DIGEST)
    assert r.returncode == 0, r.stderr
    assert base_image(builds(calls)[0], template / "runtime" / "Dockerfile") == REVIEWED_BASE  # last --build-arg wins, as in Docker


def test_the_dockerfile_has_no_default_so_a_bare_tag_cannot_be_built():
    text = (TEMPLATE / "runtime" / "Dockerfile").read_text()
    assert re.findall(r"^ARG (.+)$", text, re.M) == ["LITELLM_VERSION", "LITELLM_DIGEST"]
    # Without the digest the reference ends in "@": invalid to Docker, never a silent pull of the tag.
    assert base_image("docker build --build-arg LITELLM_VERSION=v1.106.6 .", TEMPLATE / "runtime" / "Dockerfile").endswith(":v1.106.6@")


# ----------------------------------------------------------------------------- the pushed artifact is never overwritten


def test_the_destination_tag_is_immutable_and_the_digest_triggers_a_build():
    text = (TEMPLATE / ECR).read_text()
    assert re.findall(r'^\s*image_tag_mutability\s*=\s*"(\w+)"', text, re.M) == ["IMMUTABLE"]
    triggers = re.search(r"triggers\s*=\s*\{(.*?)\n\s*\}", text, re.S).group(1)
    assert re.search(r"digest\s*=\s*local\.upstream\.digest", triggers) and re.search(r"image_tag\s*=\s*local\.image_tag", triggers)


def test_a_redeploy_of_an_existing_tag_builds_and_pushes_nothing(template, tmp_path):
    r, calls = production_build(template, tmp_path, tag_exists=True)
    assert r.returncode == 0, r.stderr
    assert [c for c in calls if c.startswith("docker")] == []
    (look,) = calls
    assert "describe-images" in look and f"imageTag={terraform_locals(template)['local.image_tag']}" in look


def test_a_refused_push_fails_the_deploy(template, tmp_path):
    """If the lookup could not see an existing tag, ECR refuses the immutable tag and the apply must stop."""
    r, _ = production_build(template, tmp_path, push=1)
    assert r.returncode != 0
