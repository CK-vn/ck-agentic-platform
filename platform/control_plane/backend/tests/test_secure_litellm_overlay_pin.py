"""Secure review R3: the gateway image is built from the exact upstream image that was reviewed.

One pin, `templates/llm-gateway/runtime/litellm-upstream.json`, decides the bytes. There is one build, the verifier's:
`release-litellm-overlay.sh` pushes the image it checked, and a template build only runs a released digest
(test_secure_overlay_release.py, review F6). These tests run the REAL verifier against a recording `docker`. Nothing here
builds an image: the image proof is the verifier itself, run with a Docker daemon.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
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


# ----------------------------------------------------------------------------- what Terraform computes


def terraform_locals(template: Path) -> dict:
    """Evaluate the image identity from ecr.tf's own text: the files it hashes, in its order, and its tag expression."""
    text = (template / ECR).read_text()
    files = re.findall(r'filesha256\("\$\{local\.runtime_dir\}/([^"]+)"\)', text)
    assert files, "ecr.tf hashes no runtime file"
    inner = "".join(hashlib.sha256((template / "runtime" / f).read_bytes()).hexdigest() for f in files)
    values = {"var.litellm_version": REVIEWED_VERSION, "local.runtime_dir": str(template / "runtime"),
              "local.runtime_sha": hashlib.sha256(inner.encode()).hexdigest()[:12]}
    if (template / PIN).is_file():
        values.update({f"local.upstream.{k}": v for k, v in json.loads((template / PIN).read_text()).items() if isinstance(v, str)})
    expr = re.search(r'^\s*image_tag\s*=\s*"(.*-ck-.*)"\s*$', text, re.M).group(1)
    values["local.image_tag"] = interpolate(expr, values)
    return values


def interpolate(text: str, values: dict) -> str:
    return re.sub(r"\$\{([^}]+)\}", lambda m: values[m.group(1).strip()], text)  # KeyError: an expression this test does not model


def fake_cli(tmp_path: Path) -> tuple:
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    context_file = tmp_path / "build-context"
    log.write_text("")
    (bin_ / "docker").write_text(f"""#!/bin/sh
set -e
echo "docker $*" >> {log}
case "$1" in
  build)
    for arg do context="$arg"; done
    printf '%s\n' "$context" > "{context_file}" ;;
  cp)
    case "$2" in
      fakectr:/etc/litellm/*) cp "$(cat "{context_file}")/${{2##*/}}" "$3" ;;
    esac ;;
  image) echo "id=sha256:fake" ;;
  create) echo fakectr ;;
esac
exit 0
""")
    (bin_ / "docker").chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "DOCKER": str(bin_ / "docker")}
    return env, log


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


def test_the_one_build_starts_from_the_reviewed_digest(template, tmp_path):
    r, calls = verifier_build(template, tmp_path)
    assert r.returncode == 0, r.stderr
    (line,) = builds(calls)
    assert base_image(line, template / "runtime" / "Dockerfile") == REVIEWED_BASE and "--platform linux/amd64" in line


def test_a_template_build_neither_builds_nor_pushes_the_gateway_image():
    for tf in (TEMPLATE / "iac").rglob("*.tf"):
        assert not re.search(r"docker\s+(build|push|tag|login)|put-image", tf.read_text()), tf.name


def test_the_build_follows_a_new_reviewed_digest(template, tmp_path):
    set_pin(template, digest=OTHER_DIGEST)
    _, calls = verifier_build(template, tmp_path)
    assert base_image(builds(calls)[0], template / "runtime" / "Dockerfile") == REVIEWED_BASE.replace(REVIEWED_DIGEST, OTHER_DIGEST)


def test_the_source_tag_is_the_same_in_python_terraform_and_the_verifier(template, tmp_path):
    from secure import guardrails as sg

    tag = sg.expected_image_tag(str(template), REVIEWED_VERSION)
    assert tag == terraform_locals(template)["local.image_tag"]
    ver, calls = verifier_build(template, tmp_path)
    assert f"production image tag = {tag}" in ver.stdout
    dockerfile = (template / "runtime" / "Dockerfile").read_text()
    copied = re.search(r"^COPY (.+) /etc/litellm/$", dockerfile, re.M).group(1).split()
    inspected = {line.split()[2].rsplit("/", 1)[-1] for line in calls if line.startswith("docker cp fakectr:")}
    hashed = re.findall(r'filesha256\("\$\{local\.runtime_dir\}/([^"]+)"\)', (template / ECR).read_text())
    assert ver.returncode == 0 and inspected == set(copied) == set(hashed) - {"Dockerfile"}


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
