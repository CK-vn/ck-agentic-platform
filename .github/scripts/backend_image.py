#!/usr/bin/env python3
"""Keep the backend image that CI built and started, with proof of what is in the file.

    backend_image.py prepare --out DIR                              # before the build: the exact inputs
    backend_image.py export  --out DIR --image TAG --container NAME  # after the image answered /ping

`prepare` requires a clean checkout, because the whole checkout is the build context, and records
the commit, its tree and the git object of everything the Dockerfile copies.
`export` accepts only the image that the checked container ran. It saves the image and then reads
the saved file itself: the config and every layer must hash to what Docker reported before.

It never pushes and needs no credentials. It does not prove that the image follows from the commit
alone: base images, Debian packages and the AWS CLI come from the network at build time.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import zlib
from pathlib import Path

import worker_image as wi
from worker_image import Refused

DOCKERFILE = "platform/control_plane/backend/Dockerfile"
REQUIREMENTS = tuple(f"platform/control_plane/backend/requirements.{ext}" for ext in ("txt", "lock"))
ARCHIVE = "backend-image.tar.gz"
SMALL = 4 << 20  # configs and manifests; anything larger is a layer and is only hashed


# --- the inputs


def copied_paths(dockerfile: str) -> list[str]:
    """Sources of every COPY from the build context, in order and without repeats."""
    found = []
    if re.search(r"^ADD\b", dockerfile, re.M):
        raise Refused("the Dockerfile uses ADD; record what it adds first")
    for line in re.findall(r"^COPY[ \t]+(.+)$", dockerfile, re.M):
        words = line.split()
        if any(w.startswith("--from=") for w in words):
            continue
        if any(w.startswith(("--", "[")) or "*" in w or w.endswith("\\") for w in words):
            raise Refused(f"cannot tell what this copies: COPY {line}")
        found += [w.rstrip("/") for w in words[:-1]]
    return list(dict.fromkeys(found))


def prepare() -> dict:
    dirty = wi.text("git", "status", "--porcelain", "--ignored", "--untracked-files=all")
    if dirty:
        raise Refused(f"the checkout is not exactly the commit:\n{dirty[:500]}")
    sha = wi.text("git", "rev-parse", "HEAD")
    dockerfile = wi.run("git", "show", f"{sha}:{DOCKERFILE}").decode()
    paths = [DOCKERFILE, ".dockerignore", *REQUIREMENTS, *copied_paths(dockerfile)]
    return {
        "commit": sha, "tree": wi.text("git", "rev-parse", f"{sha}^{{tree}}"),
        "git_objects": {p: wi.text("git", "rev-parse", f"{sha}:{p}") for p in paths},
        "sha256": {p: hashlib.sha256(wi.run("git", "show", f"{sha}:{p}")).hexdigest() for p in (DOCKERFILE, *REQUIREMENTS)},
    }


# --- the file


def read_archive(path: Path) -> tuple[dict[str, str], dict[str, bytes]]:
    """(file name -> sha256, small file name -> content). Reads to the end, so gzip checks its own sum."""
    hashes, small = {}, {}
    try:
        with gzip.open(path) as stream:
            with tarfile.open(fileobj=stream, mode="r|") as tar:
                for member in tar:
                    if member.isdir():
                        continue
                    if not member.isfile() or member.name in hashes:
                        raise Refused(f"the archive has a link or a repeated name: {member.name}")
                    source, digest, kept = tar.extractfile(member), hashlib.sha256(), []
                    while chunk := source.read(1 << 20):
                        digest.update(chunk)
                        if member.size <= SMALL:
                            kept.append(chunk)
                    hashes[member.name] = digest.hexdigest()
                    if member.size <= SMALL:
                        small[member.name] = b"".join(kept)
            while stream.read(1 << 20):
                pass
    except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        raise Refused(f"the archive cannot be read: {exc}") from None
    return hashes, small


def verify_archive(path: Path, image: dict) -> None:
    """The file holds exactly the image `image` describes, shown by hashes and not by loading it."""
    hashes, small = read_archive(path)
    for name, digest in hashes.items():
        if name.startswith("blobs/sha256/") and name != f"blobs/sha256/{digest}":
            raise Refused(f"the content of {name} is {digest}")
    try:
        (entry,) = json.loads(small["manifest.json"])
        config = json.loads(small[entry["Config"]])
        layers = [f"sha256:{hashes[name]}" for name in entry["Layers"]]
        if f"sha256:{hashes[entry['Config']]}" != image["id"]:
            raise Refused(f"the config in the archive is sha256:{hashes[entry['Config']]}, the image is {image['id']}")
        if not image["layers"] or config["rootfs"]["diff_ids"] != image["layers"]:
            raise Refused("the config in the archive lists other layers than the image has")
        if layers != image["layers"]:
            raise Refused("a layer in the archive is not the image's")
        if "index.json" in small:  # the same image again, for tools that read the OCI layout
            (top,) = json.loads(small["index.json"])["manifests"]
            manifest = json.loads(small["blobs/" + top["digest"].replace(":", "/")])
            if manifest["config"]["digest"] != image["id"] or [x["digest"] for x in manifest["layers"]] != image["layers"]:
                raise Refused("index.json in the archive names another image")
    except (KeyError, ValueError, TypeError) as exc:
        raise Refused(f"the archive is not one complete image: {type(exc).__name__} {exc}") from None


def save(image_id: str, tag: str, archive: Path) -> dict:
    tar_hash = hashlib.sha256()
    with archive.open("wb") as fh, subprocess.Popen(["docker", "save", tag], stdout=subprocess.PIPE) as docker:
        with subprocess.Popen(["gzip", "-n", "-6"], stdin=subprocess.PIPE, stdout=fh) as gz:
            while chunk := docker.stdout.read(1 << 20):
                tar_hash.update(chunk)
                gz.stdin.write(chunk)
    if docker.returncode or gz.returncode:
        raise Refused(f"saving {image_id} failed: docker {docker.returncode}, gzip {gz.returncode}")
    with archive.open("rb") as fh:
        gz_hash = hashlib.file_digest(fh, "sha256").hexdigest()
    return {"file": archive.name, "loads_as": tag, "size": archive.stat().st_size, "sha256": gz_hash,
            "sha256_uncompressed": tar_hash.hexdigest()}


def export(tag: str, container: str, out: Path) -> dict:
    inputs = json.loads((out / "inputs.json").read_text())
    sha = inputs["commit"]
    if wi.text("git", "rev-parse", "HEAD") != sha:
        raise Refused("the checkout moved after the build")
    if (out / "smoke.exit").read_text().strip() != "0":
        raise Refused("the image did not answer /ping")
    image = wi.image_facts(tag)
    ran = wi.text("docker", "container", "inspect", "--format", "{{.Image}}", container)
    if ran != image["id"]:
        raise Refused(f"the checked container ran {ran}, not {image['id']}")
    server = json.loads(wi.run("docker", "version", "--format", "{{json .Server}}"))
    wi.check_native(os.uname().machine, (server["Os"], server["Arch"]), image)
    if image["revision"] != sha:
        raise Refused(f"the image is labelled {image['revision']}, not {sha}")
    bases = sorted(set(re.findall(r"\bFROM (\S+@sha256:[0-9a-f]{64})", (out / "build.log").read_text())))
    if not bases:
        raise Refused("the build log does not say which base image was used")

    archive = out / ARCHIVE
    try:
        saved = save(image["id"], tag, archive)
        verify_archive(archive, image)
    except Refused:
        archive.unlink(missing_ok=True)  # never leave a file that did not pass
        raise
    return inputs | {
        "note": "Identity of this one build. Base images, Debian packages and the AWS CLI came from the network, so the commit "
                "alone does not determine the image. The registry digest exists only after a push.",
        "image": image, "base_images": bases, "archive": saved,
        "host": {"machine": os.uname().machine, "docker": server["Version"], "docker_platform": f"{server['Os']}/{server['Arch']}"},
        "run": {k: os.environ.get(f"GITHUB_{k.upper()}") for k in ("repository", "event_name", "ref", "run_id", "run_attempt")},
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=("prepare", "export"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--image")
    ap.add_argument("--container")
    args = ap.parse_args(argv)
    try:
        if args.command == "prepare":
            result, name = prepare(), "inputs.json"
            args.out.mkdir(parents=True)
        else:
            result, name = export(args.image, args.container, args.out), "identity.json"
        (args.out / name).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps(result, indent=2, sort_keys=True))
    except Refused as exc:
        print(f"::error title=Backend image::{str(exc).splitlines()[0]}")
        print(exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
