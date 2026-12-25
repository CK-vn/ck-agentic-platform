#!/usr/bin/env python3
"""Pick the commit, then prove and export the Secure worker image that the native check built.

    worker_image.py resolve                          # reads $SHA, $EVENT; writes sha/in_repository to $GITHUB_OUTPUT
    worker_image.py record --sha S --image TAG --evidence DIR
    worker_image.py export --image TAG --evidence DIR --out DIR

`record` runs after backend/scripts/verify-secure-worker-image.sh passed. It compares what is
inside the image with the commit: every source file, the lock file and the installed packages.
`export` saves that image, loads the file again and requires the same image back.

It never pushes and needs no credentials. The result identifies this one build. A build of the
same commit elsewhere has other digests, and this says nothing about it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

BACKEND = "platform/control_plane/backend"
SRC, LOCK, DOCKERFILE = f"{BACKEND}/src", f"{BACKEND}/requirements.lock", f"{BACKEND}/Dockerfile.secure-worker"
ARCHIVE = "secure-worker-image.tar.gz"
PLATFORM = ("linux", "amd64")


class Refused(Exception):
    """This commit or image is not what it must be."""


def run(*cmd: str) -> bytes:
    proc = subprocess.run(cmd, capture_output=True)
    if proc.returncode:
        raise Refused(f"`{' '.join(cmd[:3])}` failed: {proc.stderr.decode(errors='replace').strip()[-500:]}")
    return proc.stdout


def text(*cmd: str) -> str:
    return run(*cmd).decode().strip()


# --- the commit


def resolve(sha: str, event: str) -> dict[str, str]:
    """A full commit id. A manual run accepts only commits on a branch of this repository: GitHub
    also serves commits that exist only in a fork."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refused("sha must be a full 40-character lowercase commit SHA, not a branch or tag")
    if subprocess.run(["git", "cat-file", "-t", sha], capture_output=True, text=True).stdout.strip() != "commit":
        raise Refused(f"{sha} is not a commit in this checkout")
    ours = bool(text("git", "for-each-ref", f"--contains={sha}", "--format=%(refname)", "refs/remotes/origin/"))
    if event == "workflow_dispatch" and not ours:
        raise Refused(f"{sha} is on no branch of this repository")
    return {"sha": sha, "in_repository": str(ours).lower()}


# --- the image against the commit


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # noqa: S324 - git's object id


def tree_files(sha: str) -> dict[str, str]:
    """Path under src/ -> git blob id."""
    out = {}
    for line in run("git", "ls-tree", "-r", "-z", f"{sha}:{SRC}").decode().split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            out[path] = meta.split()[2]
    return out


def compare_source(expected: dict[str, str], found: dict[str, str]) -> list[str]:
    """`found` holds the image's files under the names that src/ uses at its top level."""
    problems = [f"missing from the image: {p}" for p in expected.keys() - found.keys()]
    problems += [f"not in the commit: {p}" for p in found.keys() - expected.keys()]
    problems += [f"differs from the commit: {p}" for p in expected.keys() & found.keys() if expected[p] != found[p]]
    return sorted(problems)


def normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_pins(lock: str) -> dict[str, str]:
    return {normal(n): v for n, v in re.findall(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)", lock, re.M)}


def compare_packages(pins: dict[str, str], installed: dict[str, str]) -> list[str]:
    return sorted(f"{n}: the lock has {pins.get(n)}, the image has {installed.get(n)}"
                  for n in pins.keys() | installed.keys() if pins.get(n) != installed.get(n))


def read_task_root(stream, tops: set[str]) -> tuple[dict[str, str], dict[str, str]]:
    """(source files -> blob id, installed distributions -> version) from a tar of /var/task."""
    files, packages = {}, {}
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            path = member.name.partition("/")[2]  # drop the leading `task/`
            top = path.split("/")[0]
            if top in tops and not member.isdir():
                data = member.linkname.encode() if member.issym() else tar.extractfile(member).read()
                files[path] = blob_id(data)
            elif re.fullmatch(r"[^/]+\.dist-info/METADATA", path):
                meta = tar.extractfile(member).read().decode(errors="replace")
                field = {k: re.search(rf"^{k}: *(\S+)", meta, re.M).group(1) for k in ("Name", "Version")}
                packages[normal(field["Name"])] = field["Version"]
    return files, packages


def read_image(image: str, tops: set[str]) -> tuple[bytes, dict[str, str], dict[str, str]]:
    container = text("docker", "create", "--network", "none", image)
    try:
        with subprocess.Popen(["docker", "cp", f"{container}:/opt/requirements.lock", "-"], stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                lock = tar.extractfile(next(iter(tar))).read()
        with subprocess.Popen(["docker", "cp", f"{container}:/var/task", "-"], stdout=subprocess.PIPE) as proc:
            files, packages = read_task_root(proc.stdout, tops)
        if proc.returncode:
            raise Refused("could not read /var/task from the image")
    finally:
        run("docker", "rm", "--force", container)
    return lock, files, packages


def image_facts(image: str) -> dict:
    info = json.loads(run("docker", "image", "inspect", image))[0]
    config = info["Config"]
    return {"id": info["Id"], "os": info["Os"], "architecture": info["Architecture"], "size": info["Size"],
            "layers": info["RootFS"]["Layers"], "cmd": config.get("Cmd"), "entrypoint": config.get("Entrypoint"),
            "revision": (config.get("Labels") or {}).get("org.opencontainers.image.revision")}


def check_native(machine: str, server: tuple[str, str], image: dict) -> None:
    if machine != "x86_64" or server != PLATFORM:
        raise Refused(f"not a native amd64 host: machine {machine}, Docker {'/'.join(server)}")
    if (image["os"], image["architecture"]) != PLATFORM:
        raise Refused(f"the image is {image['os']}/{image['architecture']}, not linux/amd64")


def check_harness(log: str, exit_code: str, sha: str) -> str:
    """The harness passed on the first try. Returns the base image it used, by digest. Its retry is
    for an emulator that crashes under amd64 emulation; here nothing is emulated."""
    if exit_code.strip() != "0":
        raise Refused(f"the harness exited {exit_code.strip()}")
    if re.search(r"^RETRY ", log, re.M):
        raise Refused("the Lambda runtime emulator crashed on a native host and was retried")
    if not re.search(rf"^OK: .*\({sha}, linux/amd64\)$", log, re.M):
        raise Refused(f"the harness did not report success for {sha}")
    base = re.search(r"^base image (\S+@sha256:[0-9a-f]{64})$", log, re.M)
    if not base:
        raise Refused("the base image is not pinned by digest")
    return base.group(1)


def record(sha: str, image: str, evidence: Path) -> dict:
    base = check_harness((evidence / "harness.log").read_text(), (evidence / "harness.exit").read_text(), sha)
    facts = image_facts(image)
    server = json.loads(run("docker", "version", "--format", "{{json .Server}}"))
    check_native(os.uname().machine, (server["Os"], server["Arch"]), facts)
    if facts["revision"] != sha:
        raise Refused(f"the image is labelled {facts['revision']}, not {sha}")

    expected, lock = tree_files(sha), run("git", "show", f"{sha}:{LOCK}")
    image_lock, files, packages = read_image(image, {p.split("/")[0] for p in expected})
    problems = compare_source(expected, files) + compare_packages(lock_pins(lock.decode()), packages)
    if image_lock != lock:
        problems.append("the lock file in the image is not the commit's")
    if problems:
        raise Refused(f"{len(problems)} differences between the image and {sha}:\n  " + "\n  ".join(problems[:20]))

    (evidence / "packages.txt").write_text("".join(f"{n}=={v}\n" for n, v in sorted(packages.items())))
    return {
        "note": "Identity of this one build. Another build of the same commit has other digests. The registry digest exists only after a push.",
        "commit": sha, "tree": text("git", "rev-parse", f"{sha}^{{tree}}"),
        "on_main": subprocess.run(["git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main"]).returncode == 0,
        "git_objects": {p: text("git", "rev-parse", f"{sha}:{p}") for p in (SRC, LOCK, DOCKERFILE)},
        "source_files": len(files), "packages": len(packages), "lock_sha256": hashlib.sha256(lock).hexdigest(),
        "base_image": base, "image": facts, "harness_commit": text("git", "rev-parse", "HEAD"),
        "host": {"machine": os.uname().machine, "kernel": os.uname().release, "docker": server["Version"],
                 "docker_platform": f"{server['Os']}/{server['Arch']}"},
        "run": {k: os.environ.get(f"GITHUB_{k.upper()}") for k in ("repository", "event_name", "run_id", "run_attempt")},
    }


# --- the file


def export(image: str, evidence: Path, out: Path) -> dict:
    """Save the recorded image as gzip, then load that file and require the same image back."""
    identity = json.loads((evidence / "identity.json").read_text())
    if image_facts(image) != identity["image"]:
        raise Refused("the image changed after it was recorded")
    out.mkdir(parents=True, exist_ok=True)
    archive, tar_hash = out / ARCHIVE, hashlib.sha256()
    with archive.open("wb") as fh, subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE) as save:
        with subprocess.Popen(["gzip", "-n", "-6"], stdin=subprocess.PIPE, stdout=fh) as gz:
            while chunk := save.stdout.read(1 << 20):
                tar_hash.update(chunk)
                gz.stdin.write(chunk)
    if save.returncode or gz.returncode:
        raise Refused("saving the image failed")
    run("docker", "image", "rm", "--force", image)
    run("docker", "load", "--input", str(archive))
    if image_facts(image) != identity["image"]:
        raise Refused("the saved file does not load as the verified image")
    with archive.open("rb") as fh:
        gz_hash = hashlib.file_digest(fh, "sha256").hexdigest()
    return {"file": ARCHIVE, "loads_as": image, "size": archive.stat().st_size, "sha256": gz_hash, "sha256_uncompressed": tar_hash.hexdigest()}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=("resolve", "record", "export"))
    ap.add_argument("--sha")
    ap.add_argument("--image")
    ap.add_argument("--evidence", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.command == "resolve":
            result = resolve(os.environ["SHA"], os.environ["EVENT"])
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.writelines(f"{k}={v}\n" for k, v in result.items())
        else:
            path = args.evidence / "identity.json"
            if args.command == "record":
                result = record(args.sha, args.image, args.evidence)
            else:
                result = json.loads(path.read_text()) | {"archive": export(args.image, args.evidence, args.out)}
            path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps(result, indent=2, sort_keys=True))
    except Refused as exc:
        print(f"::error title=Secure worker image::{str(exc).splitlines()[0]}")
        print(exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
