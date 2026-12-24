#!/usr/bin/env python3
"""Verify the Secure worker package the way Lambda will load it: only copied `src/` and installed dependencies on the path.

Why this exists. Importing `secure.worker` from the source tree proves nothing about the image: the repository root, the
tests, a developer's site-packages and every module the API happens to have loaded are all reachable. This builds the layout
`backend/Dockerfile.secure-worker` builds (`src/` copied into a task root, dependencies in a separate directory) and runs a
probe in a fresh interpreter with `-I -S`: no `PYTHONPATH`, no user site, no site-packages, no current directory. The probe
then

  1. imports `secure.worker` and checks that EVERY loaded module comes from the task root, the dependency directory or the
     standard library, that nothing test-only or API-only was loaded (`pytest`, `moto`, `main`, `api`, `uvicorn`), and that
     every third-party distribution the closure uses is one the requirements file declares or pulls in;
  2. cold-starts both handlers with the DEFAULT factories (no test double): constructs the jobs dependencies and the
     temp-draft cleanup service and asserts that construction opens no network connection and performs no AWS call (the
     cleanup service is built with auto_sync=False; the default would run an AWS discovery on every cold start);
  3. runs each handler against an unreachable endpoint and asserts the failure is REPORTED (a batch item failure; a `failed`
     part), never swallowed and never a crash.

Exit codes (a failing step is never reported as success, and nothing is piped through a command that would mask it):
  0  every check passed
  1  a check failed (import closure, cold start, handler behavior)
  2  the check could not be set up (missing source, wrong interpreter, install failed)

Not Docker. It uses the same files and the same layout, not the same base image, the same wheels for the Lambda platform or
the Lambda runtime interface client. `verify-secure-worker-image.sh` runs the same probe inside the built image.

    python scripts/verify_secure_worker_package.py --python /path/to/python3.11 --install     # builds a clean dependency dir
    python scripts/verify_secure_worker_package.py --python PY --site /path/to/site-packages  # reuses one
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

BACKEND = Path(__file__).resolve().parent.parent  # (/ when the probe is copied to the image root)
IMAGE_DOCKERFILE = BACKEND / "Dockerfile.secure-worker"
RUNTIME_PYTHON = (3, 11)  # backend/Dockerfile is python:3.11-slim; the worker image is the Lambda 3.11 base

#: Loaded by nothing in the worker closure. If one appears, the closure grew a test or API dependency.
FORBIDDEN_MODULES = ("pytest", "_pytest", "moto", "hypothesis", "uvicorn", "main", "api", "conftest", "tests")

PROBE = r'''
import importlib.metadata as md, json, os, re, socket, sys

task, site, req_file = sys.argv[1], sys.argv[2], sys.argv[3]
local_names = set(filter(None, (sys.argv[4] if len(sys.argv) > 4 else "").split(",")))  # in-image: task root and dependencies share /var/task
sys.path[:0] = [task, site]
report = {"violations": [], "closure": {}, "cold_start": {}}
fail = report["violations"].append

import secure.worker as worker   # noqa: E402  (the import under test)
import secure.jobs as jobs       # noqa: E402

def analyze():
    global third, local, used
    stdlib = {os.path.realpath(p) for p in (sys.base_prefix, sys.base_exec_prefix)}
    allowed = (os.path.realpath(task), os.path.realpath(site))
    third, local = set(), set()
    for name, mod in list(sys.modules.items()):
        f = getattr(mod, "__file__", None)
        if not f:
            continue
        real = os.path.realpath(f)
        top = name.split(".")[0]
        if real.startswith(allowed[0] + os.sep) and (not local_names or top in local_names):
            local.add(top)
        elif real.startswith(allowed[1] + os.sep):
            third.add(top)
        elif not any(real.startswith(s + os.sep) for s in stdlib):
            fail(f"module {name} loaded from outside the task root, the dependency dir and the standard library: {real}")
    for bad in {m.split(".")[0] for m in sys.modules} & set(__FORBIDDEN__):
        fail(f"forbidden module loaded: {bad}")
    if not os.path.realpath(worker.__file__).startswith(os.path.realpath(task)):
        fail("secure.worker was not loaded from the copied task root")

    # Which distributions does the closure use, and does the requirements file account for each?
    norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()
    declared, pins = set(), {}
    for line in open(req_file, encoding="utf-8"):
        line = line.split("#", 1)[0].strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m and not line.startswith("-"):
            declared.add(norm(m.group(1)))
            pm = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*==([^\s\\;]+)", line)
            if pm:
                pins[norm(m.group(1))] = pm.group(1)
    # A lock pins every distribution: each must be installed at exactly that version (a lock that was quietly not honoured fails here).
    for name, ver in sorted(pins.items()):
        try:
            got = md.version(name)
        except md.PackageNotFoundError:
            fail(f"{name}=={ver} is pinned by the requirements file but not installed")
        if got != ver:
            fail(f"{name} is {got}, the requirements file pins {ver}")
    dist_of = md.packages_distributions()
    used = sorted({norm(d) for top in third for d in dist_of.get(top, [])})
    def reach(name, seen):
        if name in seen:
            return
        seen.add(name)
        try:
            for r in md.requires(name) or []:
                if "extra ==" in r:
                    continue
                m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", r)
                if m:
                    reach(norm(m.group(1)), seen)
        except md.PackageNotFoundError:
            pass
    covered = set()
    for d in declared:
        reach(d, covered)
    for d in used:
        if d not in covered:
            fail(f"the closure uses {d}, which the requirements file neither declares nor pulls in")
    for top in sorted(third):
        if not dist_of.get(top):
            fail(f"third-party module {top} belongs to no installed distribution")
    report["closure"] = {"local_top_level": sorted(local), "third_party_distributions": used, "modules_loaded": len(sys.modules)}


# Cold start with the DEFAULT factories. Any network use during construction is a defect.
env = {"SECURE_OPERATIONS_TABLE_NAME": "t-ops", "SECURE_INTEGRATIONS_TABLE_NAME": "t-int", "GUARDRAILS_TABLE_NAME": "t-gr"}
os.environ.update(env)
connects = []
real_connect = socket.socket.connect
def counting(self, addr):
    connects.append(str(addr)[:60])
    raise ConnectionRefusedError("probe: the network is closed")
socket.socket.connect = counting
try:
    d = jobs.deps_provider()
    report["cold_start"]["deps"] = type(d).__name__
    tools = worker.tools_provider()
    report["cold_start"]["tools"] = type(tools).__name__
    if getattr(tools.svc, "_store_error", None) is not None:
        fail("cleanup service construction recorded a store error")
except Exception as exc:
    fail(f"default factory construction failed: {type(exc).__name__}: {str(exc)[:120]}")
if connects:
    fail(f"construction opened network connections: {connects}")

# The handlers against a closed network: failures are reported, not swallowed, not crashes.
job = "job-" + "a" * 24
out = worker.handler({"Records": []}, None)
if out != {"batchItemFailures": []}:
    fail(f"an empty batch must report no failures, got {out!r}")
out = worker.handler({"Records": [{"messageId": "m1", "body": json.dumps({"v": 1, "job_id": job})}]}, None)
if out != {"batchItemFailures": [{"itemIdentifier": "m1"}]}:
    fail(f"an unreachable store must be a batch item failure, got {out!r}")
out = worker.maintenance_handler({"source": "aws.events", "detail-type": "Scheduled Event"}, None)
parts = (out.get("reconcile") or {}) if isinstance(out, dict) else {}
if set(parts) != {"jobs", "dead_letters", "key_references", "temp_drafts"}:
    fail(f"maintenance must report each duty, got {sorted(parts)}")
for name, part in parts.items():
    if not (isinstance(part, dict) and part.get("state") == "failed"):
        fail(f"maintenance part {name} must report failed against a closed network, got {part!r}")
for bad in ({"Records": []}, {"source": "aws.events"}, {"detail-type": "Scheduled Event"}, {"source": "aws.events", "detail-type": "Other"}):
    if worker.maintenance_handler(bad, None) != {"error": "not_a_schedule_event"}:
        fail(f"the maintenance function must refuse anything but BOTH schedule markers, accepted {bad!r}")
analyze()  # AFTER the cold start: modules the handlers import lazily (services.*) are part of the closure too
report["cold_start"]["handlers"] = "ok" if not report["violations"] else "see violations"
print(json.dumps(report, sort_keys=True))
sys.exit(1 if report["violations"] else 0)
'''.replace("__FORBIDDEN__", repr(FORBIDDEN_MODULES))


def run(cmd: List[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, **kw)


def image_env(task: Path) -> dict:
    """The worker image's `ENV NAME=value` lines, with Lambda's task root moved to `task`. Outside the image the probe
    starts from an empty environment, so without these it does not load the package the way Lambda does."""
    text = IMAGE_DOCKERFILE.read_text(encoding="utf-8")
    return {k: v.replace("/var/task", str(task)) for k, v in re.findall(r"^ENV (\w+)=(\S+)[ \t]*$", text, re.M)}


def build_task_root(src: Path, task: Path) -> int:
    """Copy `src/` exactly as the Dockerfile does: source only, no caches, no tests."""
    if not (src / "secure" / "worker.py").is_file():
        print(f"setup error: {src} is not the backend src tree (no secure/worker.py)", file=sys.stderr)
        return 2
    shutil.copytree(src, task, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "test_*.py", ".pytest_cache"))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--python", required=True, help="interpreter to run the probe with (3.11 to match the backend image)")
    ap.add_argument("--src", default=str(BACKEND / "src"))
    ap.add_argument("--requirements", default=str(BACKEND / "requirements.lock"), help="the hashed lock the worker image installs (default)")
    ap.add_argument("--site", help="directory holding the installed dependencies (like pip install --target)")
    ap.add_argument("--install", action="store_true", help="install --requirements into a clean --site (needs network; uv or pip)")
    ap.add_argument("--allow-python-mismatch", action="store_true", help="run on another minor version (reported, never silent)")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    ap.add_argument("--in-image", metavar="TASK_ROOT", help="inside the built image: probe this task root (source and dependencies together), build nothing")
    ap.add_argument("--local-names", default="", help="with --in-image: the top-level names of src/, to tell them from installed packages")
    args = ap.parse_args(argv)

    py = Path(args.python)
    if not py.exists():
        print(f"setup error: interpreter {py} does not exist", file=sys.stderr)
        return 2
    ver = run([str(py), "-c", "import sys;print('%d.%d' % sys.version_info[:2])"], capture_output=True, text=True)
    if ver.returncode != 0:
        print(f"setup error: {py} did not run: {ver.stderr.strip()[:200]}", file=sys.stderr)
        return 2
    major_minor = tuple(int(x) for x in ver.stdout.strip().split("."))
    if major_minor != RUNTIME_PYTHON:
        msg = f"interpreter is {ver.stdout.strip()}, the worker image runs {RUNTIME_PYTHON[0]}.{RUNTIME_PYTHON[1]}"
        if not args.allow_python_mismatch:
            print(f"setup error: {msg} (pass --allow-python-mismatch to run anyway)", file=sys.stderr)
            return 2
        print(f"WARNING: {msg}; the result does not describe the 3.11 image", file=sys.stderr)

    work = Path(tempfile.mkdtemp(prefix="secure-worker-package-"))
    try:
        if args.in_image:
            task = site = Path(args.in_image)
            if not (task / "secure" / "worker.py").is_file() or not args.local_names:
                print("setup error: --in-image needs a task root holding secure/worker.py and --local-names", file=sys.stderr)
                return 2
        else:
            task = work / "task"
            rc = build_task_root(Path(args.src), task)
            if rc:
                return rc
            site = Path(args.site) if args.site else work / "site"
        if args.in_image:
            pass
        elif args.install:
            site.mkdir(parents=True, exist_ok=True)
            if "--hash=sha256:" not in Path(args.requirements).read_text(encoding="utf-8"):
                print(f"setup error: {args.requirements} has no hashes; the worker installs a hashed lock and this check will not resolve anything unhashed", file=sys.stderr)
                return 2
            tool = shutil.which("uv")
            cmd = ([tool, "pip", "install", "--quiet", "--require-hashes", "--python", str(py), "--target", str(site), "-r", args.requirements] if tool else
                   [str(py), "-m", "pip", "install", "--quiet", "--require-hashes", "--target", str(site), "-r", args.requirements])
            if run(cmd).returncode != 0:
                print("setup error: installing the requirements failed", file=sys.stderr)
                return 2
        elif not args.site:
            print("setup error: give --site or --install", file=sys.stderr)
            return 2
        # In the image the container's own environment IS part of what is verified (the Dockerfile's ENV): keep it. Outside, start from nothing.
        inherited = dict(os.environ) if args.in_image else {}
        image = {} if args.in_image else image_env(task)
        env = {**inherited, **image, "PATH": os.environ.get("PATH", ""), "LAMBDA_TASK_ROOT": str(task), "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1",
               "AWS_ACCESS_KEY_ID": "probe", "AWS_SECRET_ACCESS_KEY": "probe", "AWS_MAX_ATTEMPTS": "1", "AWS_EC2_METADATA_DISABLED": "true",
               "ENVIRONMENT": "production", "USE_DEV_AUTH": "false", "SECURE_JOBS_WORKER_ENABLED": "true", "SECURE_JOBS_BUCKET": "probe-bucket",
               "SECURE_JOBS_QUEUE_URL": "https://sqs.us-east-1.amazonaws.com/111111111111/probe", "SECURE_JOBS_DLQ_URL": "https://sqs.us-east-1.amazonaws.com/111111111111/probe-dlq"}
        for var in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
            env.pop(var, None)
        empty = work / "cwd"
        empty.mkdir()
        # -I: no PYTHONPATH, no user site, no cwd on the path. -S: no site-packages. The probe adds only the task root and the dependency dir.
        proc = run([str(py), "-I", "-S", "-c", PROBE, str(task), str(site), args.requirements, args.local_names], cwd=str(empty), env=env, capture_output=True, text=True)
        out = proc.stdout.strip().splitlines()
        if out:
            try:
                report = json.loads(out[-1])
                print(json.dumps(report, indent=2, sort_keys=True))
            except ValueError:
                print(proc.stdout)
        if proc.returncode != 0:
            print(proc.stderr.strip()[-2000:], file=sys.stderr)
            print(f"FAILED: the package check exited {proc.returncode}", file=sys.stderr)
            return 1
        print("OK: the worker package loads from the copied source and the installed dependencies alone")
        return 0
    finally:
        if args.keep:
            print(f"work directory kept: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
