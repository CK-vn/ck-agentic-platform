#!/usr/bin/env python3
"""Release the control plane to the existing AWS stacks, or undo a release.

Commands, in the order the deploy workflow runs them. State lives in one JSON file, saved
before each mutation, so an interrupted run can still be undone:

    preflight   check configuration, live targets and artifacts; record what is live now
    push-image  copy the built image into ECR and check its digest
    backend     register a task definition with only the image changed; wait until it runs
    frontend    upload hashed assets, then other files, then index.html; invalidate
    smoke       check the public site serves this release and the API answers
    rollback    restore what a deployment recorded as live before it

Uses the AWS CLI and skopeo, both preinstalled on ubuntu-24.04 runners. It never deletes
anything and never creates infrastructure. The repository's logs and artifacts are public:
state holds no account ID, ARN, bucket name or URL, and task definitions, which contain
environment values, are never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONTAINER = "backend"
# Vite puts an 8-character content hash in the names of files it bundles. Those are the only
# names that can never change content. Files copied from public/ keep their names, including
# the fonts in public/assets/files, so they must revalidate. The frontend build job refuses
# a public/assets file whose name would match this pattern.
HASHED = re.compile(r"assets/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+")
IMMUTABLE = "public, max-age=31536000, immutable"
REVALIDATE = "no-cache, must-revalidate"
POINTERS = ("build-info.json", "index.html")  # uploaded last, in this order

CONFIG = {
    "AWS_ACCOUNT_ID": r"[0-9]{12}",
    "AWS_REGION": r"[a-z]{2}(-[a-z]+)+-[0-9]",
    "ECR_REPOSITORY": r"[a-z0-9][a-z0-9._/-]{1,255}",
    "ECS_CLUSTER": r"[A-Za-z0-9_-]{1,255}",
    "ECS_SERVICE": r"[A-Za-z0-9_-]{1,255}",
    "FRONTEND_BUCKET": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
    "CLOUDFRONT_DISTRIBUTION_ID": r"[A-Z0-9]{8,20}",
    "SITE_URL": r"https://[A-Za-z0-9.-]+",
}
BUILD_CONFIG = {
    "VITE_COGNITO_USER_POOL_ID": r"[a-z]{2}(-[a-z]+)+-[0-9]_[A-Za-z0-9]+",
    "VITE_COGNITO_CLIENT_ID": r"[a-z0-9]{20,128}",
}
PLACEHOLDER = re.compile(r"123456789012|example\.com|REPLACE|EXAMPLE")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SENSITIVE = ("AWS_ACCOUNT_ID", "FRONTEND_BUCKET", "CLOUDFRONT_DISTRIBUTION_ID", "SITE_URL")


class ReleaseError(Exception):
    pass


# --- configuration and state -------------------------------------------------------------


def load_config(env, schema=None) -> dict[str, str]:
    schema = schema or CONFIG
    problems = []
    for name, pattern in schema.items():
        value = env.get(name, "")
        if not value:
            problems.append(f"{name} is not set")
        elif not re.fullmatch(pattern, value):
            problems.append(f"{name} is malformed")  # the value may be sensitive: do not echo it
        elif PLACEHOLDER.search(value):
            problems.append(f"{name} still holds the documentation placeholder")
    if problems:
        raise ReleaseError("configuration: " + "; ".join(problems))
    return {name: env[name] for name in schema}


def save(path: Path, state: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def load_state(path: Path) -> dict:
    state = json.loads(path.read_text(encoding="utf-8"))
    previous = state.get("previous", {})
    if (state.get("schema") != 1
            or not re.fullmatch(r"[A-Za-z0-9_-]+:[0-9]+", previous.get("taskDefinition", ""))
            or not DIGEST.fullmatch(previous.get("imageDigest", ""))
            or not isinstance(previous.get("objects"), dict)
            or "index.html" not in previous["objects"]):
        raise ReleaseError(f"{path} is not a usable release state file")
    return state


# --- AWS access --------------------------------------------------------------------------


def run(args: list[str], **kwargs) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=1200, **kwargs)
    if proc.returncode:
        raise ReleaseError(f"{' '.join(args[:3])} failed: {proc.stderr.strip()[-1500:]}")
    return proc.stdout


def aws(*args: str) -> dict:
    out = run(["aws", *args, "--output", "json"])
    return json.loads(out) if out.strip() else {}


def describe_service(cfg: dict) -> dict:
    found = aws("ecs", "describe-services", "--cluster", cfg["ECS_CLUSTER"],
                "--services", cfg["ECS_SERVICE"])["services"]
    if len(found) != 1 or found[0]["status"] != "ACTIVE":
        raise ReleaseError("the configured ECS service is not ACTIVE")
    return found[0]


def describe_task_definition(name: str) -> tuple[dict, list]:
    found = aws("ecs", "describe-task-definition", "--task-definition", name, "--include", "TAGS")
    return found["taskDefinition"], found.get("tags", [])


def short(arn: str) -> str:
    """`family:revision`, which identifies a task definition without the account ID."""
    return arn.rsplit("/", 1)[-1]


def current_objects(cfg: dict) -> dict[str, str]:
    """{key: current version id} for every object whose content can change."""
    listed = aws("s3api", "list-object-versions", "--bucket", cfg["FRONTEND_BUCKET"])
    return {v["Key"]: v["VersionId"] for v in listed.get("Versions", [])
            if v["IsLatest"] and not HASHED.fullmatch(v["Key"])}


# --- backend -----------------------------------------------------------------------------

# Returned by describe-task-definition but rejected by register-task-definition.
READ_ONLY = ("taskDefinitionArn", "revision", "status", "requiresAttributes", "compatibilities",
             "registeredAt", "registeredBy", "deregisteredAt")


def backend_container(definition: dict) -> dict:
    found = [c for c in definition["containerDefinitions"] if c["name"] == CONTAINER]
    if len(found) != 1:
        raise ReleaseError(f"expected one '{CONTAINER}' container in the task definition, found {len(found)}")
    return found[0]


def with_image(definition: dict, tags: list, image: str) -> dict:
    """The register-task-definition request for this definition with only the image changed.

    Fields are removed by name rather than kept by name, so a setting this script has never
    heard of is carried forward, or rejected loudly by ECS, but never silently dropped.
    """
    request = json.loads(json.dumps({k: v for k, v in definition.items() if k not in READ_ONLY}))
    backend_container(request)["image"] = image
    kept = [t for t in tags if not t["key"].startswith("aws:")]  # reserved: cannot be set
    if kept:
        request["tags"] = kept
    return request


def image_uri(cfg: dict, digest: str) -> str:
    return (f"{cfg['AWS_ACCOUNT_ID']}.dkr.ecr.{cfg['AWS_REGION']}.amazonaws.com/"
            f"{cfg['ECR_REPOSITORY']}@{digest}")


def require_image(cfg: dict, digest: str) -> None:
    """Fail unless ECR still holds this image. Its lifecycle rule keeps only the newest."""
    aws("ecr", "describe-images", "--repository-name", cfg["ECR_REPOSITORY"],
        "--image-ids", f"imageDigest={digest}")


def register(request: dict) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:  # created mode 0600
        json.dump(request, fh)
        fh.flush()
        return short(aws("ecs", "register-task-definition", "--cli-input-json", f"file://{fh.name}",
                         "--query", "taskDefinition.taskDefinitionArn"))


def same_settings(a: dict, b: dict) -> bool:
    """Whether two definitions differ only in revision metadata. ECS may reorder lists."""
    def canonical(value):
        if isinstance(value, dict):
            return {k: canonical(v) for k, v in value.items()}
        if isinstance(value, list):
            return sorted(map(canonical, value), key=lambda v: json.dumps(v, sort_keys=True))
        return value
    return canonical(with_image(a, [], "")) == canonical(with_image(b, [], ""))


def running_tasks(cfg: dict) -> list[tuple[str, str | None, str | None]]:
    """(revision, backend image digest, health) of every running task."""
    arns = aws("ecs", "list-tasks", "--cluster", cfg["ECS_CLUSTER"], "--service-name",
               cfg["ECS_SERVICE"], "--desired-status", "RUNNING")["taskArns"]
    tasks = aws("ecs", "describe-tasks", "--cluster", cfg["ECS_CLUSTER"], "--tasks",
                *arns)["tasks"] if arns else []
    return [(short(t["taskDefinitionArn"]),
             next((c.get("imageDigest") for c in t["containers"] if c["name"] == CONTAINER), None),
             t.get("healthStatus")) for t in tasks]


def running_digest(cfg: dict, revision: str) -> str:
    """The one image every running task uses.

    The task definition cannot answer this: it may name a tag, and a tag can be moved.
    """
    tasks = running_tasks(cfg)
    if not tasks:
        raise ReleaseError("no task is running, so there is no image to return to")
    if any(r != revision for r, _, _ in tasks):
        raise ReleaseError(f"not every running task uses {revision}; let the service settle first")
    digests = {d for _, d, _ in tasks}
    if len(digests) != 1:
        raise ReleaseError("the running tasks use different images, so there is no single image to return to")
    digest = digests.pop()
    if not DIGEST.fullmatch(digest or ""):
        raise ReleaseError("ECS does not report which image is running")
    return digest


def wait_for_rollout(cfg: dict, target: str, timeout: int = 1500, interval: int = 15) -> None:
    """Wait until `target` alone is serving.

    `aws ecs wait services-stable` is not enough: when the circuit breaker rolls back, the
    service becomes stable on the OLD task definition and that waiter succeeds.
    """
    deadline = time.monotonic() + timeout
    while True:
        service = describe_service(cfg)
        primary = next(d for d in service["deployments"] if d["status"] == "PRIMARY")
        live = short(primary["taskDefinition"])
        if live != target:
            raise ReleaseError(f"ECS moved the service to {live} instead of {target}: the rollout was "
                               "rolled back or replaced. Check the service events and container logs")
        if primary.get("rolloutState") == "FAILED":
            raise ReleaseError(f"rollout of {target} failed: {primary.get('rolloutStateReason', '')}")
        if (primary.get("rolloutState") == "COMPLETED" and len(service["deployments"]) == 1
                and service["runningCount"] == service["desiredCount"] > 0):
            return
        if time.monotonic() >= deadline:
            raise ReleaseError(f"{target} did not stabilize within {timeout}s")
        print(f"  waiting: {primary.get('runningCount')}/{service['desiredCount']} running, "
              f"{primary.get('rolloutState')}", flush=True)
        time.sleep(interval)


def check_running_tasks(cfg: dict, target: str, digest: str, timeout: int = 240,
                        interval: int = 10) -> None:
    """Every running task uses the target revision, the expected image, and is healthy."""
    deadline = time.monotonic() + timeout
    while True:
        tasks = running_tasks(cfg)
        problems = [] if tasks else ["no running task"]
        for revision, image, health in tasks:
            if revision != target:
                problems.append(f"a task still runs {revision}")
            if image != digest:
                problems.append(f"a task runs image {image}, expected {digest}")
            if health != "HEALTHY":
                problems.append(f"a task reports health {health}")
        if not problems:
            print(f"  {len(tasks)} healthy task(s) on {target}, image {digest}")
            return
        if time.monotonic() >= deadline:
            raise ReleaseError("; ".join(sorted(set(problems))))
        time.sleep(interval)


def switch_service(cfg: dict, target: str) -> None:
    # The full ARN, because the release role's ecs:task-definition condition compares ARNs.
    arn = f"arn:aws:ecs:{cfg['AWS_REGION']}:{cfg['AWS_ACCOUNT_ID']}:task-definition/{target}"
    aws("ecs", "update-service", "--cluster", cfg["ECS_CLUSTER"], "--service", cfg["ECS_SERVICE"],
        "--task-definition", arn, "--query", "service.serviceName")


# --- frontend ----------------------------------------------------------------------------


def frontend_files(dist: Path) -> tuple[list[str], list[str]]:
    """(hashed files, mutable files). Pointers come last in the second list."""
    names = []
    for path in sorted(dist.rglob("*")):
        if path.is_symlink():
            raise ReleaseError(f"the frontend artifact contains a symlink: {path.relative_to(dist)}")
        if path.is_file():
            names.append(path.relative_to(dist).as_posix())
    missing = [p for p in POINTERS if p not in names]
    if missing:
        raise ReleaseError(f"the frontend artifact is missing {', '.join(missing)}")
    hashed = [n for n in names if HASHED.fullmatch(n)]
    if not hashed:
        raise ReleaseError("the frontend artifact contains no hashed assets")
    mutable = [n for n in names if n not in set(hashed) and n not in POINTERS]
    return hashed, mutable + list(POINTERS)


def upload(cfg: dict, dist: Path, name: str, cache: str, sha: str) -> None:
    run(["aws", "s3", "cp", str(dist / name), f"s3://{cfg['FRONTEND_BUCKET']}/{name}",
         "--only-show-errors", "--no-follow-symlinks", "--cache-control", cache,
         "--metadata", f"commit={sha}"])


def index_body(cfg: dict, *version: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "index.html"
        aws("s3api", "get-object", "--bucket", cfg["FRONTEND_BUCKET"], "--key", "index.html", *version, str(path))
        return path.read_bytes()


def invalidate(cfg: dict) -> None:
    """Clear the whole distribution and wait.

    One wildcard counts as one path. Earlier manual uploads may have been cached at the edge
    with long lifetimes, so naming only index.html would leave those behind.
    """
    dist_id = cfg["CLOUDFRONT_DISTRIBUTION_ID"]
    created = aws("cloudfront", "create-invalidation", "--distribution-id", dist_id, "--paths", "/*")
    run(["aws", "cloudfront", "wait", "invalidation-completed", "--distribution-id", dist_id,
         "--id", created["Invalidation"]["Id"]])


def restore_objects(cfg: dict, wanted: dict[str, str]) -> int:
    """Make each recorded version current again. index.html goes last."""
    bucket, now = cfg["FRONTEND_BUCKET"], current_objects(cfg)
    order = sorted(wanted, key=lambda k: (POINTERS.index(k) + 1 if k in POINTERS else 0, k))
    changed = 0
    for key in order:
        if now.get(key) == wanted[key]:
            continue  # already current, and S3 refuses to copy an object onto itself
        source = f"{bucket}/{urllib.parse.quote(key)}?versionId={urllib.parse.quote(wanted[key])}"
        aws("s3api", "copy-object", "--bucket", bucket, "--key", key, "--copy-source", source)
        changed += 1
    return changed


# --- smoke -------------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def fetch(url: str) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, headers={"User-Agent": "control-plane-release-check"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
    except OSError as exc:
        return 0, {}, str(exc).encode()


def smoke_problems(site: str, index: bytes, commit: str | None, get=fetch) -> list[str]:
    """What is wrong with the public site, if `index` is the release that should be live."""
    problems = []
    status, headers, body = get(site + "/")
    if status != 200 or hashlib.sha256(body).digest() != hashlib.sha256(index).digest():
        problems.append(f"/ returned HTTP {status} and is not this release's index.html")
    elif commit and "no-cache" not in headers.get("cache-control", ""):
        problems.append("index.html is served without no-cache")
    scripts = re.findall(rb'<script[^>]+src="(/assets/[^"]+\.js)"', index)
    if not scripts:
        problems.append("this release's index.html references no script")
    for script in scripts:
        status, headers, _ = get(site + script.decode())
        if status != 200 or "javascript" not in headers.get("content-type", ""):
            problems.append(f"{script.decode()} returned HTTP {status} {headers.get('content-type', '')}")
    if commit:
        status, _, body = get(site + "/build-info.json")
        try:
            served = json.loads(body).get("commit")
        except (ValueError, AttributeError):
            served = None
        if served != commit:
            problems.append(f"/build-info.json reports commit {served}, expected {commit}")
    # The API deliberately does not reveal its version, so the running image is checked
    # through ECS. These two prove the public path reaches the app and auth is on.
    status, _, body = get(site + "/api/v1/ping")
    if status != 200 or b'"pong"' not in body:
        problems.append(f"/api/v1/ping returned HTTP {status}, not the backend's pong")
    status, _, _ = get(site + "/api/v1/users/me")
    if status not in (401, 403):
        problems.append(f"anonymous /api/v1/users/me returned HTTP {status}, expected 401 or 403")
    return problems


def smoke(site: str, index: bytes, commit: str | None, attempts: int = 10, interval: int = 15) -> None:
    for attempt in range(1, attempts + 1):
        problems = smoke_problems(site, index, commit)
        if not problems:
            print("Smoke checks passed.")
            return
        print(f"  attempt {attempt}/{attempts}: {'; '.join(problems)}", flush=True)
        if attempt < attempts:
            time.sleep(interval)
    raise ReleaseError("smoke checks failed: " + "; ".join(problems))


# --- commands ----------------------------------------------------------------------------


def cmd_preflight(args, cfg: dict) -> None:
    build = load_config(os.environ, BUILD_CONFIG)
    dist = args.dist
    frontend_files(dist)
    built = json.loads((dist / "build-info.json").read_text(encoding="utf-8"))
    if built.get("commit") != args.sha:
        raise ReleaseError(f"the frontend artifact was built from {built.get('commit')}, not {args.sha}")

    image = json.loads(run(["skopeo", "inspect", "--config", f"oci-archive:{args.image}"]))
    revision = image.get("config", {}).get("Labels", {}).get("org.opencontainers.image.revision")
    if revision != args.sha:
        raise ReleaseError(f"the image artifact was built from {revision}, not {args.sha}")

    service = describe_service(cfg)
    if len(service["deployments"]) != 1:
        raise ReleaseError("the ECS service is already mid-deployment; let it settle first")
    revision_live = short(service["taskDefinition"])
    digest = running_digest(cfg, revision_live)
    require_image(cfg, digest)
    definition, _ = describe_task_definition(revision_live)
    container = backend_container(definition)
    wanted = {"X86_64": "amd64", "ARM64": "arm64"}[
        definition.get("runtimePlatform", {}).get("cpuArchitecture", "X86_64")]
    if image.get("architecture") != wanted:
        raise ReleaseError(f"the image is {image.get('architecture')} but the task needs {wanted}")
    # A bundle built for another user pool deploys cleanly and then nobody can sign in.
    live = {e["name"]: e["value"] for e in container.get("environment", [])}
    for name in BUILD_CONFIG:
        if live.get(name.removeprefix("VITE_")) != build[name]:
            raise ReleaseError(f"{name} does not match the running backend's Cognito configuration")

    versioning = aws("s3api", "get-bucket-versioning", "--bucket", cfg["FRONTEND_BUCKET"])
    if versioning.get("Status") != "Enabled":
        raise ReleaseError("the frontend bucket is not versioned, so a release could not be undone")
    objects = current_objects(cfg)
    if "index.html" not in objects:
        raise ReleaseError("the frontend bucket has no index.html; is FRONTEND_BUCKET right?")

    save(args.state, {
        "schema": 1,
        "commit": args.sha,
        "previous": {"taskDefinition": revision_live, "imageDigest": digest, "objects": objects},
        "deployed": {},
    })
    print(f"Live now: {revision_live} running {digest}, {len(objects)} mutable frontend objects. State saved.")


def cmd_push_image(args, cfg: dict) -> None:
    state = load_state(args.state)
    archive = f"oci-archive:{args.image}"
    digest = run(["skopeo", "inspect", "--format", "{{.Digest}}", archive]).strip()
    if not DIGEST.fullmatch(digest):
        raise ReleaseError("could not read the image digest")
    registry = f"{cfg['AWS_ACCOUNT_ID']}.dkr.ecr.{cfg['AWS_REGION']}.amazonaws.com"
    # The repository's tags are immutable, so each attempt gets its own. ECS uses the digest.
    tag = f"{state['commit']}-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
    password = run(["aws", "ecr", "get-login-password"])
    run(["skopeo", "login", "--username", "AWS", "--password-stdin", registry], input=password)
    run(["skopeo", "copy", "--preserve-digests", archive,
         f"docker://{registry}/{cfg['ECR_REPOSITORY']}:{tag}"])
    stored = aws("ecr", "describe-images", "--repository-name", cfg["ECR_REPOSITORY"],
                 "--image-ids", f"imageTag={tag}")["imageDetails"][0]["imageDigest"]
    if stored != digest:
        raise ReleaseError(f"ECR stored {stored}, but the tested artifact is {digest}")
    state["deployed"]["imageDigest"] = digest
    save(args.state, state)
    print(f"Pushed {digest}")


def cmd_backend(args, cfg: dict) -> None:
    state = load_state(args.state)
    digest = state["deployed"]["imageDigest"]
    live = short(describe_service(cfg)["taskDefinition"])
    if live != state["previous"]["taskDefinition"]:
        raise ReleaseError(f"the service moved to {live} since preflight; start a new deployment")
    definition, tags = describe_task_definition(live)
    target = register(with_image(definition, tags, image_uri(cfg, digest)))
    state["deployed"]["taskDefinition"] = target
    save(args.state, state)
    print(f"Switching the service from {live} to {target}", flush=True)
    switch_service(cfg, target)
    wait_for_rollout(cfg, target)
    check_running_tasks(cfg, target, digest)


def cmd_frontend(args, cfg: dict) -> None:
    state = load_state(args.state)
    hashed, mutable = frontend_files(args.dist)
    state["deployed"]["frontend"] = True
    save(args.state, state)
    # Order matters: index.html names the hashed files, so they must exist before it does.
    # Old hashed files stay, so tabs that are already open keep working.
    print(f"Uploading {len(hashed)} hashed assets, then {len(mutable)} other files", flush=True)
    unhashed = [n.removeprefix("assets/") for n in mutable if n.startswith("assets/")]
    run(["aws", "s3", "cp", str(args.dist / "assets"), f"s3://{cfg['FRONTEND_BUCKET']}/assets",
         "--recursive", "--only-show-errors", "--no-follow-symlinks", "--cache-control", IMMUTABLE,
         "--metadata", f"commit={state['commit']}", *(a for n in unhashed for a in ("--exclude", n))])
    for name in mutable:
        upload(cfg, args.dist, name, REVALIDATE, state["commit"])
    invalidate(cfg)


def cmd_smoke(args, cfg: dict) -> None:
    smoke(cfg["SITE_URL"], (args.dist / "index.html").read_bytes(), load_state(args.state)["commit"])


def cmd_rollback(args, cfg: dict) -> None:
    state = load_state(args.state)
    previous, deployed = state["previous"], state["deployed"]
    old, digest = previous["taskDefinition"], previous["imageDigest"]

    # Check everything before changing anything. ECS still describes a deregistered revision
    # but not a deleted one, so a deleted one stops here. Its settings are not kept in the
    # state file, which is public, because they include environment values.
    definition, tags = describe_task_definition(old)
    # A tag starts whatever it points to today, and ECS refuses to start a deregistered revision.
    reusable = definition["status"] == "ACTIVE" and "@" in backend_container(definition)["image"]
    live = short(describe_service(cfg)["taskDefinition"])
    now, _ = describe_task_definition(live)
    # If not, an earlier attempt at this rollback may have switched to the copy it registered.
    restored = (not reusable and backend_container(now)["image"] == image_uri(cfg, digest)
                and same_settings(now, definition))
    # If something newer is live, that release's run is the one to undo; restoring this one
    # would silently discard it.
    if live not in (old, deployed.get("taskDefinition")) and not restored:
        raise ReleaseError(f"{live} is live, which this run did not deploy; roll back the newer run")
    before = previous["objects"]["index.html"]
    if current_objects(cfg).get("index.html") != before:
        head = aws("s3api", "head-object", "--bucket", cfg["FRONTEND_BUCKET"], "--key", "index.html")
        ours = deployed.get("frontend") and head.get("Metadata", {}).get("commit") == state["commit"]
        # Restoring makes a new version, so after an interrupted rollback only the content matches.
        if not ours and index_body(cfg) != index_body(cfg, "--version-id", before):
            raise ReleaseError("a newer frontend is live, which this run did not deploy; roll back the newer run")
    require_image(cfg, digest)

    # Settle the target now, while a failure still leaves the site as it is.
    if reusable:
        target = old
    elif restored and now["status"] == "ACTIVE":
        target = live
    else:
        target = register(with_image(definition, tags, image_uri(cfg, digest)))
        print(f"Registered {target}: {old} with its image pinned to {digest}")
    # Frontend first: the old backend must not have to serve the new frontend.
    print("Restoring the previous frontend", flush=True)
    changed = restore_objects(cfg, previous["objects"])
    invalidate(cfg)
    print(f"  {changed} objects restored")
    print(f"Restoring {target} (was {live})", flush=True)
    if live != target:
        switch_service(cfg, target)
    wait_for_rollout(cfg, target)
    check_running_tasks(cfg, target, digest)

    # Releases made before this pipeline have no reliable stamp, so match by content only.
    smoke(cfg["SITE_URL"], index_body(cfg), None)


COMMANDS = {
    "preflight": cmd_preflight, "push-image": cmd_push_image, "backend": cmd_backend,
    "frontend": cmd_frontend, "smoke": cmd_smoke, "rollback": cmd_rollback,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("--state", type=Path, default=Path("release-state.json"))
    parser.add_argument("--sha")
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--image", type=Path, default=Path("backend-image.tar"))
    args = parser.parse_args()
    try:
        cfg = load_config(os.environ)
        for name in SENSITIVE:
            print(f"::add-mask::{cfg[name]}")
        print(f"::add-mask::{cfg['SITE_URL'].removeprefix('https://')}", flush=True)
        COMMANDS[args.command](args, cfg)
    except (ReleaseError, KeyError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        detail = str(exc) if isinstance(exc, ReleaseError) else f"{type(exc).__name__}: {exc}"
        print(f"::error title={args.command} failed::{detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
