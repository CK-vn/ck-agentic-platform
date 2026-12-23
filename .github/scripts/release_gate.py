#!/usr/bin/env python3
"""Refuse a production release or rollback that is not provably safe to start.

    release_gate.py deploy   --sha <40-hex>      # what may be released
    release_gate.py rollback --run-id <digits>   # whose saved state may be trusted

Both also require the `production` environment to exist, to need a reviewer, and to
accept only `main`. GitHub silently creates a missing environment with no protection when
a job first names it, so its presence in the workflow proves nothing.

Read-only: every call is a GET through `gh api`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ENVIRONMENT = "production"
CI_PATH = ".github/workflows/ci.yml"
DEPLOY_PATH = ".github/workflows/deploy-control-plane.yml"
REQUIRED_CHECK = "CI required"


class Refused(Exception):
    """The release must not start. The message says what to do about it."""


class NotFound(Exception):
    pass


def github(path: str):
    proc = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60)
    if proc.returncode:
        if "HTTP 404" in proc.stderr:
            raise NotFound(path)
        raise Refused(f"GitHub API call failed: {path}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def check_ref(ref: str) -> None:
    if ref != "refs/heads/main":
        raise Refused(f"run this workflow from main, not {ref}")


def check_environment(repo: str, get=github) -> None:
    base = f"repos/{repo}/environments/{ENVIRONMENT}"
    setup = "see the setup section of platform/docs/architecture/github-actions-cicd.md"
    try:
        env = get(base)
    except NotFound:
        raise Refused(f"the '{ENVIRONMENT}' environment does not exist; {setup}") from None
    rules = {rule["type"]: rule for rule in env.get("protection_rules", [])}
    if not rules.get("required_reviewers", {}).get("reviewers"):
        raise Refused(f"'{ENVIRONMENT}' has no required reviewer; {setup}")
    # "Protected branches only" is not enough: with no protected branch it admits them all.
    policy = env.get("deployment_branch_policy") or {}
    names = []
    if policy.get("custom_branch_policies"):
        found = get(f"{base}/deployment-branch-policies?per_page=100")
        names = [(p.get("type", "branch"), p["name"]) for p in found["branch_policies"]]
    if names != [("branch", "main")]:
        raise Refused(f"'{ENVIRONMENT}' must allow deployments from exactly 'main'; {setup}")


def check_commit(repo: str, sha: str, get=github) -> None:
    """The commit is on main and arrived there through a merged pull request."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refused("sha must be a full 40-character lowercase commit SHA, not a branch or tag")
    try:
        status = get(f"repos/{repo}/compare/{sha}...main")["status"]
    except NotFound:
        raise Refused(f"{sha} is not a commit in {repo}") from None
    # How main relates to the commit: main must be the commit, or contain it.
    if status not in ("identical", "ahead"):
        raise Refused(f"{sha} is not on main (main is '{status}' relative to it)")
    pulls = get(f"repos/{repo}/commits/{sha}/pulls?per_page=100")
    if not any(p.get("merged_at") and p["base"]["ref"] == "main"
               and p["base"]["repo"]["full_name"] == repo for p in pulls):
        raise Refused(f"{sha} did not reach main through a merged pull request")


def check_ci(repo: str, sha: str, get=github) -> int:
    """The newest full CI run on main for exactly this commit passed. Returns its run id."""
    try:
        runs = get(f"repos/{repo}/actions/workflows/ci.yml/runs?head_sha={sha}&branch=main&per_page=100")
    except NotFound:
        raise Refused("this repository has no ci.yml workflow on its default branch") from None
    # Filter again here: pull_request runs only cover changed paths, and a fork can name
    # its branch main.
    ours = [
        r for r in runs["workflow_runs"]
        if r["head_sha"] == sha and r["head_branch"] == "main" and r["path"].split("@")[0] == CI_PATH
        and r["event"] in ("push", "workflow_dispatch")
        and (r.get("head_repository") or {}).get("full_name") == repo
    ]
    if not ours:
        raise Refused(f"no CI run on main for {sha}. Only the tip of each push gets one; pick that commit")
    newest = max(ours, key=lambda r: r["id"])
    if newest["status"] != "completed":
        raise Refused(f"CI run {newest['id']} for {sha} is still {newest['status']}; wait for it")
    if newest["conclusion"] != "success":
        raise Refused(f"CI run {newest['id']} for {sha} ended in '{newest['conclusion']}'")
    jobs = get(f"repos/{repo}/actions/runs/{newest['id']}/jobs?filter=latest&per_page=100")["jobs"]
    if [j["conclusion"] for j in jobs if j["name"] == REQUIRED_CHECK] != ["success"]:
        raise Refused(f"CI run {newest['id']} has no successful '{REQUIRED_CHECK}' job")
    return newest["id"]


def check_deploy_run(repo: str, run_id: str, get=github) -> None:
    """The run whose saved state we will apply is this repo's own deployment from main."""
    if not re.fullmatch(r"[0-9]{1,20}", run_id):
        raise Refused("run_id must be the numeric id of a deployment run")
    try:
        run = get(f"repos/{repo}/actions/runs/{run_id}")
    except NotFound:
        raise Refused(f"run {run_id} does not exist") from None
    actual = (run["path"].split("@")[0], run["event"], run["head_branch"],
              (run.get("head_repository") or {}).get("full_name"))
    if actual != (DEPLOY_PATH, "workflow_dispatch", "main", repo):
        raise Refused(f"run {run_id} is not a control-plane deployment from main")
    if run["status"] != "completed":
        raise Refused(f"run {run_id} is still {run['status']}; let it finish or cancel it first")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("deploy").add_argument("--sha", required=True)
    sub.add_parser("rollback").add_argument("--run-id", required=True)
    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    try:
        check_ref(os.environ["GITHUB_REF"])
        if args.command == "deploy":
            check_commit(repo, args.sha)
            run = check_ci(repo, args.sha)
            message = f"{args.sha} is on main through a merged PR, and CI run {run} passed for it."
        else:
            check_deploy_run(repo, args.run_id)
            message = f"Run {args.run_id} is a finished control-plane deployment from main."
        check_environment(repo)
    except Refused as exc:
        print(f"::error title=Release refused::{exc}")
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
