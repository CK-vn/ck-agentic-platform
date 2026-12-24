#!/usr/bin/env python3
"""Decide which CI jobs a change needs, and check that they all really ran.

    ci_scope.py detect   # writes frontend/backend/image/infra=true|false to $GITHUB_OUTPUT
    ci_scope.py verify   # reads $NEEDS (toJSON(needs)); fails unless every needed job passed

The workflow always starts, so the "CI required" check always reports, including on
docs-only changes. `verify` accepts a skipped job only when `detect` said to skip it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

CP = "platform/control_plane/"

# Prefixes come from what each job really reads, not from directory names:
# - the frontend prebuild copies offerings.json, and its tests read backend sources;
# - backend tests read frontend sources, infrastructure, templates, docs and applications.
SCOPES: dict[str, tuple[str, ...]] = {
    "frontend": (
        CP + "frontend/",
        CP + "backend/src/",
        "applications/fsi_foundry/data/registry/",
    ),
    "backend": (CP, "applications/"),
    # Everything backend/Dockerfile copies.
    "image": (
        ".dockerignore",
        CP + "backend/Dockerfile",
        CP + "backend/requirements",
        CP + "backend/src/",
        CP + "backend/schemas/",
        CP + "templates/",
        CP + "aaas/",
        "applications/",
    ),
    # generate.py also derives the templates from the backend settings module, and the build boundary
    # is checked against the Terraform of every template the pipeline builds.
    "infra": (
        CP + "infrastructure/",
        CP + "backend/src/core/config.py",
        CP + "templates/foundation-stack/",
        CP + "templates/llm-gateway/",
        CP + "aaas/",
        "applications/fsi_foundry/foundations/iac/",
        "applications/reference_implementations/",
    ),
}
# A change to CI itself must exercise every job.
RUN_EVERYTHING = (".github/",)


def scopes_for(paths: list[str]) -> dict[str, bool]:
    if any(p.startswith(RUN_EVERYTHING) for p in paths):
        return dict.fromkeys(SCOPES, True)
    return {
        name: any(p.startswith(prefixes) for p in paths)
        for name, prefixes in SCOPES.items()
    }


def changed_paths() -> list[str]:
    """Paths a PR changes, from its merge commit: HEAD^1 is the base branch tip."""
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", "HEAD^1", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [p for p in out.split("\0") if p]


def detect(event: str) -> dict[str, bool]:
    if event != "pull_request":
        # Pushes to main and manual runs test everything: the deploy gate relies on
        # "CI passed for this SHA" meaning the whole suite.
        return dict.fromkeys(SCOPES, True)
    return scopes_for(changed_paths())


def verify(needs: dict) -> list[str]:
    """Return the reasons this run must not count as green (empty means it is)."""
    problems = []
    outputs = needs.get("scope", {}).get("outputs", {})
    for name, info in sorted(needs.items()):
        result = info.get("result")
        if result == "success":
            continue
        if result == "skipped" and outputs.get(name) == "false":
            continue
        problems.append(f"{name}: {result}")
    for name in SCOPES:
        if name not in needs:
            problems.append(f"{name}: missing from the aggregate job's needs")
        if outputs.get(name) not in ("true", "false"):
            problems.append(f"scope did not report whether '{name}' was needed")
    return problems


def main(argv: list[str]) -> int:
    if argv == ["detect"]:
        result = detect(os.environ["GITHUB_EVENT_NAME"])
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            for name, needed in result.items():
                line = f"{name}={str(needed).lower()}"
                fh.write(line + "\n")
                print(line)
        return 0
    if argv == ["verify"]:
        problems = verify(json.loads(os.environ["NEEDS"]))
        for problem in problems:
            print(f"::error title=CI required::{problem}")
        if not problems:
            print("Every job this change needs has passed.")
        return 1 if problems else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
