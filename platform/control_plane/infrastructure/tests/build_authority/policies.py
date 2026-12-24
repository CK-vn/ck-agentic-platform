"""Render the build policies with Terraform and decide requests with the offline simulator."""

from __future__ import annotations

import functools
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixture"
PREFIX, ACCOUNT = "ava-cp-dev-223333", "111122223333"
AUTHORITIES = ("shared", "gateway", "foundation", "frontier")


def _run(*args: str, cwd: Path = FIXTURE, stdin: str = "") -> str:
    done = subprocess.run(args, cwd=cwd, input=stdin, capture_output=True, text=True)
    assert done.returncode == 0, f"{args[:2]} failed:\n{done.stdout[-3000:]}{done.stderr[-3000:]}"
    return done.stdout


def rendered(variables: str = "{}") -> dict:
    """{authority: {"boundary": doc, "identity": {name: doc}}} as strings, from a real plan."""
    return _planned(variables)


@functools.lru_cache(maxsize=None)
def _planned(variables: str) -> dict:
    if not (FIXTURE / ".terraform").is_dir():
        _run("terraform", "init", "-input=false", "-no-color")
    plan = FIXTURE / f"p{abs(hash(variables))}.tfplan"
    _run("terraform", "plan", "-input=false", "-no-color", "-lock=false", "-refresh=false", f"-out={plan}",
         *(f"-var={k}={json.dumps(v)}" for k, v in json.loads(variables).items()))
    try:
        shown = json.loads(_run("terraform", "show", "-json", str(plan)))
    finally:
        plan.unlink()
    return shown["planned_values"]["outputs"]["policies"]["value"]


def boundary_arn(authority: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:policy/{PREFIX}-build-{authority}-boundary"


def decide(cases: list, *, identity: list, boundary: "str | None" = None) -> list:
    """The simulator's {decision, resources} for every case, in order. Four processes share the work."""
    question = {"policies": [json.loads(p) if isinstance(p, str) else p for p in identity],
                "boundaries": [json.loads(boundary)] if boundary else None}
    size = max(1, -(-len(cases) // 4))
    parts = [cases[i:i + size] for i in range(0, len(cases), size)]
    with ThreadPoolExecutor(4) as pool:
        answers = pool.map(lambda part: json.loads(_run(
            "node", str(HERE / "simulate.mjs"), cwd=HERE, stdin=json.dumps({**question, "cases": part}))), parts)
        return [answer for part in answers for answer in part]


def build_decides(authority: str, cases: list, variables: str = "{}") -> list:
    """What the build's own role may do."""
    return decide(cases, identity=list(rendered(variables)[authority]["identity"].values()))


ADMIN = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def created_role_decides(authority: str, cases: list, variables: str = "{}") -> list:
    """What a role made by the build may do, when the template gave it full administrator rights."""
    return decide(cases, identity=[ADMIN], boundary=rendered(variables)[authority]["boundary"])
