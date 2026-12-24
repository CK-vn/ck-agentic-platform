"""Secure F1: a git deploy builds EXACTLY the approved commit, or nothing.

Runs the REAL source-acquisition command from `modules/codebuild/buildspec.yml` (and the
real build-phase guard) with `sh`, against a local temp git repository. Only `aws` is a
stub (it returns the local repo URL for `codecommit get-repository`), and `/tmp/` is
rewritten to a per-test directory. The "deploy" step after the guard is a stand-in that
records which source it would have deployed.

The race this closes: the executor checks the branch still points at the approved commit,
then the branch moves before CodeBuild clones it. The build must still use the approved
commit (or fail closed); a missing, malformed or unfetchable commit must fail before any
build step, with no repository code (hooks included) executed.
"""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

BUILDSPEC = Path(__file__).resolve().parents[2] / "infrastructure" / "modules" / "codebuild" / "buildspec.yml"
SFN = BUILDSPEC.parents[1] / "step_functions" / "main.tf"


def _phases():
    return yaml.safe_load(BUILDSPEC.read_text())["phases"]


def _source_command():
    (cmd,) = [c for c in _phases()["pre_build"]["commands"] if "CodeCommit Source Detected" in c]
    return cmd


def _build_guard():
    return _phases()["build"]["commands"][0]


def _git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def env(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git is required for the source-fetch regression")
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    _git(origin, "config", "user.email", "t@example.com")
    _git(origin, "config", "user.name", "t")
    (origin / "app.txt").write_text("approved\n")
    _git(origin, "add", "app.txt")
    _git(origin, "commit", "-q", "-m", "approved")
    approved = _git(origin, "rev-parse", "HEAD")

    # Stands in for /tmp/ inside CodeBuild. Its own path contains "/tmp/", as pytest's temp dir does on Linux, so
    # a second "/tmp/" rewrite of an already rooted path fails here on every OS and not only on the CI runner.
    root = tmp_path / "tmp" / "root"
    root.mkdir(parents=True)
    home = tmp_path / "home"
    home.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # A hook dir the build must never use: any git hook would leave a sentinel.
    hooks = tmp_path / "evil-hooks"
    hooks.mkdir()
    sentinel = tmp_path / "hook-ran"
    for name in ("post-checkout", "reference-transaction", "post-merge", "pre-auto-gc"):
        h = hooks / name
        h.write_text(f"#!/bin/sh\ntouch '{sentinel}'\n")
        h.chmod(h.stat().st_mode | stat.S_IEXEC)
    (home / ".gitconfig").write_text(f"[core]\n\thooksPath = {hooks}\n")
    aws_log = tmp_path / "aws.log"
    aws = bin_dir / "aws"
    aws.write_text(
        "#!/bin/sh\n"
        f"echo \"$*\" >> '{aws_log}'\n"
        "[ -n \"$FAKE_AWS_FAIL\" ] && exit 255\n"
        "case \"$*\" in *get-repository*) echo \"$FAKE_REPO_URL\" ;; esac\n"
    )
    aws.chmod(0o755)
    base = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "FAKE_REPO_URL": origin.as_uri(),
        "CODECOMMIT_REPO": "kyc-repo",
        "CODECOMMIT_BRANCH": "main",
        "CODECOMMIT_COMMIT": approved,
        "AWS_TARGET_REGION": "us-east-1",
        "ARCHIVE_BUCKET": "",
        "ARCHIVE_KEY": "",
    }

    def run(**overrides):
        e = {**base, **overrides}
        src = subprocess.run(["sh", "-c", _source_command().replace("/tmp/", f"{root}/")],
                             env=e, capture_output=True, text=True)
        # The build phase runs as its own process so the guard alone is what stops it,
        # independent of CodeBuild's phase-transition rules.
        # Only the buildspec's own "/tmp/" paths are rewritten: the appended step is already rooted.
        deploy = (_build_guard().replace("/tmp/", f"{root}/").rstrip("\n")
                  + f'\ncd "{root}/workspace" && cat app.txt > "{root}/deployed.txt"\n')
        build = subprocess.run(["sh", "-c", deploy], env=e, capture_output=True, text=True)
        deployed = root / "deployed.txt"
        return {
            "src": src, "build": build,
            "deployed": deployed.read_text() if deployed.exists() else None,
            "head": _git(root / "workspace", "rev-parse", "HEAD") if (root / "workspace" / ".git").exists()
            and src.returncode == 0 else None,
            "hook_ran": sentinel.exists(),
            "aws_calls": aws_log.read_text().splitlines() if aws_log.exists() else [],
        }

    def move_branch():
        (origin / "app.txt").write_text("moved\n")
        _git(origin, "commit", "-qam", "pushed after the executor check")
        return _git(origin, "rev-parse", "HEAD")

    return {"run": run, "approved": approved, "move_branch": move_branch}


def test_branch_moved_after_the_executor_check_still_builds_the_approved_commit(env):
    moved = env["move_branch"]()
    assert moved != env["approved"]
    out = env["run"]()
    assert out["src"].returncode == 0, out["src"].stderr
    assert out["head"] == env["approved"]
    assert out["deployed"] == "approved\n"
    assert out["hook_ran"] is False


@pytest.mark.parametrize("commit", [
    "",                                   # missing
    "abc1234",                            # abbreviated
    "main",                               # a branch name, i.e. a mutable ref
    "A" * 40,                             # uppercase is not the canonical form
    "a" * 41,
    "a" * 40 + "\nmain",                  # smuggled second line
    "--upload-pack=touch /tmp/pwned",     # option injection
])
def test_missing_or_malformed_commit_fails_before_any_fetch_or_build(env, commit):
    env["move_branch"]()
    out = env["run"](CODECOMMIT_COMMIT=commit)
    assert out["deployed"] != "moved\n"  # never the branch tip
    assert out["src"].returncode != 0
    assert out["aws_calls"] == []  # refused before even resolving the repository
    assert out["build"].returncode != 0 and out["deployed"] is None
    assert out["hook_ran"] is False


def test_an_unfetchable_commit_fails_closed_without_falling_back_to_the_branch(env):
    env["move_branch"]()
    out = env["run"](CODECOMMIT_COMMIT="0123456789abcdef0123456789abcdef01234567")
    assert out["src"].returncode != 0
    assert "could not be fetched" in out["src"].stderr
    assert out["build"].returncode != 0 and out["deployed"] is None
    assert out["hook_ran"] is False


def test_an_unavailable_repository_fails_closed(env):
    out = env["run"](FAKE_AWS_FAIL="1")
    assert out["src"].returncode != 0
    assert out["build"].returncode != 0 and out["deployed"] is None


def test_the_state_machine_hands_codebuild_the_approved_commit():
    """The executor's `codecommit_commit` must reach CodeBuild as CODECOMMIT_COMMIT; an
    unmapped field leaves the build on the branch tip (the gap this closes)."""
    tf = SFN.read_text()
    assert '{ Name = "CODECOMMIT_COMMIT", "Value.$" = "$.codecommit_commit", Type = "PLAINTEXT" }' in tf
    assert '\\"codecommit_commit\\":\\"\\"' in tf  # NormalizeBuildInput default: empty -> fails closed
