"""Secure T09: the worker package is checked as Lambda will load it, and a failing check exits non-zero.

`scripts/verify_secure_worker_package.py` copies `src/` into a task root and runs a probe with `-I -S` (no repository, no
site-packages, no cwd on the path) so the import closure and the cold start are those of the copied source plus installed
dependencies alone. These tests run it for real (a subprocess, a real exit code) and break it on purpose. They use THIS test
environment's interpreter and dependencies (Python 3.12 here; the image is 3.11), so they prove the harness and the closure, not the image:
the image build is `verify-secure-worker-image.sh`, which has no Docker daemon in this environment.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
SCRIPT = BACKEND / "scripts" / "verify_secure_worker_package.py"
IMAGE_SCRIPT = BACKEND / "scripts" / "verify-secure-worker-image.sh"
SITE = sysconfig.get_paths()["purelib"]

pytestmark = pytest.mark.skipif(not (BACKEND / "src" / "secure" / "worker.py").is_file(), reason="backend source is not mounted")


def harness(*extra: str, src: Path = BACKEND / "src", site: str = SITE):
    cmd = [sys.executable, str(SCRIPT), "--python", sys.executable, "--src", str(src), "--site", site, "--allow-python-mismatch", *extra]
    return subprocess.run(cmd, capture_output=True, text=True, cwd="/")  # not the repository: the check must not depend on it


@pytest.fixture
def src_copy(tmp_path):
    dest = tmp_path / "src"
    shutil.copytree(BACKEND / "src", dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return dest


def test_the_worker_closure_and_cold_start_pass_from_the_copied_source_alone():
    r = harness()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OK: the worker package loads from the copied source" in r.stdout
    assert '"violations": []' in r.stdout
    for dist in ("boto3", "pydantic", "pydantic-settings"):
        assert f'"{dist}"' in r.stdout  # the third-party distributions the closure really uses are listed
    for dist in ("pytest", "moto", "uvicorn"):
        assert f'"{dist}"' not in r.stdout  # and test or server tooling is not among them


def test_a_missing_module_in_the_copied_source_is_a_failing_exit_code(src_copy):
    (src_copy / "secure" / "validation.py").unlink()
    r = harness(src=src_copy)
    assert r.returncode == 1 and "FAILED" in r.stderr


def test_a_test_only_dependency_in_the_closure_is_refused(src_copy):
    worker = src_copy / "secure" / "worker.py"
    worker.write_text(worker.read_text().replace("import json\n", "import json\nimport pytest  # noqa\n", 1))
    r = harness(src=src_copy)
    assert r.returncode == 1 and "forbidden module loaded: pytest" in r.stdout


def test_a_cold_start_that_touches_the_network_is_refused(src_copy):
    """The default GuardrailService runs an AWS discovery (and writes template rows) on construction. The worker must not."""
    worker = src_copy / "secure" / "worker.py"
    text = worker.read_text()
    assert "auto_sync=False" in text
    worker.write_text(text.replace("auto_sync=False", "auto_sync=True"))
    r = harness(src=src_copy)
    assert r.returncode == 1 and "construction opened network connections" in r.stdout


def test_a_handler_that_swallows_a_store_failure_is_refused(src_copy):
    worker = src_copy / "secure" / "worker.py"
    text = worker.read_text()
    worker.write_text(text.replace("            failures.append({\"itemIdentifier\": record[\"messageId\"]})", "            pass", 1))
    r = harness(src=src_copy)
    assert r.returncode == 1 and "an unreachable store must be a batch item failure" in r.stdout


def test_a_dependency_directory_that_lacks_a_requirement_fails(tmp_path):
    empty = tmp_path / "site"
    empty.mkdir()
    r = harness(site=str(empty))
    assert r.returncode == 1  # pydantic and boto3 are not importable from an empty dependency directory


@pytest.mark.parametrize("args,expect", [
    (["--python", "/nonexistent/python3"], "does not exist"),
    (["--src", "/nonexistent"], "not the backend src tree"),
])
def test_a_check_that_cannot_be_set_up_exits_2(args, expect):
    base = [sys.executable, str(SCRIPT), "--python", sys.executable, "--site", SITE, "--allow-python-mismatch"]
    for i in range(0, len(args), 2):  # an override replaces the default value of the same flag
        k = base.index(args[i]) if args[i] in base else None
        if k is not None:
            base[k + 1] = args[i + 1]
        else:
            base += args[i:i + 2]
    r = subprocess.run(base, capture_output=True, text=True, cwd="/")
    assert r.returncode == 2 and expect in r.stderr


def test_a_python_other_than_the_runtime_is_refused_unless_acknowledged():
    cmd = [sys.executable, str(SCRIPT), "--python", sys.executable, "--site", SITE]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd="/")
    if sys.version_info[:2] == (3, 11):
        assert r.returncode == 0
    else:
        assert r.returncode == 2 and "the worker image runs 3.11" in r.stderr


# ---------------------------------------------------------------------------------------- the image gate


def _fake_docker(tmp_path: Path, *, info: int, build: int = 0, run: int = 0) -> dict:
    bin_ = tmp_path / "docker"
    bin_.write_text(f"""#!/bin/sh
case "$1" in
  info) exit {info} ;;
  build) exit {build} ;;
  run) exit {run} ;;
esac
exit 99
""")
    bin_.chmod(bin_.stat().st_mode | stat.S_IEXEC)
    return {**os.environ, "DOCKER": str(bin_)}


def _image_gate(env):
    return subprocess.run(["bash", str(IMAGE_SCRIPT)], capture_output=True, text=True, env=env, cwd=str(BACKEND))


def test_without_a_docker_daemon_the_image_gate_is_pending_and_never_a_pass(tmp_path):
    r = _image_gate(_fake_docker(tmp_path, info=1))
    assert r.returncode == 3 and "PENDING" in r.stderr and "NOTHING was verified" in r.stderr


def test_a_failed_build_fails_the_image_gate(tmp_path):
    r = _image_gate(_fake_docker(tmp_path, info=0, build=1))
    assert r.returncode == 1 and "did not build" in r.stderr


def test_a_failed_probe_in_the_image_fails_the_image_gate(tmp_path):
    r = _image_gate(_fake_docker(tmp_path, info=0, build=0, run=1))
    assert r.returncode == 1 and "probe failed inside the image" in r.stderr


def test_the_image_gate_passes_only_when_build_and_probe_both_pass(tmp_path):
    r = _image_gate(_fake_docker(tmp_path, info=0))
    assert r.returncode == 0 and "OK: the image built and the probe passed inside it" in r.stdout


def test_the_real_image_gate_here_reports_pending_when_there_is_no_daemon():
    """Run with the actual `docker` of this machine. Without a daemon the answer is 3, never 0."""
    if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        pytest.skip("a Docker daemon is available: run the gate itself to verify the image")
    r = subprocess.run(["bash", str(IMAGE_SCRIPT)], capture_output=True, text=True, cwd=str(BACKEND))
    assert r.returncode == 3 and "PENDING" in r.stderr


def test_in_image_mode_needs_its_inputs():
    r = subprocess.run([sys.executable, str(SCRIPT), "--python", sys.executable, "--allow-python-mismatch", "--in-image", str(BACKEND / "src")],
                       capture_output=True, text=True, cwd="/")
    assert r.returncode == 2 and "--local-names" in r.stderr


def test_a_maintenance_function_that_accepts_one_marker_is_refused_by_the_package_check(src_copy):
    worker = src_copy / "secure" / "worker.py"
    text = worker.read_text()
    guard = 'if not (isinstance(event, dict) and event.get("source") == SCHEDULE_SOURCE and event.get("detail-type") == SCHEDULE_DETAIL_TYPE):'
    assert guard in text
    worker.write_text(text.replace(guard, 'if event.get("source") != SCHEDULE_SOURCE and event.get("detail-type") != SCHEDULE_DETAIL_TYPE:'))
    r = harness(src=src_copy)
    assert r.returncode == 1 and "accepted" in r.stdout
