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


def harness(*extra: str, src: Path = BACKEND / "src", site: str = SITE, env: dict | None = None):
    # The host environment is not the locked image, so its versions are compared with the floors in requirements.txt, not the lock's pins.
    cmd = [sys.executable, str(SCRIPT), "--python", sys.executable, "--src", str(src), "--site", site, "--allow-python-mismatch",
           "--requirements", str(BACKEND / "requirements.txt"), *extra]
    return subprocess.run(cmd, capture_output=True, text=True, cwd="/", env=env)  # not the repository: the check must not depend on it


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


def test_the_check_loads_a_task_root_as_shallow_as_lambdas_with_the_images_environment():
    """Lambda's task root is /var/task. `core.config` derives repo paths from parents of its own file that do not
    exist that high up, and the image's ENV is what stops it. A temp dir under /tmp is that shallow (the Linux
    default; macOS's default is deep enough to hide it)."""
    r = harness(env={**os.environ, "TMPDIR": "/tmp"})
    assert r.returncode == 0, r.stdout + r.stderr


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


# ---------------------------------------------------------------------------------------- the image gates (fake docker CLI)

OVERLAY_SCRIPT = BACKEND / "scripts" / "verify-litellm-overlay-image.sh"


def _fake_docker(tmp_path: Path, *, info: int = 0, build: int = 0, probe: int = 0,
                 smoke: int = 0, changed_overlay_file: bool = False) -> dict:
    """A docker that records every call and lists the build context it was handed. `start -a` is the probe, `exec` the smoke."""
    log = tmp_path / "docker.log"
    bin_ = tmp_path / "docker"
    context = tmp_path / "context"
    bin_.write_text(f"""#!/bin/sh
echo "$@" >> {log}
case "$1" in
  info) exit {info} ;;
  build)
    for last; do :; done
    printf '%s\n' "$last" > {context}
    (cd "$last" && find . -type f | sort | sed 's|^|CONTEXT |') >> {log}
    exit {build}
    ;;
  image) echo "id=sha256:fake os/arch=linux/amd64 size=1"; exit 0 ;;
  create) echo fakectr; exit 0 ;;
  start) if [ "$2" = "-a" ]; then exit {probe}; fi; exit 0 ;;
  exec) exit {smoke} ;;
  cp)
    case "$2" in
      fakectr:/etc/litellm/*)
        if [ {int(changed_overlay_file)} = 1 ]; then
          printf '%s\n' changed > "$3"
        else
          cp "$(cat {context})/$(basename "$2")" "$3"
        fi
        ;;
    esac
    exit 0
    ;;
  rm|rmi|logs) exit 0 ;;
esac
exit 99
""")
    bin_.chmod(bin_.stat().st_mode | stat.S_IEXEC)
    return {**os.environ, "DOCKER": str(bin_), "DOCKER_LOG": str(log)}


def _gate(script: Path, env: dict):
    return subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env, cwd=str(BACKEND))


@pytest.mark.parametrize("script", [IMAGE_SCRIPT, OVERLAY_SCRIPT])
def test_without_a_docker_daemon_a_gate_is_pending_and_never_a_pass(tmp_path, script):
    r = _gate(script, _fake_docker(tmp_path, info=1))
    assert r.returncode == 3 and "PENDING" in r.stderr and "NOTHING" in r.stderr
    assert "build" not in (tmp_path / "docker.log").read_text()  # nothing was built, nothing was started


@pytest.mark.parametrize("script", [IMAGE_SCRIPT, OVERLAY_SCRIPT])
def test_a_failed_build_fails_the_gate(tmp_path, script):
    r = _gate(script, _fake_docker(tmp_path, build=1))
    assert r.returncode == 1 and "did not build" in r.stderr


@pytest.mark.parametrize("script", [IMAGE_SCRIPT, OVERLAY_SCRIPT])
def test_a_ref_that_does_not_exist_is_a_setup_error(tmp_path, script):
    r = _gate(script, {**_fake_docker(tmp_path), "REF": "no-such-ref-anywhere"})
    assert r.returncode == 2 and "is not a commit" in r.stderr


def test_a_failed_probe_in_the_worker_image_fails_the_gate(tmp_path):
    r = _gate(IMAGE_SCRIPT, _fake_docker(tmp_path, probe=1))
    assert r.returncode == 1 and "package probe failed inside the image" in r.stderr


def test_a_handler_that_fails_through_the_lambda_entrypoint_fails_the_gate(tmp_path):
    r = _gate(IMAGE_SCRIPT, _fake_docker(tmp_path, smoke=1))
    assert r.returncode == 1 and "did not behave through the Lambda entrypoint" in r.stderr


def test_a_failed_overlay_probe_fails_the_gate(tmp_path):
    r = _gate(OVERLAY_SCRIPT, _fake_docker(tmp_path, probe=1))
    assert r.returncode == 1 and "overlay probe failed inside the image" in r.stderr


def test_the_overlay_gate_refuses_a_byte_mismatch_before_start(tmp_path):
    env = _fake_docker(tmp_path, changed_overlay_file=True)
    r = _gate(OVERLAY_SCRIPT, env)
    assert r.returncode == 1 and "differs from" in r.stderr
    assert "start -a" not in Path(env["DOCKER_LOG"]).read_text()


def test_the_worker_gate_passes_only_when_build_probe_and_both_handlers_pass_and_is_isolated(tmp_path):
    env = _fake_docker(tmp_path)
    r = _gate(IMAGE_SCRIPT, env)
    assert r.returncode == 0 and "OK: the image built and the probe and both Lambda handlers passed" in r.stdout
    log = Path(env["DOCKER_LOG"]).read_text()
    context = [line.split()[1] for line in log.splitlines() if line.startswith("CONTEXT ")]
    assert context and all(p.startswith(("./platform/control_plane/backend/src/", "./platform/control_plane/backend/Dockerfile.secure-worker", "./platform/control_plane/backend/requirements"))
                           for p in context), context  # only what the Dockerfile copies, from `git archive`: no .git, .kiro, .env, working tree
    creates = [line for line in log.splitlines() if line.startswith("create ")]
    assert len(creates) == 3 and all("--network none" in c for c in creates)
    assert not [line for line in log.splitlines() if any(f in line.split() for f in ("-v", "--volume", "--mount", "--env-file", "--network=host", "--privileged"))]
    assert "AWS_PROFILE" not in log and "AWS_SESSION_TOKEN" not in log and "login" not in log and "push" not in log


def test_the_overlay_gate_passes_only_when_build_and_probe_pass_and_is_isolated(tmp_path):
    env = _fake_docker(tmp_path)
    r = _gate(OVERLAY_SCRIPT, env)
    assert r.returncode == 0 and "OK: the overlay image verified" in r.stdout and "module sha256 = " in r.stdout
    log = Path(env["DOCKER_LOG"]).read_text()
    context = [line.split()[1] for line in log.splitlines() if line.startswith("CONTEXT ")]
    assert sorted(context) == [
        "./Dockerfile", "./ck_coding_decision_event.py", "./ck_protected_readiness.py", "./ck_responses_parser.py",
        "./ck_responses_wire.py", "./ck_secure_guardrails.py", "./fixtures/codex_responses_0_180_0.json",
        "./litellm-upstream.json", "./test_coding_decision_event.py", "./test_protected_readiness.py",
        "./test_responses_parser.py", "./test_secure_guardrail_enforcement.py",
    ]
    (create,) = [line for line in log.splitlines() if line.startswith("create ")]
    assert "--network none" in create and "--add-host bedrock-runtime.us-east-1.amazonaws.com:127.0.0.1" in create
    assert not [line for line in log.splitlines() if any(f in line.split() for f in ("-v", "--volume", "--mount", "--env-file", "--privileged"))]
    assert "push" not in log and "login" not in log


def test_the_real_image_gates_here_never_report_a_pass_without_a_daemon():
    """Run with the actual `docker` of this machine. Without a daemon the answer is 3, never 0."""
    if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        pytest.skip("a Docker daemon is available: run the gates themselves to verify the images")
    for script in (IMAGE_SCRIPT, OVERLAY_SCRIPT):
        r = subprocess.run(["bash", str(script)], capture_output=True, text=True, cwd=str(BACKEND))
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


def test_the_worker_installs_only_the_hashed_lock():
    docker = (BACKEND / "Dockerfile.secure-worker").read_text()
    run = [line for line in docker.splitlines() if line.startswith("RUN pip install")]
    assert len(run) == 1 and "--require-hashes" in run[0] and "/opt/requirements.lock" in run[0]
    assert "REQUIRE_HASHES" not in docker and "requirements.txt" not in "\n".join(line for line in docker.splitlines() if line.startswith(("COPY", "RUN", "ARG")))
    assert str(SCRIPT.read_text()).count("--require-hashes") == 2  # both install paths (uv and pip) of the offline check
    lock = (BACKEND / "requirements.lock").read_text()
    assert "--hash=sha256:" in lock and "boto3==1.45.6" in lock


def test_an_unhashed_requirements_file_is_never_installed_by_the_offline_check(tmp_path):
    req = tmp_path / "r.txt"
    req.write_text("boto3>=1.34\n")
    r = harness("--install", "--requirements", str(req), site=str(tmp_path / "s"))
    assert r.returncode == 2 and "no hashes" in r.stderr


def test_an_installed_version_that_differs_from_the_lock_pin_is_refused(tmp_path):
    req = tmp_path / "r.txt"
    import importlib.metadata as md
    req.write_text(f"pydantic=={md.version('pydantic')}x\nboto3\n")
    r = harness("--requirements", str(req))
    assert r.returncode == 1 and "pins" in (r.stdout + r.stderr)


def test_the_image_gate_refuses_a_ref_without_the_lock(tmp_path):
    env = _fake_docker(tmp_path)
    r = subprocess.run(["bash", str(IMAGE_SCRIPT)], capture_output=True, text=True, env={**env, "REF": "0bbcf8ea87aa2b346c082ed31b4b6d5b2a1e06f8"}, cwd=str(BACKEND))
    if r.returncode == 2 and "is not a commit" in r.stderr:
        pytest.skip("the pre-lock commit is not in this clone")
    assert r.returncode == 2 and "requires the hashed lock" in r.stderr


# The first lines of two real emulator crashes seen verifying 8a50c0e under amd64 emulation. The second names no emulator package at all.
_EMULATOR_CRASH = """fatal error: 23 Dec 2026 22:27:24,710 [INFO] (rapid) INIT START(type: on-demand, phase: init)
select on synctest channel from outside bubble

goroutine 8 [running]:
golang.a2z.com/LambdaRuntimeInterfaceEmulator/internal/lambda/rapidcore.initContext.Wait(...)
"""
_EMULATOR_ROUTER_CRASH = """fatal error: concurrent map writes

goroutine 10 [running]:
internal/runtime/maps.fatal({0x84cfd0?, 0xcb0638?})
github.com/go-chi/chi/v5.(*Mux).routeHTTP(0x71dd2f00060, {0xce98e0, 0x71dd308e000}, 0x71dd308a140)
"""


def _failing_exec(tmp_path: Path, failures: int, logs: str, answer: str = "") -> dict:
    """The fake docker whose `exec` fails `failures` times (printing `answer`) while `docker logs` returns `logs`."""
    tmp_path.mkdir(exist_ok=True)
    env = _fake_docker(tmp_path)
    (tmp_path / "logs").write_text(logs)
    count = tmp_path / "execs"
    exec_case = f"""  exec) n=$(cat {count} 2>/dev/null || echo 0); echo $((n+1)) > {count}
        if [ "$n" -lt {failures} ]; then echo "{answer}"; exit 1; fi; exit 0 ;;"""
    fake = Path(env["DOCKER"])
    fake.write_text(fake.read_text().replace("  exec) exit 0 ;;", exec_case)
                    .replace("  cp|rm|rmi|logs) exit 0 ;;", f"  logs) cat {tmp_path / 'logs'}; exit 0 ;;\n  cp|rm|rmi) exit 0 ;;"))
    return env


@pytest.mark.parametrize("logs", [_EMULATOR_CRASH, _EMULATOR_CRASH + "goroutine frame\n" * 40000, _EMULATOR_ROUTER_CRASH],
                         ids=["short-log", "long-log", "router-crash"])
def test_one_emulator_crash_is_retried_and_reported(tmp_path, logs):
    r = _gate(IMAGE_SCRIPT, _failing_exec(tmp_path, 1, logs))
    assert r.returncode == 0, r.stderr[-2000:]
    assert "RETRY 1/3: the runtime interface emulator itself crashed" in r.stderr


def test_an_emulator_that_keeps_crashing_fails_the_gate(tmp_path):
    r = _gate(IMAGE_SCRIPT, _failing_exec(tmp_path, 99, _EMULATOR_CRASH))
    assert r.returncode == 1 and "crashed 3 times" in r.stderr


@pytest.mark.parametrize("logs,answer", [
    (_EMULATOR_CRASH, "FAIL x: got 1, want 2"),
    ("[ERROR] fatal error: could not read the job store\n", ""),
    ("fatal error: the handler printed this line itself\n", ""),
], ids=["wrong-answer", "handler-log-mentions-it", "no-go-crash-dump"])
def test_anything_else_that_fails_the_smoke_is_never_retried(tmp_path, logs, answer):
    r = _gate(IMAGE_SCRIPT, _failing_exec(tmp_path, 1, logs, answer))
    assert r.returncode == 1 and "RETRY" not in r.stderr and "did not behave through the Lambda entrypoint" in r.stderr
