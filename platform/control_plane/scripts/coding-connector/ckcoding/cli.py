"""ck-coding: enroll this Mac, report client versions and launch governed coding sessions."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import accept, adapters, session as sessions, verify
from .api import Api, api_root, parse_session, require_id, require_str
from .errors import ConnectorError
from .keychain import Keychain

CLIENTS = {"claude": "claude-code", "codex": "codex-cli", "kiro": "kiro-cli"}


def state_dir() -> Path:
    return adapters.state_dir(os.environ)


def load_config() -> dict:
    path = state_dir() / "config.json"
    try:
        config = json.loads(path.read_text())
        return {**config, "api_root": api_root(config["api_root"]), "device_id": require_id(config, "device_id")}
    except FileNotFoundError:
        raise ConnectorError("This Mac is not enrolled. Run: ck-coding enroll --api-url <url>") from None
    except (ValueError, KeyError, TypeError, OSError):
        raise ConnectorError(f"The local enrollment record {path} is damaged. Remove it and enroll again.") from None


def save_config(config: dict) -> None:
    directory = state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = directory / "config.json.tmp"
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        json.dump(config, handle, indent=2)
    os.replace(temporary, directory / "config.json")


def account(config: dict) -> str:
    return f"{config['api_root']}#{config['device_id']}"


def device_api(config: dict, keychain) -> Api:
    try:
        expires = datetime.fromisoformat(str(config.get("expires_at", "")).replace("Z", "+00:00"))
    except ValueError:
        expires = None  # unknown format: the server enforces expiry
    if expires and expires.tzinfo and expires <= datetime.now(timezone.utc):
        raise ConnectorError("The device credential has expired. Run ck-coding forget, then enroll again.")
    token = keychain.get(account(config))
    if not token:
        raise ConnectorError("No device credential in the Keychain. Run ck-coding forget, then enroll again.")
    return Api(config["api_root"], token)


def client_version(harness: str, env: dict):
    """Return (path, version) for an installed client, (path, None) if it will not say, else None."""
    path = shutil.which(adapters.BINARIES[harness], path=env.get("PATH"))
    if not path:
        return None
    try:
        output = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=20,
                                env=adapters.isolated_env(env)).stdout
    except (OSError, subprocess.SubprocessError):
        return path, None
    match = re.search(r"\b\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?\b", output)
    return path, match.group(0) if match else None


def installed(env: dict) -> list:
    found = []
    for harness in adapters.BINARIES:
        result = client_version(harness, env)
        if result and result[1]:
            found.append({"harness": harness, "version": result[1]})
    return found


def heartbeat(api: Api, config: dict, harnesses: list) -> None:
    body = {"harnesses": harnesses}
    if config.get("applied_policy_version") is not None:
        body["applied_policy_version"] = config["applied_policy_version"]
    api.post(f"/devices/{config['device_id']}/heartbeat", body)


def cmd_enroll(args, keychain) -> int:
    root = api_root(args.api_url)
    if (state_dir() / "config.json").exists():
        raise ConnectorError("Already enrolled. Run ck-coding forget before enrolling again.")
    if sys.stdin.isatty():
        code = getpass.getpass("Enrollment code: ").strip()
    else:
        code = sys.stdin.readline().strip()
    if not code:
        raise ConnectorError("No enrollment code given.")
    # Fail on a locked Keychain before the one-time code is spent.
    keychain.set(f"{root}#preflight", "preflight")
    keychain.delete(f"{root}#preflight")
    # The contract's exchange body is {code} only; the device name was given when the code was created.
    reply = Api(root).post("/enrollments/exchange", {"code": code}, redact=(code,))
    config = {"api_root": root, "device_id": require_id(reply, "device_id"),
              "expires_at": reply.get("expires_at"), "device_name": args.device_name}
    token = require_str(reply, "device_token", "a device token")
    keychain.set(account(config), token)
    save_config(config)
    print(f"Enrolled device {config['device_id']} (expires {config['expires_at']}).")
    heartbeat(Api(root, token), config, installed(dict(os.environ)))
    return 0


def cmd_heartbeat(args, keychain) -> int:
    config = load_config()
    harnesses = installed(dict(os.environ))
    heartbeat(device_api(config, keychain), config, harnesses)
    for item in harnesses:
        print(f"Reported {item['harness']} {item['version']}")
    if not harnesses:
        print("Reported no installed clients.")
    return 0


def cmd_status(args, keychain) -> int:
    config = load_config()
    print(f"Control plane: {config['api_root']}")
    print(f"Device: {config['device_id']} (expires {config.get('expires_at')})")
    print(f"Credential in Keychain: {'yes' if keychain.get(account(config)) else 'NO'}")
    for harness in adapters.BINARIES:
        result = client_version(harness, dict(os.environ))
        print(f"{harness}: {(result[1] or 'version unreadable') if result else 'not installed'}")
    return 0


def close_session(api: Api, session_id: str) -> bool:
    """Best effort: ask the control plane to revoke the session's credentials. Never raises.

    Returns True only when the control plane confirms the revocation."""
    try:
        state = api.post(f"/sessions/{session_id}/close", {}, timeout=10).get("state")
        if state == "revoked":
            return True
        reason = state if state in ("revoke_pending", "revoke_failed") else "no recognised state"
    except Exception as err:  # whatever fails here must not replace the client's exit status
        reason = str(err) if isinstance(err, ConnectorError) else type(err).__name__
    try:
        print(f"ck-coding: revocation of session {session_id} is not confirmed ({reason}). "
              f"Ask an operator to revoke session {session_id}.", file=sys.stderr)
    except OSError:
        pass  # the terminal is gone
    return False


def connect(harness: str, env: dict, keychain) -> tuple:
    """Everything needed before asking for a session. Sends a heartbeat."""
    found = client_version(harness, env)
    if not found:
        raise ConnectorError(f"'{adapters.BINARIES[harness]}' is not on PATH.")
    binary, version = found
    if not version:
        raise ConnectorError(f"Could not read the version of {binary}; refusing to report a guessed one.")
    config = load_config()
    api = device_api(config, keychain)
    harnesses = installed(env)
    heartbeat(api, config, harnesses)
    return binary, version, config, api, harnesses


def session_request(api: Api, config: dict, harness: str, version: str):
    def request():
        reply = api.post("/sessions", {
            "device_id": config["device_id"], "harness": harness, "version": version})
        return reply, require_id(reply, "session_id")
    return request


def closing(api: Api):
    return sessions.interruptible_close(lambda session_id: close_session(api, session_id))


def cmd_verify_mcp(args, keychain) -> int:
    harness = "kiro-cli"
    _, version, config, api, _ = connect(harness, dict(os.environ), keychain)
    with closing(api) as issue:
        issued = parse_session(issue(session_request(api, config, harness, version)), harness)
        print(f"session {issued['session_id']}")
        gateway = issued["mcp_gateway"]
        passed = verify.run_checks(gateway["url"], gateway["token"])
    return 0 if passed else 1


def cmd_accept(args, keychain) -> int:
    harness = CLIENTS[args.client]
    if args.outside_model and harness == "kiro-cli":
        raise ConnectorError("--outside-model applies to claude and codex; Kiro's inference is native.")
    if args.report_json is None:
        if args.environment is not None:
            raise ConnectorError("--environment requires --report-json.")
        return _run_accept(args, keychain, harness, None)
    evidence = accept.Evidence(harness, args.environment, args.await_revoke)
    if harness != "kiro-cli" and not args.outside_model:
        evidence.record("model_outside_policy", "blocked", "outside_alias_unconfirmed")
    try:
        return _run_accept(args, keychain, harness, evidence)
    finally:
        evidence.write(args.report_json)


def _run_accept(args, keychain, harness: str, evidence: accept.Evidence | None) -> int:
    _, version, config, api, _ = connect(harness, dict(os.environ), keychain)
    if evidence is not None:
        evidence.set_version(version)
    closed = []

    def close(session_id):
        started = time.monotonic()
        confirmed = close_session(api, session_id)
        closed.append(confirmed)
        if evidence is not None:
            evidence.record("session_close", "pass" if confirmed else "fail",
                            None if confirmed else "close_not_confirmed", started)

    with sessions.interruptible_close(close) as issue:
        started = time.monotonic()
        try:
            payload = issue(session_request(api, config, harness, version))
            if evidence is not None and payload.get("mcp_gateway") is None:
                evidence.record("mcp_allow_deny", "blocked", "mcp_not_issued")
                evidence.record("mcp_after_revoke", "blocked", "mcp_not_issued")
            issued = parse_session(payload, harness)
        except ConnectorError:
            if evidence is not None:
                evidence.record("session_open", "fail", "session_unusable", started)
            raise
        if evidence is not None:
            evidence.record("session_open", "pass", None, started)
        print(f"session {issued['session_id']} | policy {issued['policy_version']} | "
              f"route {issued['model_route']}", flush=True)
        probes = accept.Probes(harness, issued, args.outside_model, evidence)
        passed = probes.allow()
        if args.await_revoke:
            passed = probes.await_revoke(issued["session_id"], args.await_revoke) and passed
    confirmed = closed == [True]
    passed = accept.report(confirmed, "session close", "revoked" if confirmed else "not confirmed") and passed
    if not args.await_revoke:
        passed = probes.refused() and passed
    if evidence is None:
        print("ACCEPTED" if passed else "NOT ACCEPTED")
    else:
        print("PROBES PASSED" if passed else "PROBES FAILED")
    return 0 if passed else 1


def cmd_run(args, keychain) -> int:
    harness = CLIENTS[args.client]
    extra = args.client_args[1:] if args.client_args[:1] == ["--"] else args.client_args
    env = dict(os.environ)
    adapters.check_args(harness, extra)
    adapters.check_managed(harness)
    adapters.check_mcp_sources(harness, Path.cwd().resolve(), env)
    binary, version, config, api, harnesses = connect(harness, env, keychain)
    adapters.check_version(harness, version)
    if harness == "kiro-cli":
        adapters.check_kiro_home(binary, env)
        profile = shlex.quote(str(adapters.kiro_profile(env)))
        print(f"ck-coding: Kiro uses the pilot profile {profile}. If it asks you to sign in, run: "
              f"KIRO_HOME={profile} kiro-cli login", file=sys.stderr)
    root = state_dir() / "sessions"
    sessions.sweep(root)
    with closing(api) as issue:
        issued = parse_session(issue(session_request(api, config, harness, version)), harness)
        home = sessions.new_home(root)
        try:
            plan = adapters.PLANNERS[harness](binary, issued, home, extra, env)
            config["applied_policy_version"] = issued["policy_version"]
            save_config(config)
            try:
                heartbeat(api, config, harnesses)
            except ConnectorError as err:
                print(f"ck-coding: warning: applied policy version not reported: {err}", file=sys.stderr)
            print(f"ck-coding: session {issued['session_id']} | policy {issued['policy_version']} | "
                  f"route {issued['model_route']}", file=sys.stderr)
            status = sessions.run(plan, home)
        finally:
            shutil.rmtree(home, ignore_errors=True)
    if status:
        print(f"ck-coding: {adapters.BINARIES[harness]} exited with status {status}. No other provider was tried.",
              file=sys.stderr)
    return status


def cmd_forget(args, keychain) -> int:
    config = load_config()
    keychain.delete(account(config))
    sessions.sweep(state_dir() / "sessions")
    (state_dir() / "config.json").unlink()
    print(f"Removed the local credential for device {config['device_id']}. "
          "This does not revoke it on the server; ask an operator to do that.")
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="ck-coding", description=__doc__)
    commands = top.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser("enroll", help="exchange a one-time code (read from a prompt or stdin)")
    enroll.add_argument("--api-url", required=True)
    enroll.add_argument("--device-name", default=socket.gethostname(), help="local label only")
    enroll.set_defaults(func=cmd_enroll)
    for name, func, text in (("heartbeat", cmd_heartbeat, "report installed client versions"),
                             ("status", cmd_status, "show the local enrollment"),
                             ("forget", cmd_forget, "delete the local credential"),
                             ("verify-mcp", cmd_verify_mcp,
                              "check the MCP gateway with a Kiro session; does not start Kiro")):
        commands.add_parser(name, help=text).set_defaults(func=func)
    check = commands.add_parser("accept", help="check allow, deny and revoke for one client's session")
    check.add_argument("client", choices=sorted(CLIENTS))
    check.add_argument("--outside-model", metavar="ALIAS",
                       help="a model the gateway serves but this session's key must not reach (claude, codex)")
    check.add_argument("--await-revoke", type=int, metavar="SECONDS",
                       help="wait for an operator to revoke the session before closing it")
    check.add_argument("--report-json", type=Path, metavar="PATH", help="write a private JSON case report")
    check.add_argument("--environment", metavar="ALIAS", help="operator-reported environment alias for the report")
    check.set_defaults(func=cmd_accept)
    launch = commands.add_parser("run", help="start a governed client session")
    launch.add_argument("client", choices=sorted(CLIENTS))
    launch.add_argument("client_args", nargs=argparse.REMAINDER, help="arguments for the client, after --")
    launch.set_defaults(func=cmd_run)
    return top


def main(argv=None, keychain=None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args, keychain or Keychain())
    except ConnectorError as err:
        print(f"ck-coding: {err}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"ck-coding: {err.strerror or type(err).__name__}: {err.filename or ''}".rstrip(": "), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
