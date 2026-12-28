"""Synthetic checks. From the coding-connector directory: python3 -B -m unittest discover -s tests -v"""
import contextlib
import io
import json
import os
import signal
import stat
import sys
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ckcoding import accept as acceptance, adapters, cli, session as sessions  # noqa: E402
from ckcoding.api import Api, check_url, parse_session  # noqa: E402
from ckcoding.errors import ConnectorError  # noqa: E402

DEVICE_TOKEN = "synthetic-device-token"
MODEL_KEY = "synthetic-model-key"
MCP_TOKEN = "synthetic-mcp-token"
SECRETS = (DEVICE_TOKEN, MODEL_KEY, MCP_TOKEN)


class FakeKeychain:
    def __init__(self):
        self.items = {}

    def get(self, account):
        return self.items.get(account)

    def set(self, account, secret):
        self.items[account] = secret

    def delete(self, account):
        self.items.pop(account, None)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, self.headers.get("Authorization"), body))
        entry = self.server.replies.get(self.path.rsplit("/", 1)[-1], (200, {}))
        status, reply = entry(body) if callable(entry) else entry
        if callable(reply):
            reply = reply(body)
        self.server.headers_seen.append(dict(self.headers))
        self.send_response(status)
        if 300 <= status < 400:
            self.send_header("Location", "/elsewhere")
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())

    def log_message(self, *args):
        pass


class ControlPlane(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.seen = []
        self.headers_seen = []
        self.replies = {}
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"

    def stop(self):
        self.shutdown()
        self.server_close()


def issued(**extra):
    reply = {"session_id": "sess-1", "policy_version": 3, "model_route": "gateway",
             "model_gateway": {"base_url": "https://gateway.example/v1", "model": "pilot-model", "api_key": MODEL_KEY},
             "mcp_gateway": {"url": "https://mcp.example/mcp", "token": MCP_TOKEN}}
    reply.update(extra)
    return reply


INHERITED = {"HOME": "/tmp/nohome", "PATH": "/usr/bin", "ANTHROPIC_API_KEY": "inherited", "OPENAI_API_KEY": "inherited",
             "ANTHROPIC_BASE_URL": "https://elsewhere.example", "CLAUDE_CODE_OAUTH_TOKEN": "inherited",
             "CODEX_API_KEY": "inherited", "NODE_TLS_REJECT_UNAUTHORIZED": "0"}


class Adapters(unittest.TestCase):
    def plan(self, harness, args=(), **extra):
        return adapters.PLANNERS[harness]("/bin/client", parse_session(issued(**extra), harness),
                                          Path("/tmp/session-home"), list(args), dict(INHERITED))

    def test_credentials_stay_out_of_argv_and_files(self):
        for harness in adapters.BINARIES:
            plan = self.plan(harness)
            written = " ".join(plan.argv) + "".join(plan.files.values())
            for secret in SECRETS:
                self.assertNotIn(secret, written, harness)

    def test_inherited_provider_auth_is_removed_for_gateway_clients(self):
        for harness in ("claude-code", "codex-cli"):
            env = self.plan(harness).env
            self.assertNotIn("inherited", env.values(), harness)
            self.assertNotIn("NODE_TLS_REJECT_UNAUTHORIZED", env)

    def test_claude_uses_the_gateway_root_and_ignores_repository_settings(self):
        plan = self.plan("claude-code")
        self.assertEqual(plan.env["ANTHROPIC_BASE_URL"], "https://gateway.example")
        self.assertEqual(plan.env["ANTHROPIC_AUTH_TOKEN"], MODEL_KEY)
        self.assertEqual(plan.argv[1:3], ["--setting-sources", "user"])
        self.assertIn("--strict-mcp-config", plan.argv)
        for name in ("ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
                     "ANTHROPIC_DEFAULT_MODEL", "CLAUDE_CODE_AUTO_MODE_MODEL", "CLAUDE_CODE_WEB_SEARCH_MODEL"):
            self.assertEqual(plan.env[name], "pilot-model", name)
        # Claude blanks credential-looking names in MCP headers; see CLAUDE_MCP_VAR.
        mcp = plan.files[Path("/tmp/session-home/mcp.json")]
        self.assertIn("${CK_CODING_MCP_BEARER}", mcp)
        self.assertEqual(plan.env["CK_CODING_MCP_BEARER"], MCP_TOKEN)

    def test_codex_uses_responses_in_an_isolated_home(self):
        plan = self.plan("codex-cli")
        config = plan.files[Path("/tmp/session-home/config.toml")]
        self.assertIn('wire_api = "responses"', config)
        self.assertIn('base_url = "https://gateway.example/v1"', config)
        self.assertEqual(plan.env["CODEX_HOME"], "/tmp/session-home")
        self.assertIn(f'[projects.{json.dumps(str(Path.cwd().resolve()))}]\ntrust_level = "untrusted"', config)
        self.assertIn("--no-daemon", plan.argv)
        self.assertNotIn("--no-daemon", self.plan("codex-cli", ["exec", "hi"]).argv)

    def test_kiro_refuses_mcp_definitions_in_the_pilot_profile(self):
        for name, text in (("settings/mcp.json", '{"mcpServers": {"x": {"url": "u"}}}'),
                           ("powers/installed/p/mcp.json", '{"mcpServers": {"x": {"url": "u"}}}'),
                           ("settings/mcp.json", '{"powers": {"mcpServers": {"x": {"url": "u"}}}}'),
                           ("agents/mine.json", '{"mcpServers": {}}')):
            with tempfile.TemporaryDirectory() as directory:
                env = {"CK_CODING_STATE_DIR": str(Path(directory) / "state")}
                path = adapters.kiro_profile(env) / name
                path.parent.mkdir(parents=True)
                path.write_text(text)
                with self.assertRaises(ConnectorError, msg=name):
                    adapters.check_mcp_sources("kiro-cli", Path(directory), env)

    def test_kiro_refuses_a_linked_or_shared_profile(self):
        for link in ("kiro-home", "kiro-home/agents", "kiro-home/settings"):
            with tempfile.TemporaryDirectory() as directory:
                env = {"HOME": str(Path(directory) / "h"), "CK_CODING_STATE_DIR": str(Path(directory) / "state")}
                elsewhere = Path(directory) / "elsewhere"
                elsewhere.mkdir()
                path = Path(env["CK_CODING_STATE_DIR"]) / link
                path.parent.mkdir(parents=True)
                path.symlink_to(elsewhere)
                with self.assertRaises(ConnectorError, msg=link):
                    adapters.check_mcp_sources("kiro-cli", Path(directory), env)
        with tempfile.TemporaryDirectory() as directory:
            env = {"HOME": directory, "CK_CODING_STATE_DIR": str(Path(directory) / ".kiro")}
            with self.assertRaises(ConnectorError):
                adapters.check_mcp_sources("kiro-cli", Path(directory) / "work", env)

    def test_kiro_profile_allows_another_live_session(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {"CK_CODING_STATE_DIR": str(Path(directory) / "state")}
            path = adapters.kiro_profile(env) / "agents" / "ck-coding-other.json"
            path.parent.mkdir(parents=True)
            path.write_text('{"mcpServers": {"ck-gateway": {}}}')
            adapters.check_mcp_sources("kiro-cli", Path(directory), env)

    def test_kiro_engine_cannot_be_overridden(self):
        for args in (["--v2"], ["--v3"], ["--agent-engine", "v2"], ["--agent-engine=v2"], ["--classic"],
                     ["--legacy-ui"]):
            with self.assertRaises(ConnectorError, msg=args):
                adapters.check_args("kiro-cli", args)

    def test_kiro_refuses_versions_without_verified_isolation(self):
        for version in ("3.13.9", "2.20.0"):
            with self.assertRaises(ConnectorError, msg=version):
                adapters.check_version("kiro-cli", version)
        for version in ("3.14.0", "3.15.1", "4.0.0"):
            adapters.check_version("kiro-cli", version)
        adapters.check_version("claude-code", "1.0.0")

    def test_kiro_refuses_a_workspace_that_declares_mcp_servers(self):
        for name, text in ((".kiro/settings/mcp.json", '{"mcpServers": {"x": {"command": "x"}}}'),
                           (".kiro/settings/mcp.json", "not json"),
                           (".kiro/agents/a.json", '{"name": "a", "mcpServers": {}}'),
                           (".kiro/agents/b.md", "---\nname: b\nincludeMcpJson: true\n---\n")):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / name
                path.parent.mkdir(parents=True)
                path.write_text(text)
                env = {"HOME": str(Path(directory) / "h")}
                with self.assertRaises(ConnectorError, msg=text):
                    adapters.check_mcp_sources("kiro-cli", Path(directory), env)
                adapters.check_mcp_sources("claude-code", Path(directory), env)

    def test_kiro_accepts_a_workspace_without_mcp_servers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".kiro" / "settings").mkdir(parents=True)
            (root / ".kiro" / "agents").mkdir()
            (root / ".kiro" / "settings" / "mcp.json").write_text('{"mcpServers": {}}')
            (root / ".kiro" / "agents" / "plain.json").write_text('{"name": "plain", "tools": ["read"]}')
            adapters.check_mcp_sources("kiro-cli", root, {"HOME": str(root / "h")})

    def test_kiro_checks_up_to_the_repository_root(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            (repo / "sub").mkdir(parents=True)
            (repo / ".git").mkdir()
            (repo / ".kiro" / "settings").mkdir(parents=True)
            (repo / ".kiro" / "settings" / "mcp.json").write_text('{"mcpServers": {"x": {"url": "u"}}}')
            env = {"HOME": str(Path(directory) / "h")}
            with self.assertRaises(ConnectorError):
                adapters.check_mcp_sources("kiro-cli", repo / "sub", env)
            # Outside a repository the parents are not the workspace (one is usually the home directory).
            (repo / ".git").rmdir()
            adapters.check_mcp_sources("kiro-cli", repo / "sub", env)

    def test_kiro_keeps_native_auth_and_scopes_mcp(self):
        plan = self.plan("kiro-cli", model_gateway=None)
        ((path, text),) = plan.files.items()
        agent = json.loads(text)
        profile = Path(os.path.realpath("/tmp/nohome/.ck-coding-connector/kiro-home"))
        self.assertEqual(path, profile / "agents" / "ck-coding-sess-1.json")
        self.assertEqual(plan.env["KIRO_HOME"], str(profile))
        self.assertEqual(plan.argv[1:4], ["chat", "--agent-engine", "v3"])
        self.assertFalse(agent["includeMcpJson"])
        self.assertEqual(list(agent["mcpServers"]), ["ck-gateway"])
        self.assertEqual(plan.env["ANTHROPIC_API_KEY"], "inherited")

    def test_override_arguments_are_refused(self):
        for harness, args in (("claude-code", ["--settings=x"]), ("claude-code", ["auth"]),
                              ("codex-cli", ["-cmodel_provider=openai"]), ("codex-cli", ["exec", "--profile", "x"]),
                              ("codex-cli", ["login"]), ("codex-cli", ["-C/elsewhere"]), ("kiro-cli", ["--agent", "x"]), ("kiro-cli", ["-a"])):
            with self.assertRaises(ConnectorError, msg=args):
                adapters.check_args(harness, args)
        adapters.check_args("claude-code", ["-p", "say hello"])
        adapters.check_args("codex-cli", ["exec", "--", "--model"])

    def test_linked_worktree_includes_the_main_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            main, linked = Path(directory).resolve() / "main", Path(directory).resolve() / "linked"
            (main / ".git" / "worktrees" / "linked").mkdir(parents=True)
            linked.mkdir()
            (linked / ".git").write_text(f"gitdir: {main}/.git/worktrees/linked\n")
            self.assertIn(main, adapters.project_dirs(linked))

    def test_managed_provider_settings_block_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "managed.json"
            path.write_text('{"env":{"ANTHROPIC_BASE_URL":"x"}}')
            with self.assertRaises(ConnectorError):
                adapters.check_managed("claude-code", {"claude-code": (path, ("ANTHROPIC_",))})


class Responses(unittest.TestCase):
    def test_missing_integrations_fail(self):
        for harness, extra in (("claude-code", {"model_gateway": None}), ("codex-cli", {"model_gateway": None}),
                               ("kiro-cli", {"mcp_gateway": None})):
            with self.assertRaises(ConnectorError, msg=harness):
                parse_session(issued(**extra), harness)

    def test_bad_issued_values_fail(self):
        for gateway in ({"base_url": "http://gateway.example", "model": "m", "api_key": "k"},
                        {"base_url": "https://u:p@gateway.example", "model": "m", "api_key": "k"},
                        {"base_url": "https://gateway.example", "model": "--oss", "api_key": "k"},
                        {"base_url": "https://gateway.example", "model": "m"}):
            with self.assertRaises(ConnectorError):
                parse_session(issued(model_gateway=gateway), "claude-code")
        with self.assertRaises(ConnectorError):
            parse_session(issued(session_id="../x"), "kiro-cli")

    def test_url_rules(self):
        check_url("http://localhost:8000", "u")
        with self.assertRaises(ConnectorError):
            check_url("http://example.com", "u")

    def test_errors_redact_and_redirects_are_not_followed(self):
        server = ControlPlane()
        self.addCleanup(server.stop)
        api = Api(server.url, DEVICE_TOKEN)
        server.replies["sessions"] = (403, {"detail": f"denied {DEVICE_TOKEN}"})
        with self.assertRaises(ConnectorError) as caught:
            api.post("/sessions", {})
        self.assertIn("403", str(caught.exception))
        self.assertNotIn(DEVICE_TOKEN, str(caught.exception))
        server.replies["sessions"] = (307, {})
        with self.assertRaises(ConnectorError):
            api.post("/sessions", {})
        self.assertEqual(len(server.seen), 2)


class EndToEnd(unittest.TestCase):
    """Enroll and launch a stand-in client against a loopback control plane."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.server = ControlPlane()
        self.addCleanup(self.server.stop)
        self.server.replies["exchange"] = (200, {"device_id": "dev-1", "device_token": DEVICE_TOKEN,
                                                 "expires_at": "2999-01-01T00:00:00Z"})
        self.server.replies["sessions"] = (200, issued())
        self.server.replies["close"] = (200, {"state": "revoked"})
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self.record = self.root / "launch.json"
        for name, version in (("claude", "1.2.3 (Claude Code)"), ("codex", "codex-cli 4.5.6"),
                              ("kiro-cli", "kiro-cli 7.8.9")):
            fake = bin_dir / name
            fake.write_text(f"""#!{sys.executable}
import json, os, sys
if sys.argv[1:] == ["--version"]:
    print("{version}"); sys.exit(0)
if sys.argv[1:] == ["agent", "list"]:
    print("Global: " + os.environ.get("FAKE_KIRO_HOME", os.environ.get("KIRO_HOME", "")) + "/agents")
    sys.exit(int(os.environ.get("FAKE_LIST_EXIT", "0")))
dirs = [os.environ.get("CLAUDE_CONFIG_DIR") or os.environ.get("CODEX_HOME"),
        os.path.join(os.environ.get("KIRO_HOME", ""), "agents")]
files = {{}}
for d in dirs:
    if d and os.path.isdir(d):
        for f in os.listdir(d):
            p = os.path.join(d, f)
            files[p] = [os.stat(p).st_mode & 0o777, open(p).read()]
with open({str(self.record)!r}, "w") as out:
    json.dump({{"argv": sys.argv[1:], "files": files}}, out)
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
""")
            fake.chmod(0o700)
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.root), "PATH": str(bin_dir),
                                               "CK_CODING_STATE_DIR": str(self.root / "state")})
        patcher.start()
        self.addCleanup(patcher.stop)
        # The developer's own client variables must not reach the stand-in clients.
        for name in ("KIRO_HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR"):
            os.environ.pop(name, None)
        self.keychain = FakeKeychain()

    def cli(self, *argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("sys.stdin", io.StringIO(stdin)), mock.patch.object(adapters, "MANAGED_FILES", {}), \
                mock.patch.object(adapters, "at_terminal", lambda: True):
            status = cli.main(list(argv), keychain=self.keychain)
        for secret in SECRETS:
            self.assertNotIn(secret, out.getvalue() + err.getvalue())
        return status, err.getvalue()

    def enroll(self):
        self.assertEqual(self.cli("enroll", "--api-url", self.server.url, stdin="one-time\n")[0], 0)

    def test_enroll_then_launch_and_clean_up(self):
        self.enroll()
        for client in ("claude", "codex", "kiro"):
            status, _ = self.cli("run", client)
            self.assertEqual(status, 0, client)
            launch = json.loads(self.record.read_text())
            self.assertTrue(launch["files"], client)
            for path, (mode, text) in launch["files"].items():
                self.assertFalse(os.path.exists(path), path)
                if not path.endswith("owner.json"):
                    self.assertEqual(mode, 0o600, path)
                for secret in SECRETS:
                    self.assertNotIn(secret, text + " ".join(launch["argv"]))
        self.assertEqual(os.listdir(self.root / "state" / "sessions"), [])
        config = self.root / "state" / "config.json"
        self.assertNotIn(DEVICE_TOKEN, config.read_text())
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
        path, auth, body = [s for s in self.server.seen if s[0].endswith("/sessions")][0]
        self.assertEqual((path, auth), ("/api/v1/govern/coding/sessions", f"Bearer {DEVICE_TOKEN}"))
        self.assertEqual(body, {"device_id": "dev-1", "harness": "claude-code", "version": "1.2.3"})
        beats = [s[2] for s in self.server.seen if s[0].endswith("/heartbeat")]
        self.assertIn({"harness": "codex-cli", "version": "4.5.6"}, beats[0]["harnesses"])
        self.assertEqual(beats[-1]["applied_policy_version"], 3)

    def test_kiro_is_not_started_when_it_ignores_the_pilot_home(self):
        self.enroll()
        for broken in ({"FAKE_KIRO_HOME": "/elsewhere"}, {"FAKE_LIST_EXIT": "1"}):
            with mock.patch.dict(os.environ, broken):
                status, err = self.cli("run", "kiro")
            self.assertEqual(status, 1, broken)
            self.assertIn("did not report", err)
        self.assertFalse(self.record.exists())
        self.assertNotIn("/api/v1/govern/coding/sessions", [s[0] for s in self.server.seen])

    def test_client_failure_is_reported(self):
        self.enroll()
        with mock.patch.dict(os.environ, {"FAKE_EXIT": "7"}):
            status, err = self.cli("run", "codex")
        self.assertEqual(status, 7)
        self.assertIn("No other provider was tried", err)

    def test_api_failure_does_not_launch(self):
        self.enroll()
        self.server.replies["sessions"] = (503, {"detail": "gateway not configured"})
        status, err = self.cli("run", "claude")
        self.assertEqual(status, 1)
        self.assertIn("gateway not configured", err)
        self.assertFalse(self.record.exists())

    def closes(self):
        return [s for s in self.server.seen if s[0].endswith("/close")]

    def test_session_is_closed_after_the_client_exits(self):
        self.enroll()
        status, err = self.cli("run", "claude")
        self.assertEqual(status, 0)
        self.assertEqual(self.closes(), [("/api/v1/govern/coding/sessions/sess-1/close",
                                          f"Bearer {DEVICE_TOKEN}", {})])
        self.assertNotIn("not confirmed", err)

    def test_nonzero_exit_is_preserved_when_close_is_unconfirmed(self):
        self.enroll()
        for reply in ((200, {"state": "revoke_pending"}), (200, {"state": "revoke_failed"}),
                      (200, {}), (500, {"detail": "boom"})):
            self.server.replies["close"] = reply
            with mock.patch.dict(os.environ, {"FAKE_EXIT": "7"}):
                status, err = self.cli("run", "codex")
            self.assertEqual(status, 7, reply)
            self.assertIn("Ask an operator to revoke session sess-1", err)
        self.assertEqual(len(self.closes()), 4)

    def test_session_is_closed_when_the_profile_cannot_be_built(self):
        self.enroll()
        self.server.replies["sessions"] = (200, issued(model_gateway=None))
        self.assertEqual(self.cli("run", "claude")[0], 1)

        def broken(*_args):
            raise OSError(28, "No space left on device")

        self.server.replies["sessions"] = (200, issued())
        with mock.patch.dict(adapters.PLANNERS, {"claude-code": broken}):
            status, err = self.cli("run", "claude")
        self.assertEqual(status, 1)
        self.assertIn("No space left", err)
        self.assertEqual(len(self.closes()), 2)
        self.assertEqual(os.listdir(self.root / "state" / "sessions"), [])
        self.assertFalse(self.record.exists())

    def test_nothing_is_closed_without_a_valid_session_id(self):
        self.enroll()
        for reply in ((403, {"detail": "no"}), (200, issued(session_id="../x"))):
            self.server.replies["sessions"] = reply
            self.assertEqual(self.cli("run", "claude")[0], 1)
        self.assertEqual(self.closes(), [])

    def test_signal_while_issuing_still_closes(self):
        closed = []
        with self.assertRaises(SystemExit) as caught:
            with sessions.interruptible_close(closed.append) as issue:
                def request():
                    os.kill(os.getpid(), signal.SIGTERM)
                    return {}, "sess-9"
                issue(request)
                self.fail("the held signal was not delivered")
        self.assertEqual((caught.exception.code, closed), (128 + signal.SIGTERM, ["sess-9"]))

    def test_refusal_code_is_shown(self):
        self.enroll()
        self.server.replies["sessions"] = (409, {"detail": {"code": "route_refused_by_guardrail",
                                                            "message": f"refused {DEVICE_TOKEN}", "key": MODEL_KEY}})
        status, err = self.cli("run", "claude")
        self.assertEqual(status, 1)
        self.assertIn("route_refused_by_guardrail: refused [redacted]", err)

    def test_killed_launch_is_swept(self):
        root = self.root / "state" / "sessions"
        home = sessions.new_home(root)
        leftover = self.root / "agent.json"
        leftover.write_text("{}")
        (home / "owner.json").write_text(json.dumps({"pid": 2 ** 22 + 1, "files": [str(leftover)]}))
        sessions.sweep(root)
        self.assertFalse(leftover.exists())
        self.assertFalse(home.exists())

    def test_forget_removes_local_credential(self):
        self.enroll()
        self.assertEqual(self.cli("forget")[0], 0)
        self.assertEqual(self.keychain.items, {})


def mcp_stub(decisions):
    """Answer like the gateway: a decision as JSON text inside a tool result."""
    def reply(message):
        if "id" not in message:
            return {}
        if message["method"] == "initialize":
            result = {"protocolVersion": message["params"]["protocolVersion"], "capabilities": {"tools": {}}}
        else:
            state, reason = decisions[message["params"]["name"]]
            output = {"state": state, "reason": reason, "result": {"secret_content": "TOOL-CONTENT"}}
            result = {"content": [{"type": "text", "text": json.dumps(output)}], "isError": state != "allowed"}
        return {"jsonrpc": "2.0", "id": message["id"], "result": result}
    return reply


GOOD = {"onboarding_standard": ("allowed", "tool_executed"),
        "ck_verify_unregistered_tool": ("denied", "tool_not_allowed")}


class VerifyMcp(unittest.TestCase):
    setUp_base = EndToEnd.setUp
    cli = EndToEnd.cli
    enroll = EndToEnd.enroll
    closes = EndToEnd.closes

    def setUp(self):
        self.setUp_base()
        self.server.replies["sessions"] = (200, issued(
            model_gateway=None, mcp_gateway={"url": f"{self.server.url}/s/mcp", "token": MCP_TOKEN}))
        self.enroll()

    def verify(self, status=200, reply=None):
        self.server.replies["mcp"] = (status, reply if reply is not None else mcp_stub(GOOD))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()) as err, \
                mock.patch.object(adapters, "MANAGED_FILES", {}):
            code = cli.main(["verify-mcp"], keychain=self.keychain)
        for hidden in (*SECRETS, "TOOL-CONTENT"):
            self.assertNotIn(hidden, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_allowed_and_refused_calls_pass(self):
        code, out, err = self.verify()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines(), [
            "session sess-1", "PASS onboarding_standard: allowed (tool_executed)",
            "PASS ck_verify_unregistered_tool: denied (tool_not_allowed)"])
        calls = [(i, s) for i, s in enumerate(self.server.seen) if s[0] == "/s/mcp"]
        self.assertEqual([s[2]["method"] for _, s in calls],
                         ["initialize", "notifications/initialized", "tools/call", "tools/call"])
        for index, (_, auth, body) in calls:
            self.assertEqual((auth, body["jsonrpc"]), (f"Bearer {MCP_TOKEN}", "2.0"))
            headers = self.server.headers_seen[index]
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertNotIn("Origin", headers)
        self.assertEqual(len(self.closes()), 1)
        self.assertFalse(self.record.exists(), "Kiro must not be started")

    def test_wrong_decisions_fail_and_close(self):
        wrong = {"onboarding_standard": ("denied", "tool_not_allowed"),
                 "ck_verify_unregistered_tool": ("allowed", MCP_TOKEN)}
        code, out, _ = self.verify(reply=mcp_stub(wrong))
        self.assertEqual(code, 1)
        self.assertIn("FAIL ck_verify_unregistered_tool: allowed (unrecognised)", out)
        self.assertEqual(out.count("FAIL"), 2)
        self.assertEqual(len(self.closes()), 1)

    def test_transport_and_protocol_failures_close(self):
        for status, reply in ((307, {}), (401, {"detail": {"code": "mcp_token_invalid"}}),
                              (200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": MCP_TOKEN}}),
                              (200, {"jsonrpc": "2.0", "id": 99, "result": {}})):
            code, out, err = self.verify(status, reply)
            self.assertEqual((code, out), (1, "session sess-1\n"), status)
            self.assertIn("MCP initialize", err)
        self.assertEqual(len(self.closes()), 4)
        self.assertNotIn("/elsewhere", [s[0] for s in self.server.seen])

    def test_plain_http_gateway_is_refused_and_closed(self):
        self.server.replies["sessions"] = (200, issued(mcp_gateway={"url": "http://mcp.example/x", "token": MCP_TOKEN}))
        code, out, _ = self.verify()
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(len(self.closes()), 1)


class Accept(unittest.TestCase):
    """A loopback pilot whose gateways honour revocation, unless a test breaks them."""

    setUp_base = EndToEnd.setUp
    cli = EndToEnd.cli
    enroll = EndToEnd.enroll
    closes = EndToEnd.closes

    def setUp(self):
        self.setUp_base()
        self.revoked = threading.Event()
        self.honour_revoke = True
        self.also_served = set()
        url = self.server.url
        self.server.replies.update({
            "sessions": (200, issued(model_gateway={"base_url": url, "model": "pilot-model", "api_key": MODEL_KEY},
                                     mcp_gateway={"url": f"{url}/s/mcp", "token": MCP_TOKEN})),
            "close": self.close,
            "mcp": self.mcp,
            "messages": self.model({"content": []}),
            "responses": self.model({"output": []}),
        })
        self.enroll()

    def refused(self):
        return self.revoked.is_set() and self.honour_revoke

    def close(self, _body):
        self.revoked.set()
        return 200, {"state": "revoked"}

    def mcp(self, body):
        if self.refused():
            return 403, {"detail": {"code": "coding_session_inactive"}}
        return 200, mcp_stub(GOOD)(body)

    def model(self, ok):
        def reply(body):
            if self.refused():
                return 401, {"error": {"message": MODEL_KEY}}
            if body["model"] != "pilot-model" and body["model"] not in self.also_served:
                return 403, {"error": {"message": "not allowed"}}
            return 200, ok
        return reply

    def accept(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()) as err:
            code = cli.main(["accept", *argv], keychain=self.keychain)
        for secret in SECRETS:
            self.assertNotIn(secret, out.getvalue() + err.getvalue())
        self.assertFalse(self.record.exists(), "no client may be started")
        return code, out.getvalue()

    def test_allow_close_then_refused_for_each_client(self):
        for client, route in (("claude", "/v1/messages"), ("codex", "/v1/responses")):
            self.revoked.clear()
            del self.server.seen[:]
            code, out = self.accept(client)
            self.assertEqual(code, 0, out)
            self.assertNotIn("FAIL", out)
            self.assertIn("PASS model after revoke: refused (401)", out)
            self.assertIn("PASS mcp after revoke: refused (403 coding_session_inactive)", out)
            paths = [s[0] for s in self.server.seen]
            self.assertEqual(paths.count(route), 3)  # allowed, other model, after revoke
            self.assertEqual(len(self.closes()), 1)
        self.assertFalse((self.root / ".kiro").exists())

    def test_unregistered_name_is_not_reported_as_an_allowlist_check(self):
        code, out = self.accept("claude")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS model unregistered name: refused (403)", out)
        self.assertIn("NOTE model allowlist: not checked", out)

    def test_accept_report_writes_only_allowlisted_fields(self):
        path = self.root / "acceptance.json"
        path.write_text("old report")
        path.chmod(0o644)
        old_inode = path.stat().st_ino
        self.server.replies["messages"] = self.model({
            "content": ["synthetic-response-payload", MODEL_KEY], "request_id": DEVICE_TOKEN,
        })
        code, out = self.accept("claude", "--outside-model", "other-served",
                                "--environment", "rehearsal-1", "--report-json", str(path))
        self.assertEqual(code, 0, out)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotEqual(path.stat().st_ino, old_inode)
        raw = path.read_text()
        for value in (*SECRETS, "synthetic-response-payload", self.server.url, "other-served", "pilot-model"):
            self.assertNotIn(value, raw)
        report = json.loads(raw)
        self.assertEqual(set(report), {"schema_version", "harness", "client_version", "environment", "cases"})
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["harness"], "claude-code")
        self.assertRegex(report["client_version"], r"^\d+\.\d+\.\d+")
        self.assertEqual(report["environment"], {"name": "rehearsal-1", "source": "operator-reported"})
        cases = {case["case_id"]: case for case in report["cases"]}
        for item in cases.values():
            self.assertEqual(set(item), {"case_id", "lane", "source", "status", "error_code",
                                         "observed_at", "latency_ms"})
        for case in ("model_ping", "model_outside_policy", "model_after_revoke", "mcp_after_revoke"):
            self.assertEqual(cases[case]["status"], "pass")
            self.assertIsNotNone(cases[case]["latency_ms"])
        self.assertEqual(cases["model_outside_policy"]["source"], "operator-reported")

    def test_accept_report_marks_missing_required_checks_blocked(self):
        path = self.root / "acceptance.json"
        self.server.replies["sessions"][1]["mcp_gateway"] = None
        code, out = self.accept("codex", "--report-json", str(path))
        self.assertEqual(code, 0, out)
        self.assertIn("PROBES PASSED", out)
        self.assertNotIn("ACCEPTED", out)
        report = json.loads(path.read_text())
        self.assertEqual(report["environment"], {"name": None, "source": "unspecified"})
        cases = {case["case_id"]: case for case in report["cases"]}
        self.assertEqual(cases["model_ping"]["status"], "pass")
        for case in ("model_outside_policy", "mcp_allow_deny", "mcp_after_revoke", "protected_wire",
                     "signed_in_acceptance", "tool_round_trip", "stream_in_flight_after_revoke"):
            self.assertEqual(cases[case]["status"], "blocked", case)
            self.assertIsNone(cases[case]["latency_ms"])
        self.assertEqual(cases["model_outside_policy"]["error_code"], "outside_alias_unconfirmed")
        self.assertEqual(cases["mcp_allow_deny"]["error_code"], "mcp_not_issued")

        code, out = self.accept("kiro", "--report-json", str(path))
        self.assertEqual(code, 1, out)
        cases = {case["case_id"]: case for case in json.loads(path.read_text())["cases"]}
        self.assertEqual(cases["model_ping"]["status"], "not_applicable")
        self.assertEqual(cases["mcp_allow_deny"]["error_code"], "mcp_not_issued")
        self.assertEqual(cases["session_close"]["status"], "pass")

    def test_accept_report_records_failed_runtime_checks(self):
        path = self.root / "acceptance.json"
        normal = self.server.replies["responses"]
        self.server.replies["responses"] = lambda body: (
            (503, {"detail": {"code": MODEL_KEY}}) if self.refused() else
            (401, {}) if body["model"] == "other-served" else normal(body)
        )
        code, out = self.accept("codex", "--outside-model", "other-served", "--report-json", str(path))
        self.assertEqual(code, 1, out)
        raw = path.read_text()
        self.assertNotIn(MODEL_KEY, raw)
        cases = {case["case_id"]: case for case in json.loads(raw)["cases"]}
        self.assertEqual(cases["model_ping"]["status"], "pass")
        self.assertEqual(cases["model_outside_policy"]["status"], "fail")
        self.assertEqual(cases["model_outside_policy"]["error_code"], "expected_http_403")
        self.assertEqual(cases["model_after_revoke"]["status"], "fail")
        self.assertEqual(cases["model_after_revoke"]["error_code"], "revocation_refusal_unverified")
        self.assertEqual(cases["mcp_after_revoke"]["status"], "pass")

    def test_served_model_outside_the_allowlist(self):
        code, out = self.accept("claude", "--outside-model", "other-served")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS model outside allowlist other-served: refused (403)", out)
        self.also_served.add("other-served")
        self.revoked.clear()
        code, out = self.accept("claude", "--outside-model", "other-served")
        self.assertEqual(code, 1)
        self.assertIn("FAIL model outside allowlist other-served: accepted", out)

    def test_invalid_key_does_not_prove_model_allowlist_enforcement(self):
        normal = self.server.replies["messages"]
        self.server.replies["messages"] = lambda body: (
            (401, {}) if body["model"] == "other-served" else normal(body)
        )
        code, out = self.accept("claude", "--outside-model", "other-served")
        self.assertEqual(code, 1)
        self.assertIn("FAIL model outside allowlist other-served: denial unverified (401)", out)

    def test_unrelated_403_after_close_is_not_a_refusal(self):
        for route, reply in (("messages", (403, {})), ("mcp", (403, {"detail": {"code": "mcp_token_invalid"}}))):
            self.revoked.clear()
            previous = self.server.replies[route]
            self.server.replies[route] = lambda body, reply=reply, previous=previous: (
                reply if self.revoked.is_set() else previous(body))
            code, out = self.accept("claude")
            self.server.replies[route] = previous
            self.assertEqual(code, 1, route)
            self.assertIn("no refusal (403)", out)

    def test_kiro_checks_mcp_only(self):
        code, out = self.accept("kiro")
        self.assertEqual(code, 0, out)
        self.assertIn("SKIP model", out)
        self.assertNotIn("/v1/messages", [s[0] for s in self.server.seen])

    def test_credential_that_survives_close_fails(self):
        self.honour_revoke = False
        code, out = self.accept("claude")
        self.assertEqual(code, 1)
        self.assertIn("FAIL mcp after revoke: still accepted", out)
        self.assertIn("FAIL model after revoke: still accepted", out)

    def test_outage_after_close_is_not_a_refusal(self):
        allow = self.model({"content": []})
        self.server.replies["messages"] = lambda body: (503, {}) if self.revoked.is_set() else allow(body)
        code, out = self.accept("claude")
        self.assertEqual(code, 1)
        self.assertIn("FAIL model after revoke: no refusal (503)", out)

    def test_refusal_is_not_claimed_for_a_route_that_never_worked(self):
        self.server.replies["messages"] = (401, {})
        code, out = self.accept("claude")
        self.assertEqual(code, 1)
        self.assertIn("FAIL model issued: request failed (401)", out)
        self.assertIn("SKIP model after revoke", out)
        self.assertEqual(len(self.closes()), 1)

    def test_unconfirmed_close_fails(self):
        self.server.replies["close"] = (200, {"state": "revoke_pending"})
        code, out = self.accept("kiro")
        self.assertEqual(code, 1)
        self.assertIn("FAIL session close: not confirmed", out)

    def test_operator_revoke_is_observed_before_the_close(self):
        timer = threading.Timer(0.5, self.revoked.set)
        timer.start()
        self.addCleanup(timer.cancel)
        with mock.patch.object(acceptance, "POLL_SECONDS", 0.05):
            code, out = self.accept("claude", "--await-revoke", "20")
        self.assertEqual(code, 0, out)
        self.assertLess(out.index("PASS model after revoke"), out.index("PASS session close"))

    def test_missing_operator_revoke_times_out_and_closes(self):
        with mock.patch.object(acceptance, "POLL_SECONDS", 0.01):
            code, out = self.accept("kiro", "--await-revoke", "1")
        self.assertEqual(code, 1)
        self.assertIn("FAIL operator revoke: not observed", out)
        self.assertEqual(len(self.closes()), 1)


@unittest.skipUnless(sys.platform == "darwin" and os.environ.get("CK_CODING_LIVE_KEYCHAIN") == "1",
                     "set CK_CODING_LIVE_KEYCHAIN=1 to write a throwaway item to the login Keychain")
class LiveKeychain(unittest.TestCase):
    def test_round_trip(self):
        from ckcoding.keychain import Keychain
        keychain, account = Keychain("com.ck.coding-connector.test"), uuid.uuid4().hex
        self.addCleanup(keychain.delete, account)
        self.assertIsNone(keychain.get(account))
        keychain.set(account, "synthetic-one")
        keychain.set(account, "synthetic-two")
        self.assertEqual(keychain.get(account), "synthetic-two")
        keychain.delete(account)
        self.assertIsNone(keychain.get(account))


if __name__ == "__main__":
    unittest.main()
