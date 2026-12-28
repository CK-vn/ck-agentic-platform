"""Synthetic checks of the Kiro launch boundary: approval mode, account and terminal. Nothing starts Kiro."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CONNECTOR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CONNECTOR))

from ckcoding import adapters  # noqa: E402
from ckcoding.errors import ConnectorError  # noqa: E402

import test_connector as base  # noqa: E402

HEADLESS = (["--no-interactive", "hello"], ["--output-format", "stream-json"], ["--output-format=stream-json"])


class KiroAuthority(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(adapters, "at_terminal", lambda: True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_trust_all_is_refused_when_bundled_with_other_short_flags(self):
        # Kiro 3.14.0 reads -ra as --resume --trust-all-tools.
        for args in (["-a"], ["-ra"], ["-va"], ["-rva"], ["hello", "-ar"]):
            with self.subTest(args=args), self.assertRaises(ConnectorError):
                adapters.check_args("kiro-cli", args)

    def test_workspace_trust_cannot_be_granted_from_the_command_line(self):
        for args in (["--trust-workspace"], ["--workspace-trust", "trusted"], ["--workspace-trust=trusted"]):
            with self.subTest(args=args), self.assertRaises(ConnectorError):
                adapters.check_args("kiro-cli", args)

    def test_ordinary_arguments_are_still_allowed(self):
        # -f, -d and -w take a value, so an "a" after them is part of that value.
        for args in (["-r"], ["-rv"], ["-fplain"], ["-wcharacter"], ["--resume"], ["--", "-ra"],
                     ["--model", "pilot", "explain -a"]):
            with self.subTest(args=args):
                adapters.check_args("kiro-cli", args)

    def test_headless_options_are_refused_even_at_a_terminal(self):
        for args in HEADLESS:
            with self.subTest(args=args), self.assertRaisesRegex(ConnectorError, "interactive session"):
                adapters.check_args("kiro-cli", args)

    def test_a_run_without_a_terminal_is_refused(self):
        with mock.patch.object(adapters, "at_terminal", lambda: False):
            with self.assertRaisesRegex(ConnectorError, "interactive session"):
                adapters.check_args("kiro-cli", [])
            # The other clients keep their headless runs.
            adapters.check_args("claude-code", ["-p", "hello"])
            adapters.check_args("codex-cli", ["exec", "hello"])

    def test_an_inherited_api_key_does_not_choose_the_account(self):
        # Kiro uses KIRO_API_KEY when the profile has no stored login.
        session = {"session_id": "s1", "mcp_gateway": {"url": "https://mcp.example.test/mcp",
                                                       "token": "synthetic-mcp-token"}}
        parent = {"HOME": "/tmp/nohome", "PATH": "/usr/bin", "KIRO_API_KEY": "synthetic-personal-key"}
        plan = adapters.kiro_plan("/bin/kiro-cli", session, Path("/tmp/session-home"), [], parent)
        self.assertNotIn("KIRO_API_KEY", plan.env)
        self.assertEqual(plan.env["PATH"], "/usr/bin")

    def test_a_signed_out_kiro_is_reported_with_the_pilot_sign_in_command(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "kiro-cli"
            # What Kiro 3.14.0 prints for `agent list` without a sign-in.
            binary.write_text("#!/bin/sh\n"
                              "echo 'error: You are not logged in, please log in with kiro-cli login' >&2\n"
                              "exit 1\n")
            binary.chmod(0o700)
            env = {"HOME": directory, "PATH": "/usr/bin:/bin"}
            with self.assertRaises(ConnectorError) as raised:
                adapters.check_kiro_home(str(binary), env)
            self.assertIn(f"KIRO_HOME={adapters.kiro_profile(env)} {binary} login", str(raised.exception))


# Runs the real ck-coding script. Only the Keychain is replaced.
_ENTRY = """
import runpy, sys
connector = sys.argv.pop(1)
sys.path.insert(0, connector)
import ckcoding.cli
class Keychain:
    def get(self, account):
        return "synthetic-device-token"
ckcoding.cli.Keychain = Keychain
sys.argv[0] = connector + "/ck-coding"
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class KiroEntryPoint(unittest.TestCase):
    """`ck-coding run kiro` as a process, with a loopback control plane and a stand-in kiro-cli."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.server = base.ControlPlane()
        self.addCleanup(self.server.stop)
        self.server.replies["sessions"] = (200, base.issued())
        self.server.replies["close"] = (200, {"state": "revoked"})
        self.record = self.root / "launch.json"
        fake = self.root / "bin" / "kiro-cli"
        fake.parent.mkdir()
        fake.write_text(f"""#!{sys.executable}
import glob, json, os, sys
home = os.environ.get("KIRO_HOME", "")
if sys.argv[1:] == ["--version"]:
    print("kiro-cli 3.14.0"); sys.exit(0)
if sys.argv[1:] == ["agent", "list"]:
    print("Global: " + home + "/agents"); sys.exit(0)
with open({str(self.record)!r}, "w") as out:
    json.dump({{"argv": sys.argv[1:], "home": home, "api_key": "KIRO_API_KEY" in os.environ,
               "agents": [json.load(open(path)) for path in glob.glob(home + "/agents/*.json")]}}, out)
""")
        fake.chmod(0o700)
        state = self.root / "state"
        state.mkdir()
        (state / "config.json").write_text(json.dumps({"api_root": self.server.url, "device_id": "dev-1"}))
        self.env = {"HOME": str(self.root), "PATH": str(fake.parent), "CK_CODING_STATE_DIR": str(state),
                    "KIRO_API_KEY": "synthetic-personal-key"}

    def run_kiro(self, *args, piped=()):
        """Run the entry point on a pseudo-terminal, except for the streams named in `piped`."""
        master, terminal = os.openpty()
        try:
            streams = {name: subprocess.PIPE if name in piped else terminal for name in ("stdin", "stdout")}
            done = subprocess.run([sys.executable, "-B", "-c", _ENTRY, str(CONNECTOR), "run", "kiro", *args],
                                  env=self.env, cwd=self.root, stderr=subprocess.PIPE, text=True, timeout=30,
                                  **streams)
        finally:
            os.close(terminal)
            os.close(master)
        return done.returncode, done.stderr

    def test_interactive_run_keeps_the_governed_launch(self):
        status, err = self.run_kiro("--", "--model", "pilot")
        self.assertEqual(status, 0, err)
        launch = json.loads(self.record.read_text())
        self.assertEqual(launch["argv"], ["chat", "--agent-engine", "v3", "--agent", "ck-coding-sess-1",
                                          "--require-mcp-startup", "--model", "pilot"])
        self.assertEqual(launch["home"], str(self.root / "state" / "kiro-home"))
        self.assertFalse(launch["api_key"])
        (agent,) = launch["agents"]
        self.assertEqual(list(agent["mcpServers"]), ["ck-gateway"])
        self.assertFalse(agent["includeMcpJson"])

    def test_headless_run_is_refused_before_anything_is_issued(self):
        cases = [(["--", *args], ()) for args in HEADLESS] + [([], ("stdin",)), ([], ("stdout",))]
        for args, piped in cases:
            with self.subTest(args=args, piped=piped):
                status, err = self.run_kiro(*args, piped=piped)
                self.assertEqual(status, 1, err)
                self.assertIn("Run `ck-coding run kiro` in a terminal", err)
        self.assertEqual(self.server.seen, [])
        self.assertFalse(self.record.exists(), "Kiro must not be started")


if __name__ == "__main__":
    unittest.main()
