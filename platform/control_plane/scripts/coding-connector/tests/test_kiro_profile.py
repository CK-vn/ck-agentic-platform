"""Synthetic checks of the Kiro launch boundary: approval mode and account. Nothing starts Kiro."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ckcoding import adapters  # noqa: E402
from ckcoding.errors import ConnectorError  # noqa: E402


class KiroAuthority(unittest.TestCase):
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
                     ["--no-interactive", "explain -a"]):
            with self.subTest(args=args):
                adapters.check_args("kiro-cli", args)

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


if __name__ == "__main__":
    unittest.main()
