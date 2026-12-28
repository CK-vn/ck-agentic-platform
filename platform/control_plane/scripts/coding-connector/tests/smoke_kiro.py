"""Opt-in checks of the installed Kiro CLI against the connector.

    python3 -B tests/smoke_kiro.py --offline
    python3 -B tests/smoke_kiro.py [--control]

--offline asks Kiro to validate the generated agent file, with an empty home and network access
denied. It needs no sign-in or account and sends no request for a reply.

Without it: which MCP servers does Kiro contact in a connector session? This runs the production
adapter against loopback servers, a throwaway connector state directory and a throwaway repository.
It uses your Kiro sign-in and asks for at most one reply per launch, billed to your Kiro plan. No
tool is approved. --control adds a second launch with a synthetic global MCP server, to show that
the check can fail. The verdict is about the servers contacted, not the reply. It launches Kiro
headless as a test harness, which `ck-coding run kiro` refuses, so it is not evidence about an
interactive session. Run both again before relying on a new Kiro version.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ckcoding import adapters, session as sessions  # noqa: E402

TOKEN = "synthetic-mcp-token"
SEEN = []  # (path, JSON-RPC method, Authorization)


class Stub(BaseHTTPRequestHandler):
    def _send(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(405)

    do_DELETE = do_GET

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        SEEN.append((self.path, message.get("method"), self.headers.get("Authorization")))
        if "id" not in message:
            return self._send(202)
        results = {
            "initialize": {"protocolVersion": message.get("params", {}).get("protocolVersion", "2025-06-18"),
                           "capabilities": {"tools": {}}, "serverInfo": {"name": "stub", "version": "0"}},
            "tools/list": {"tools": [{"name": "pilot_echo", "description": "synthetic",
                                      "inputSchema": {"type": "object", "properties": {}}}]},
        }
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": results.get(message.get("method"), {})}
        self._send(200, json.dumps(reply).encode())

    def log_message(self, *args):
        pass


def server_file(path, base, name):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": {name: {"url": f"{base}/{name}"}}}))


def launch(binary, base, env, state, repo):
    """Run one non-interactive session. Returns (contacted paths, exit status, output)."""
    issued = {"session_id": "smoke", "mcp_gateway": {"url": f"{base}/ck-gateway", "token": TOKEN}}
    home = sessions.new_home(state / "sessions")
    args = ["--no-interactive", "Reply with the single word ready. Do not use any tool."]
    plan = adapters.kiro_plan(binary, issued, home, args, env)
    log = state / "kiro.log"
    del SEEN[:]
    real = subprocess.Popen
    with open(log, "w") as out:
        def captured(argv, env):
            child = real(argv, env=env, cwd=repo, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
            watchdog = threading.Timer(90, child.kill)
            watchdog.daemon = True
            watchdog.start()
            return child

        sessions.subprocess.Popen = captured
        try:
            status = sessions.run(plan, home)
        finally:
            sessions.subprocess.Popen = real
    return {path for path, _, _ in SEEN}, status, log.read_text(errors="replace")


def offline(binary):
    """Kiro's own validation of the generated agent file. No sign-in, account or network."""
    passed = True
    with tempfile.TemporaryDirectory(prefix="ck-kiro-offline-") as directory:
        directory = Path(directory).resolve()
        issued = {"session_id": "smoke", "mcp_gateway": {"url": "https://mcp.example.test/mcp", "token": TOKEN}}
        plan = adapters.kiro_plan(binary, issued, directory, [], {"HOME": str(directory)})
        ((_, generated),) = plan.files.items()
        # Without a stored login or an API key Kiro refuses every command. This placeholder is not a key.
        env = {"HOME": str(directory), "KIRO_HOME": str(directory / "kiro-home"),
               "PATH": os.environ.get("PATH", ""), "KIRO_API_KEY": "ck-offline-placeholder"}
        for name, content, valid in (("generated agent file validates", generated, True),
                                     ("control: a malformed agent file is refused", '{"name": 7}', False)):
            agent = directory / "agent.json"
            agent.write_text(content)
            done = subprocess.run(["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)",
                                   binary, "agent", "validate", "--path", str(agent)],
                                  env=env, capture_output=True, text=True, timeout=60)
            output = (done.stdout + done.stderr).strip()
            ok = done.returncode == 0 if valid else done.returncode != 0 and "is invalid" in output
            print(f"{'PASS' if ok else 'FAIL'} kiro-cli: {name}" + ("" if ok else f": {output[-300:]}"))
            passed = passed and ok
    return 0 if passed else 1


def main():
    binary = shutil.which("kiro-cli")
    if not binary:
        print("SKIP kiro-cli: not installed")
        return 0
    if "--offline" in sys.argv[1:]:
        return offline(binary)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    with tempfile.TemporaryDirectory(prefix="ck-kiro-smoke-") as directory:
        directory = Path(directory).resolve()
        state, repo = directory / "state", directory / "outer" / "repo"
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        env = dict(os.environ, CK_CODING_STATE_DIR=str(state))
        profile = adapters.kiro_profile(env)
        adapters.check_kiro_home(binary, env)
        # Files that must not start anything: other tools' names, and a parent outside the repository.
        for name, path in (("ancestor", repo.parent / ".kiro/settings/mcp.json"), ("dot-mcp", repo / ".mcp.json"),
                           ("vscode", repo / ".vscode/mcp.json"), ("amazonq", repo / ".amazonq/mcp.json")):
            server_file(path, base, name)
        adapters.check_mcp_sources("kiro-cli", repo, env)
        contacted, status, output = launch(binary, base, env, state, repo)
        gateway = [entry for entry in SEEN if entry[0] == "/ck-gateway"]
        checks = {
            "only the issued MCP server contacted": contacted == {"/ck-gateway"},
            "issued server listed tools": any(method == "tools/list" for _, method, _ in gateway),
            "issued token sent": bool(gateway) and all(auth == f"Bearer {TOKEN}" for _, _, auth in gateway),
            "session files removed": not [*(state / "sessions").glob("s-*"), *profile.glob("agents/ck-coding-*")],
        }
        try:  # what Kiro wrote into the profile must not block the next launch
            adapters.check_mcp_sources("kiro-cli", repo, env)
            checks["profile passes preflight after a session"] = True
        except adapters.ConnectorError:
            checks["profile passes preflight after a session"] = False
        for name, ok in checks.items():
            print(f"{'PASS' if ok else 'FAIL'} kiro-cli: {name}")
        # A provider-side error, such as a usage limit, does not change what was contacted.
        print(f"INFO kiro-cli: exit status {status}; last output: {output.strip()[-300:]}")
        if "--control" in sys.argv[1:]:
            server_file(profile / "settings" / "mcp.json", base, "global")
            contacted, _, _ = launch(binary, base, env, state, repo)
            checks["control"] = "/global" in contacted
            print(f"{'PASS' if checks['control'] else 'FAIL'} control: a global server is contacted "
                  f"despite includeMcpJson false ({', '.join(sorted(contacted))})")
    server.shutdown()
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
