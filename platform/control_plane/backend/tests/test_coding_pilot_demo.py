"""Customer demonstration of the coding pilot, from install to revocation, on a synthetic repository.

Opt-in, because it needs Docker. Narration, commands and the claims a run supports are in
docs/agentic-coding-plan-2026-12-25/DEMO.md.

    CK_CODING_DEMO=1 python -m pytest tests/test_coding_pilot_demo.py -q -s -p no:randomly

Real: the CK coding routes, services and approval gate on a loopback server; the `ck-coding`
connector; the installed clients; LiteLLM 1.106.6 in Docker. Fixtures: identity, AWS storage (moto),
the Secure registry record, the session-key pre-approvals, the model provider, and the mapping of
two bank hostnames to loopback. Nothing here is evidence about a deployment.
"""

from __future__ import annotations

import io
import json
import os
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import boto3
import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from moto import mock_aws

from coding_pilot_demo_client import MemoryKeychain
from test_govern_coding_gateway import _approved, _register
from test_secure_key_lifecycle import MASTER, env  # noqa: F401 - fixture

from api.routes import govern_coding, govern_coding_evidence, llm_gateway
from secure import gateway as secure_gateway
from secure.clients import HttpResponse, TransportError
from secure.clients.litellm import LiteLLMClient
from services import govern_coding_gateway as coding_gateway
from services.govern_coding_mcp import CodingMcpAccess

CONTROL_PLANE = Path(__file__).resolve().parents[2]
CONNECTOR = CONTROL_PLANE / "scripts" / "coding-connector"
DEMO_REPO = CONTROL_PLANE / "docs" / "agentic-coding-plan-2026-12-25" / "demo-onboarding"

from ckcoding import accept, adapters, api as connector_api, cli, session as connector_session, verify  # noqa: E402

pytestmark = pytest.mark.skipif(os.environ.get("CK_CODING_DEMO") != "1",
                                reason="opt-in customer demonstration; see DEMO.md")

LITELLM_IMAGE = "ghcr.io/berriai/litellm:v1.106.6"
POSTGRES_IMAGE = "postgres:15-alpine"
MCP_PUBLIC = "https://control-plane.synthetic.example/api/v1"
PEOPLE = {"synthetic-developer": {"sub": "developer-sub", "cognito:groups": []},
          "synthetic-operator": {"sub": "operator-sub", "cognito:groups": ["operator"]}}
CLIENTS = {"claude": "claude-code", "codex": "codex-cli", "kiro": "kiro-cli"}
MODELS = {"claude": "pilot-claude", "codex": "pilot-codex"}
PROMPT = "Say hello from the synthetic onboarding repository."
REPLY = "Synthetic streamed reply"
PROBE = 'from onboarding import create_onboarding as c; print(c({"name": " ", "email": "not-an-email"}))'
PILOT_POLICY = {
    "expected_version": 0,
    "display_name": "Synthetic pilot",
    "harnesses": list(CLIENTS.values()),
    "models": list(MODELS.values()),
    "mcp_enabled": True,
    "allowed_tools": ["onboarding_standard", "draft_pr_preview"],
}

STAGES = {
    "install": ("Synthetic repository and installed clients", "local"),
    "policy": ("Operator publishes the pilot policy; the developer cannot", "control-plane"),
    "enroll": ("Developer enrolls this machine with a one-time code", "control-plane + connector"),
    "client_claude": ("Claude Code answers through a CK-issued session key", "installed-client + pinned-gateway"),
    "client_codex": ("Codex answers through a CK-issued session key", "installed-client + pinned-gateway"),
    "lane_claude": ("Claude lane: allow, deny, operator revoke, fresh refusal",
                    "connector + control-plane + pinned-gateway"),
    "lane_codex": ("Codex lane: allow, deny, operator revoke, fresh refusal",
                   "connector + control-plane + pinned-gateway"),
    "lane_kiro": ("Kiro lane: MCP allow, deny, operator revoke, fresh refusal", "connector + control-plane"),
    "approval": ("A separate operator approves one tool call, once", "control-plane"),
    "pause": ("Issuance paused: nothing new is issued; the operator can still read and revoke",
              "control-plane + connector probes + pinned-gateway, fixture toggle"),
    "metadata": ("Evidence export carries metadata, without secrets or prompts", "control-plane + pinned-gateway"),
    "offboard": ("A revoked device cannot open a new session", "control-plane + connector"),
}
FIXTURES = [
    "identity: two synthetic tokens in place of Cognito",
    "storage: moto in place of DynamoDB",
    "gateway registry record: seeded as verified; Secure discovery and verify are not run",
    "session-key pre-approval: seeded; the two-admin approval is not run",
    "approval audit: in-memory",
    "model provider: a local synthetic responder",
    "network: two bank hostnames mapped to loopback; no TLS or ingress is exercised",
]
PENDING = [
    "Sign-in through the bank identity provider",
    "A live model provider (Bedrock or other)",
    "The CK mandatory guardrail and bank-mode protected-route admission: both off here, neither exercised",
    "The protected Codex (Responses) route: Codex here uses an unprotected stock gateway",
    "A tool round trip by a signed-in client through a CK-issued key",
    "Revocation of a response that is already streaming",
    "Two-admin pre-approval and Secure verification of the gateway binding",
    "Kiro Enterprise native inference and profile readback; CK pause and revoke do not stop native inference",
    "Customer accounts and credentials (bank IdP users, model entitlement, Kiro seats): none supplied or used",
    "A real GitHub draft pull request",
    "Managed-device controls, private ingress, audit export to the bank's SIEM",
    "The browser UI and any deployed CK environment",
]


def say(text: str = "") -> None:
    print(text, flush=True)


class Demo:
    """Stage results and the output directory. Only statuses and fixed reasons are stored."""

    def __init__(self, out: Path):
        self.out = out
        self.versions: dict = {}
        self.gaps: list = []  # things this run showed CK not doing
        self.stages ={key: {"id": key, "title": title, "source": source, "status": "not_run"}
                       for key, (title, source) in STAGES.items()}

    @contextmanager
    def stage(self, key: str):
        entry = self.stages[key]
        say(f"\n=== {entry['title']}  [source: {entry['source']}]")
        if os.environ.get("CK_CODING_DEMO_PAUSE") == "1":
            input("    press Enter to run this stage ")
        try:
            yield
        except BaseException:
            entry["status"] = "fail"
            raise
        entry["status"] = "pass"

    def pending(self, key: str, reason: str) -> None:
        self.stages[key].update(status="pending", reason=reason)
        say(f"\n=== {self.stages[key]['title']}: PENDING ({reason})")

    def write(self, name: str, payload) -> None:
        with os.fdopen(os.open(self.out / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
            json.dump(payload, handle, indent=2)

    def finish(self) -> None:
        self.write("summary.json", {
            "schema_version": 1, "environment": "synthetic-demo",
            "generated_at": datetime.now(timezone.utc).isoformat(), "client_versions": self.versions,
            "stages": list(self.stages.values()), "gaps": self.gaps, "fixtures": FIXTURES, "pending": PENDING})
        say("\n=== Result by stage")
        for entry in self.stages.values():
            say(f"{entry['status'].upper():8} {entry['title']}  [{entry['source']}]")
        if self.gaps:
            say("\nGaps this run found:\n" + "\n".join(f"  - {line}" for line in self.gaps))
        say("\nFixtures in this run:\n" + "\n".join(f"  - {line}" for line in FIXTURES))
        say("Not shown by this run:\n" + "\n".join(f"  - {line}" for line in PENDING))
        say(f"\nMetadata files: {self.out}")


class Watch(io.TextIOBase):
    """Passes connector output through and lets the operator act on a printed line."""

    def __init__(self, stream, on_text):
        self.stream, self.on_text, self.text = stream, on_text, ""

    def write(self, text):
        self.text += text
        return self.stream.write(text)

    def flush(self):
        text, self.text = self.text, ""
        self.stream.flush()
        self.on_text(text)


@contextmanager
def pinned_gateway(workdir: Path):
    """Disposable LiteLLM 1.106.6, Postgres and synthetic provider. Yields the loopback URL."""
    name = "ck-demo-" + uuid4().hex[:8]
    database, provider, proxy = name + "-db", name + "-provider", name + "-proxy"
    models = "".join(f"""  - model_name: {alias}
    litellm_params:
      model: {model}
      api_key: synthetic
      api_base: http://{provider}:9000{path}
""" for alias, model, path in ((MODELS["claude"], "anthropic/claude-sonnet-4-5", ""),
                              (MODELS["codex"], "openai/gpt-5", "/v1")))
    config = workdir / "gateway.yaml"
    config.write_text(f"""model_list:
{models}general_settings:
  master_key: {MASTER}
  database_url: postgresql://pilot:synthetic@{database}:5432/pilot
  proxy_batch_write_at: 2
litellm_settings:
  turn_off_message_logging: true
  telemetry: false
""")

    # The connector's synthetic provider with two changes: the Responses event Codex needs to print a
    # message, and unique response IDs (the gateway stores one spend row per ID).
    source = (CONNECTOR / "tests" / "synthetic-upstream.py").read_text()
    completed = '{"type": "response.completed"'
    for old, new in ((completed, '{"type": "response.output_item.done", "output_index": 0, '
                                 '"item": {**item, "status": "completed", "content": [part]}}, ' + completed),
                     ('"msg_synthetic"', '"msg_" + uuid4().hex'), ('"resp_synthetic"', '"resp_" + uuid4().hex')):
        assert old in source, "synthetic-upstream.py changed; review this patch"
        source = source.replace(old, new)
    responder = workdir / "provider.py"
    responder.write_text("from uuid import uuid4\n" + source)

    def docker(*args):
        return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.PIPE).strip()

    try:
        docker("network", "create", name)
        docker("create", "--pull", "never", "--name", provider, "--network", name,
               "--entrypoint", "/app/.venv/bin/python", LITELLM_IMAGE, "/app/pilot-upstream.py")
        docker("cp", str(responder), provider + ":/app/pilot-upstream.py")
        docker("start", provider)
        docker("run", "--pull", "never", "--detach", "--name", database, "--network", name,
               "-e", "POSTGRES_USER=pilot", "-e", "POSTGRES_PASSWORD=synthetic", "-e", "POSTGRES_DB=pilot",
               POSTGRES_IMAGE)
        for _ in range(30):
            if subprocess.run(["docker", "exec", database, "pg_isready", "-h", "127.0.0.1", "-U", "pilot"],
                              capture_output=True).returncode == 0:
                break
            time.sleep(1)
        docker("create", "--pull", "never", "--name", proxy, "--network", name, "-p", "127.0.0.1::4000",
               "-e", "LITELLM_LOCAL_MODEL_COST_MAP=True", LITELLM_IMAGE, "--port", "4000",
               "--config", "/app/coding-pilot.yaml")
        docker("cp", str(config), proxy + ":/app/coding-pilot.yaml")
        docker("start", proxy)
        url = "http://" + docker("port", proxy, "4000/tcp")
        for _ in range(120):
            try:
                if httpx.get(url + "/health/readiness", trust_env=False, timeout=5).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("the disposable gateway did not become ready")
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", proxy, database, provider], capture_output=True)
        subprocess.run(["docker", "network", "rm", name], capture_output=True)


def gateway_transport(public: str, local: str):
    """The Secure clients' transport, pointed at the disposable gateway."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def send(method, url, *, headers, timeout, max_bytes, body=None):
        assert url.startswith(public + "/"), "call left the binding's endpoint"
        request = urllib.request.Request(local + url[len(public):], data=body, headers=dict(headers), method=method)
        try:
            with opener.open(request, timeout=timeout) as reply:
                return HttpResponse(status=reply.status, body=reply.read(max_bytes))
        except urllib.error.HTTPError as error:
            with error:
                return HttpResponse(status=error.code, body=error.read(max_bytes))
        except OSError:
            raise TransportError("unreachable") from None

    return send


@contextmanager
def control_plane():
    """The coding pilot routers on a loopback port, mounted as the backend mounts them."""
    app = FastAPI()
    for module in (govern_coding, govern_coding_evidence):
        app.include_router(module.router, prefix="/api/v1")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="critical"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        while not server.started:
            assert thread.is_alive(), "the control plane did not start"
            time.sleep(0.05)
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


@pytest.fixture
def world(env, monkeypatch, tmp_path, request):  # noqa: F811
    interactive = request.node.name == "test_coding_pilot_interactive_demo"
    out = tmp_path if interactive else Path(
        os.environ.get("CK_CODING_DEMO_OUT") or tempfile.mkdtemp(prefix="ck-coding-demo-")
    ).resolve()
    out.mkdir(parents=True, exist_ok=True)
    issued: list = []  # every credential handed out, to prove none reaches the exported files
    binding = env.a.updated(verified_at=datetime.now(timezone.utc))
    _register(env, binding)
    env.gate.policies.policies = _approved(binding.id)
    with control_plane() as cp_url, pinned_gateway(tmp_path) as gateway_url, mock_aws():
        for name, value in {
            "CODING_TABLE_NAME": "coding", "CODING_PILOT_TENANT": "synthetic-bank",
            "CODING_PILOT_SUBJECTS": ",".join(p["sub"] for p in PEOPLE.values()),
            "AWS_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
            "CK_CODING_PILOT_ENABLED": "true", "CK_CODING_GATEWAY_INTEGRATION_ID": binding.id,
            "CK_CODING_CLAUDE_MODELS": MODELS["claude"], "CK_CODING_CODEX_MODELS": MODELS["codex"],
            "CK_CODING_KEY_MAX_BUDGET_USD": "1", "CK_CODING_MCP_API_BASE_URL": MCP_PUBLIC,
            "CK_CODING_STATE_DIR": str(tmp_path / "connector-state"),
        }.items():
            monkeypatch.setenv(name, value)
        # Pilot settings left in the presenter's shell must not change what the run shows.
        for name in ("CK_CODING_PAUSE_ISSUANCE", "CK_CODING_REQUIRE_PROTECTED_GATEWAY",
                     "CK_CODING_CODEX_GATEWAY_INTEGRATION_ID", "CK_CODING_DECISION_LOG_GROUPS"):
            monkeypatch.delenv(name, raising=False)
        boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="coding", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                                  {"AttributeName": "sk", "AttributeType": "S"}])
        monkeypatch.setattr(govern_coding, "_decode_jwt", PEOPLE.__getitem__)

        send = gateway_transport(binding.gateway_endpoint, gateway_url)
        resolve = env.resolvers[binding.id]
        runtime = replace(
            llm_gateway._runtime(), now=lambda: datetime.now(timezone.utc),
            admin=lambda bd: secure_gateway.GatewayAdmin(bd, resolve_secret=resolve, transport=send),
            litellm=lambda bd: LiteLLMClient(bd, resolve_secret=resolve, transport=send))
        monkeypatch.setattr(llm_gateway, "_runtime", lambda: runtime)

        real_key, real_mcp = coding_gateway.CodingGateway.issue, CodingMcpAccess.issue

        def issue_key(self, request, stored=None):
            grant = real_key(self, request, stored)
            issued.append(grant.api_key)
            return replace(grant, base_url=grant.base_url.replace(binding.gateway_endpoint, gateway_url))

        def issue_mcp(self, session, expires_at_epoch):
            grant = real_mcp(self, session, expires_at_epoch)
            issued.append(grant.token)
            return type(grant)(grant.url.replace(MCP_PUBLIC, cp_url + "/api/v1"), grant.token)

        monkeypatch.setattr(coding_gateway.CodingGateway, "issue", issue_key)
        monkeypatch.setattr(CodingMcpAccess, "issue", issue_mcp)

        demo = Demo(out)
        http = httpx.Client(base_url=cp_url + "/api/v1/govern/coding", trust_env=False, timeout=30)

        def call(person, method, path, body=None):
            reply = http.request(method, path, json=body, headers={"Authorization": f"Bearer synthetic-{person}"})
            return reply.status_code, reply.json()

        try:
            yield SimpleNamespace(demo=demo, call=call, cp_url=cp_url, issued=issued, tmp=tmp_path,
                                  keychain=MemoryKeychain())
        finally:
            if not interactive:
                demo.finish()
            http.close()


def installed_client(world, monkeypatch, name: str) -> None:
    """Run the installed client through `ck-coding run`, capturing what it prints."""
    log = world.tmp / f"{name}.log"

    def captured(argv, env):  # noqa: F811 - the connector passes `env` by keyword
        with log.open("w") as handle:
            child = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=handle,
                                     stderr=subprocess.STDOUT)
        watchdog = threading.Timer(120, child.kill)
        watchdog.daemon = True
        watchdog.start()
        return child

    args = ["-p", PROMPT] if name == "claude" else ["exec", PROMPT]
    say(f"$ ck-coding run {name} -- {args[0]} \"{PROMPT}\"")
    with monkeypatch.context() as patch:
        patch.setattr(connector_session, "subprocess", SimpleNamespace(Popen=captured))
        status = cli.main(["run", name, "--", *args], world.keychain)
    replied = REPLY in log.read_text(errors="replace")
    assert status == 0 and replied, "the client did not print the synthetic reply"
    say(f"client output contains: {REPLY!r}")


def lane(world, name: str) -> None:
    """`ck-coding accept` with the operator revoking while it waits."""
    report = world.demo.out / f"accept-{name}.json"
    revoked = []

    def operator_revokes(text):
        match = re.search(r"Revoke session (\w+) as an operator now", text)
        if match:
            status, body = world.call("operator", "POST", f"/sessions/{match[1]}/revoke")
            revoked.append((match[1], status, body))
            say(f"operator: POST /sessions/{match[1]}/revoke -> {status} {body}")

    args = ["accept", name, "--environment", "synthetic-demo"]
    if name != "kiro":
        # Served by the gateway, and not in this session's key.
        args += ["--outside-model", MODELS["codex" if name == "claude" else "claude"]]
    args += ["--await-revoke", "60", "--report-json", str(report)]
    say("$ ck-coding " + " ".join(args))
    with redirect_stdout(Watch(sys.stdout, operator_revokes)):
        status = cli.main(args, world.keychain)
    cases = {case["case_id"]: case["status"] for case in json.loads(report.read_text())["cases"]}
    required = ["session_open", "mcp_allow_deny", "operator_revoke", "mcp_after_revoke", "session_close"]
    if name != "kiro":
        required += ["model_ping", "model_unregistered", "model_outside_policy", "model_after_revoke"]
    say("report cases: " + ", ".join(f"{case}={state}" for case, state in cases.items()))
    assert status == 0 and {case: cases[case] for case in required} == dict.fromkeys(required, "pass")
    ((sid, code, body),) = revoked
    assert (code, body) == (200, {"state": "revoked"})
    events = world.call("developer", "GET", f"/sessions/{sid}/events")[1]["items"]
    (actor,) = [event["data"]["actor"] for event in events if event["type"] == "revoke_result"]
    assert actor == PEOPLE["synthetic-operator"]["sub"]
    say(f"session timeline: revoked by {actor}")


def approval(world, device: dict) -> None:
    client = connector_api.Api(world.cp_url + "/api/v1", device["token"])
    session = client.post("/sessions", {"device_id": device["id"], "harness": "codex-cli", "version": "0.0.0"})
    sid = session["session_id"]
    mcp = verify.McpClient(session["mcp_gateway"]["url"], session["mcp_gateway"]["token"])
    mcp.initialize()
    arguments = {"title": "Validate onboarding input", "summary": "Synthetic: require a name and a valid email."}

    def draft_pr_preview():
        reply = mcp.request("tools/call", {"name": "draft_pr_preview", "arguments": arguments})
        out = json.loads(reply["content"][0]["text"])
        say(f"draft_pr_preview -> {out['state']} ({out['reason']})")
        return out

    assert draft_pr_preview()["state"] == "approval_required"
    status, body = world.call("operator", "GET", f"/sessions/{sid}/approvals")
    assert status == 200 and [row["state"] for row in body["items"]] == ["pending"]
    path = f"/sessions/{sid}/approvals/{body['items'][0]['id']}"
    status, body = world.call("developer", "POST", path, {"decision": "approve"})
    say(f"developer tries to approve -> {status} {body['detail']['code']}")
    assert (status, body["detail"]["code"]) == (403, "operator_role_required")
    status, body = world.call("operator", "POST", path, {"decision": "approve"})
    say(f"separate operator approves -> {status} {body['state']}")
    assert (status, body["state"]) == (200, "approved")
    repeat = draft_pr_preview()
    assert repeat["state"] == "allowed" and repeat["result"]["synthetic"] and repeat["result"]["state"] == "preview"
    again = draft_pr_preview()
    assert (again["state"], again["reason"]) == ("denied", "approval_consumed")
    assert client.post(f"/sessions/{sid}/close", {})["state"] == "revoked"


def paused(world, monkeypatch, device: dict) -> None:
    """The pause flag stops new grants. Grants already issued work until the operator revokes them."""
    client = connector_api.Api(world.cp_url + "/api/v1", device["token"])
    request = {"device_id": device["id"], "harness": "claude-code", "version": "0.0.0"}
    session = connector_api.parse_session(client.post("/sessions", request), "claude-code")
    probes = accept.Probes("claude-code", session, MODELS["codex"])
    assert probes.allow()
    _, issued_before = world.call("developer", "POST", "/enrollments", {"device_name": "second-laptop"})

    with monkeypatch.context() as patch:
        patch.setenv("CK_CODING_PAUSE_ISSUANCE", "true")
        say("fixture toggle CK_CODING_PAUSE_ISSUANCE=true (a deployment sets CodingPauseIssuance)")
        exchange = {"code": issued_before["code"]}
        for label, path, body in (("new enrollment", "/enrollments", {"device_name": "third-laptop"}),
                                  ("exchange of a code issued before the pause", "/enrollments/exchange", exchange)):
            status, reply = world.call("developer", "POST", path, body)
            say(f"{label} -> {status} {reply['detail']['code']}")
            assert (status, reply["detail"]["code"]) == (503, "coding_issuance_paused")
        with pytest.raises(connector_api.ConnectorError) as refused:
            client.post("/sessions", {**request, "harness": "codex-cli"})
        say(f"new session on an enrolled device -> {refused.value}")
        assert (refused.value.status, refused.value.code) == (503, "coding_issuance_paused")

        sid = session["session_id"]
        status, listed = world.call("operator", "GET", "/sessions")
        state = next(row["state"] for row in listed["items"] if row["session_id"] == sid)
        say(f"operator reads the active session -> {status} state={state}")
        assert (status, state) == (200, "active")
        say("the session issued before the pause still works:")
        assert probes.allow()
        status, body = world.call("operator", "POST", f"/sessions/{sid}/revoke")
        say(f"operator revokes while paused -> {status} {body['state']}")
        assert (status, body["state"]) == (200, "revoked") and probes.refused()
    say("Kiro native inference is not issued by CK, so this switch does not stop it.")
    world.issued.append(issued_before["code"])


def prepare_demo_repository(directory: Path) -> Path:
    repo = directory / "onboarding-api"
    shutil.copytree(DEMO_REPO, repo, ignore=shutil.ignore_patterns("__pycache__"))
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", "baseline"],
        cwd=repo, check=True, capture_output=True,
    )
    return repo


@contextmanager
def presenter_console(api_url: str):
    frontend = CONTROL_PLANE / "frontend"
    if not (frontend / "node_modules" / "vite").exists():
        pytest.fail("Install the frontend dependencies with npm ci first.")
    with subprocess.Popen(
        ["node", "demo/serve.mjs", api_url, os.environ.get("CK_CODING_DEMO_WEB_PORT", "4317")],
        cwd=frontend, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            ready, _, _ = select.select([process.stdout], [], [], 30)
            address = process.stdout.readline().strip() if ready else ""
            if not address.startswith("http://127.0.0.1:"):
                pytest.fail("The gateway demo console did not start. Check the Node output and demo port.")
            yield address
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()


@pytest.mark.skipif(os.environ.get("CK_CODING_DEMO_INTERACTIVE") != "1", reason="manual three-window demo")
def test_coding_pilot_interactive_demo(world):
    repo = prepare_demo_repository(world.tmp)
    status, policy = world.call("operator", "POST", "/policies/pilot/publish", PILOT_POLICY)
    assert (status, policy["version"]) == (200, 1)

    with presenter_console(world.cp_url) as address:
        say(f"\nGateway console: {address}")
        say("Create one enrollment code as Developer for each client.")
        for name in MODELS:
            command = [sys.executable, str(Path(__file__).with_name("coding_pilot_demo_client.py").resolve()),
                       name, "--port", str(urlsplit(world.cp_url).port), "--repo", str(repo)]
            say(f"{name.capitalize()} terminal: {shlex.join(command)}")
        say("Keep this terminal open while using the browser and both client terminals.")
        input("Press Enter here to stop the demo: ")


def test_coding_pilot_customer_demo(world, monkeypatch):
    demo, call = world.demo, world.call
    say("\nCK coding pilot demonstration. Synthetic data only. Each stage names the source of its evidence.")

    with demo.stage("install"):
        repo = prepare_demo_repository(world.tmp)
        tests = subprocess.run([sys.executable, "-B", "-m", "unittest"], cwd=repo, capture_output=True, text=True)
        probe = subprocess.run([sys.executable, "-B", "-c", PROBE], cwd=repo, capture_output=True, text=True)
        assert tests.returncode == 0 and probe.stdout.startswith("(201,")
        say(f"baseline tests pass, and the API accepts invalid input: {probe.stdout.strip()}")
        for harness in CLIENTS.values():
            found = cli.client_version(harness, dict(os.environ))
            demo.versions[harness] = found[1] if found else None
            say(f"{adapters.BINARIES[harness]}: {demo.versions[harness] or 'not installed'}")
        monkeypatch.chdir(repo)

    with demo.stage("policy"):
        policy = PILOT_POLICY
        status, body = call("developer", "POST", "/policies/pilot/publish", policy)
        say(f"developer publishes -> {status} {body['detail']['code']}")
        assert status == 403
        status, body = call("operator", "POST", "/policies/pilot/publish", policy)
        say(f"operator publishes  -> {status} version {body['version']}, models {policy['models']}, "
            f"tools {policy['allowed_tools']}")
        assert (status, body["version"]) == (200, 1)

    with demo.stage("enroll"):
        status, body = call("developer", "POST", "/enrollments", {"device_name": "demo-laptop"})
        assert status == 200
        code = body["code"]
        world.issued.append(code)
        say(f"$ ck-coding enroll --api-url {world.cp_url}")
        with monkeypatch.context() as patch:  # the presenter's own stdin must survive for later pauses
            patch.setattr(sys, "stdin", io.StringIO(code + "\n"))
            assert cli.main(["enroll", "--api-url", world.cp_url], world.keychain) == 0
        status, body = call("developer", "POST", "/enrollments/exchange", {"code": code})
        say(f"the same code again -> {status} {body['detail']['code']}")
        assert status == 401
        (token,) = world.keychain.items.values()
        world.issued.append(token)
        device = {"id": cli.load_config()["device_id"], "token": token}

    client_sessions = {}
    for name in MODELS:
        if not demo.versions[CLIENTS[name]]:
            demo.pending(f"client_{name}", "client_not_installed")
            continue
        with demo.stage(f"client_{name}"):
            installed_client(world, monkeypatch, name)
            (client_sessions[name],) = [s["session_id"] for s in call("developer", "GET", "/sessions")[1]["items"]
                                        if s["harness"] == CLIENTS[name]]
            say("the client exited and the connector closed its session")

    for name, harness in CLIENTS.items():
        if not demo.versions[harness]:
            demo.pending(f"lane_{name}", "client_not_installed")
            continue
        with demo.stage(f"lane_{name}"):
            lane(world, name)

    with demo.stage("approval"):
        approval(world, device)

    with demo.stage("pause"):
        paused(world, monkeypatch, device)

    with demo.stage("metadata"):
        for sid in client_sessions.values():
            for _ in range(30):  # the gateway writes spend rows in batches
                if any(row["total_tokens"] for row in call("developer", "GET", f"/sessions/{sid}/usage")[1]["items"]):
                    break
                time.sleep(1)
        for row in call("operator", "GET", "/sessions")[1]["items"]:
            sid, native = row["session_id"], row["model_route"] == "native"
            status, export = call("developer", "GET", f"/sessions/{sid}/evidence")
            assert status == 200 and export["session"]["state"] == "revoked"
            demo.write(f"evidence-{row['harness']}-{sid[:8]}.json", export)
            coverage, usage = export["coverage"], export["gateway_usage"]
            decisions = coverage["gateway_decisions"]
            assert coverage["events"]["state"] == "complete"
            assert {event["session_id"] for event in export["events"] if "session_id" in event} == {sid}
            # No decision log is authorized for the stock gateway, so a model-route export says it is incomplete.
            expected = (("not_applicable", "native_model_route") if native
                        else ("not_configured", "decision_log_group_not_authorized"))
            assert (decisions["state"], decisions["reason"]) == expected and export["complete"] is native
            say(f"{row['harness']:12} {sid[:8]} complete={export['complete']}  gateway_decisions="
                f"{decisions['state']} ({decisions['reason']})  usage={usage['state']}, {len(usage['items'])} rows")
            if usage["state"] == "partial":
                demo.gaps.append(f"CK dropped gateway usage rows of {row['harness']} session {sid[:8]} "
                                 f"({usage['reason']})")
                say(f"  GAP: {demo.gaps[-1]}")
            if sid in client_sessions.values():
                assert usage["state"] == "live" and any(item["total_tokens"] for item in usage["items"])
                say("  timeline of this client session:")
                for event in export["events"]:
                    facts = " ".join(f"{k}={v}" for k, v in (event.get("data") or {}).items())
                    say(f"    {event['source']:13} {event['type']:24} {facts}")
        exported = "".join(path.read_text() for path in demo.out.glob("*.json"))
        secrets = [*world.issued, MASTER]
        leaked = [value for value in [*secrets, PROMPT, REPLY] if value in exported]
        assert not leaked, f"{len(leaked)} secret or content values reached the exported files"
        say(f"checked {len(secrets)} credentials and codes, the prompt and the reply: "
            "none is in the exported files")

    with demo.stage("offboard"):
        status, body = call("operator", "POST", f"/devices/{device['id']}/revoke")
        say(f"operator revokes the device -> {status} {body['state']}")
        assert status == 200
        say("$ ck-coding heartbeat")
        assert cli.main(["heartbeat"], world.keychain) == 1
        with pytest.raises(connector_api.ConnectorError) as refused:
            connector_api.Api(world.cp_url + "/api/v1", device["token"]).post(
                "/sessions", {"device_id": device["id"], "harness": "codex-cli", "version": "0.0.0"})
        say(f"new session with the old device credential -> {refused.value}")
        assert refused.value.status == 401
