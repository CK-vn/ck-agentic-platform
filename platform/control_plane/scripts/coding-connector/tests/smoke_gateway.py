"""Exercise the pinned LiteLLM proxy over HTTP with a synthetic provider.

Run with Docker, a local postgres:15-alpine image, and the LiteLLM v1.106.6 image.
The script creates and cleans up a disposable proxy, database, and provider.
"""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ckcoding import accept  # noqa: E402

print("evidence source: synthetic (local LiteLLM proxy with mandatory guardrail disabled)", flush=True)

suffix = uuid4().hex[:8]
network = "ck-coding-spike-" + suffix
db = network + "-db"
proxy = network + "-proxy"
upstream = network + "-upstream"
upstream_script = (Path(__file__).resolve().parents[3] / "templates" / "llm-gateway" /
                   "iac" / "terraform" / "modules" / "litellm" / "synthetic-upstream.py")
scratch = TemporaryDirectory(prefix="ck-coding-gateway-")
config = Path(scratch.name) / "gateway.yaml"
master = "sk-local-agentic-coding-spike"
config.write_text(f"""model_list:
  - model_name: pilot-claude
    litellm_params:
      model: anthropic/claude-sonnet-4-5
      api_key: synthetic
      api_base: http://{upstream}:9000
  - model_name: pilot-codex
    litellm_params:
      model: openai/gpt-5
      api_key: synthetic
      api_base: http://{upstream}:9000/v1
general_settings:
  master_key: {master}
  database_url: postgresql://pilot:synthetic@{db}:5432/pilot
litellm_settings:
  turn_off_message_logging: true
""")

def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()

def gateway_logs():
    logs = subprocess.run(["docker", "logs", "--tail", "35", proxy], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    return logs.replace(master, "[test-key]")

def api(path, key=master, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        base + path, data=body, headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as reply:
            return reply.status, reply.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()

try:
    docker("network", "create", network)
    docker("create", "--name", upstream, "--network", network,
           "--entrypoint", "/app/.venv/bin/python", "ghcr.io/berriai/litellm:v1.106.6", "/app/pilot-upstream.py")
    docker("cp", str(upstream_script), upstream + ":/app/pilot-upstream.py")
    docker("start", upstream)
    docker("run", "--detach", "--rm", "--name", db, "--network", network,
           "-e", "POSTGRES_USER=pilot", "-e", "POSTGRES_PASSWORD=synthetic",
           "-e", "POSTGRES_DB=pilot", "postgres:15-alpine")
    for _ in range(20):
        ready = subprocess.run(["docker", "exec", db, "pg_isready", "-h", "127.0.0.1", "-U", "pilot", "-d", "pilot"],
                               capture_output=True)
        if ready.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError("disposable Postgres did not accept TCP connections")
    docker("create", "--name", proxy,
           "--network", network, "-p", "127.0.0.1::4000",
           "ghcr.io/berriai/litellm:v1.106.6", "--port", "4000", "--config", "/app/coding-pilot.yaml")
    docker("cp", str(config), proxy + ":/app/coding-pilot.yaml")
    docker("start", proxy)
    base = "http://" + docker("port", proxy, "4000/tcp")
    for _ in range(60):
        if docker("inspect", proxy, "--format", "{{.State.Status}}") == "exited":
            logs = gateway_logs()
            raise RuntimeError(logs or "gateway process exited during startup")
        try:
            status, _ = api("/health/readiness")
            if status == 200:
                detail_status, details = api("/health/readiness/details")
                version = json.loads(details).get("litellm_version") if detail_status == 200 else None
                if not isinstance(version, str) or version.lstrip("v") != "1.106.6":
                    raise RuntimeError(f"gateway did not report the pinned version (HTTP {detail_status})")
                print("gateway readiness", status, version, flush=True)
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        logs = gateway_logs()
        raise RuntimeError("gateway did not become ready: " + logs)
    status, _ = api("/key/generate", payload={"key_alias": "unrelated-spike-key", "models": ["pilot-claude"]})
    if status != 200:
        raise RuntimeError("unrelated fixture key could not be created")
    for harness, model, url, request in [
        ("claude", "pilot-claude", "/v1/messages",
         {"max_tokens": 128, "messages": [{"role": "user", "content": "Synthetic request"}]}),
        ("codex", "pilot-codex", "/v1/responses", {"input": "Synthetic request"}),
    ]:
        alias = "local-coding-spike-" + harness
        status, body = api("/key/generate", payload={
            "models": [model], "key_alias": alias,
            "duration": "1h", "max_budget": 0.1, "budget_duration": "1d",
            "rpm_limit": 20, "tpm_limit": 100000,
        })
        if status != 200:
            raise RuntimeError(f"{harness}: key issuance failed with HTTP {status}")
        credential = json.loads(body)
        key = credential["key"]
        key_id = credential["token_id"]
        alias_path = "/key/list?" + urllib.parse.urlencode({
            "key_alias": alias, "page": 1, "size": 1, "return_full_object": "true",
        })
        lookup_status, lookup = api(alias_path)
        lookup = json.loads(lookup) if lookup_status == 200 else {}
        if lookup.get("total_pages") != 1 or [row.get("token") for row in lookup.get("keys", [])] != [key_id]:
            raise RuntimeError(f"{harness}: key alias lookup did not return the exact key")
        request = {**request, "model": model, "stream": True}
        allowed, output = api(url, key, request)
        denied, _ = api(url, key, {**request, "model": "outside-pilot"})
        # The `ck-coding accept` probes, against the same live key: this model's peer is served but not allowed.
        probes = accept.Probes("claude-code" if harness == "claude" else "codex-cli", {
            "model_gateway": {"base_url": base, "model": model, "api_key": key}, "mcp_gateway": None,
        }, "pilot-codex" if harness == "claude" else "pilot-claude")
        accepted = probes.allow()
        deleted, _ = api("/key/delete", payload={"keys": [key_id]})
        accepted = probes.refused() and accepted
        if not accepted:
            raise RuntimeError(f"{harness}: acceptance probes failed\n{gateway_logs()}")
        revoked, _ = api(url, key, request)
        print(harness, "stream", allowed, "SSE frames", output.count(b"data:"), "disallowed model", denied,
              "delete", deleted, "revoked credential", revoked, flush=True)
        if (allowed, denied, deleted, revoked) != (200, 403, 200, 401) or b"data:" not in output:
            raise RuntimeError(f"{harness}: streaming or credential enforcement failed")
finally:
    for name in (proxy, db, upstream):
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    subprocess.run(["docker", "network", "rm", network], capture_output=True)
    scratch.cleanup()
