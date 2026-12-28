#!/usr/bin/env python3
"""Black-box probe of the CK Secure LiteLLM overlay IMAGE. Runs INSIDE the container, with the image's own interpreter.

What it proves that the in-process pytest (templates/llm-gateway/runtime/test_secure_guardrail_enforcement.py) cannot:
the module the proxy loads is the file the image carries in its config directory, on the pinned LiteLLM release, started the way ECS starts it
(`ck_secure_guardrails.py --startup`, then `litellm --config /etc/litellm/config.yaml --port 4000 --num_workers 2`, then `--ready`), with NO
PYTHONPATH and no source tree. The only fakes are the two provider boundaries, served from inside the container:

  * Bedrock `ApplyGuardrail`: a TLS server for bedrock-runtime.us-east-1.amazonaws.com (the container is started with --add-host mapping that name
    to 127.0.0.1 and `--network none`), certificate generated here and trusted through SSL_CERT_FILE / AWS_CA_BUNDLE;
  * the model: a plain HTTP server the config's `api_base` points at, for chat completions, Messages and Responses.

Nothing leaves the container. The verdicts are scripted: this is evidence about the gateway PATH, not about Bedrock policy quality, not a live canary.

Usage (the host script `verify-litellm-overlay-image.sh` does this):  python3 litellm_overlay_probe.py <sha256 of ck_secure_guardrails.py in git> <sha256 of litellm-upstream.json in git>
Exit 0 every check passed; 1 a check failed; 2 the probe could not be set up.
"""

from __future__ import annotations

import datetime
import hashlib
import http.server
import json
import os
import re
import shutil
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import importlib.metadata as md

EXPECT_SHA = sys.argv[1] if len(sys.argv) > 1 else ""
EXPECT_PIN_SHA = sys.argv[2] if len(sys.argv) > 2 else ""
CFG_DIR, CFG, MOD = "/etc/litellm", "/etc/litellm/config.yaml", "/etc/litellm/ck_secure_guardrails.py"
PIN_FILE = "/etc/litellm/litellm-upstream.json"
PIN = json.load(open(PIN_FILE))["sdk_version"] if os.path.isfile(PIN_FILE) else "missing"
WORK = "/tmp/ck-overlay-probe"
GID, VER, REV = "gr0abc123", "3", 7
PII = "SSN-123-45-6789"
HOST = "bedrock-runtime.us-east-1.amazonaws.com"
MASTER = {"Authorization": "Bearer sk-test-master"}
RESULTS = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail[:300]})
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  [{detail[:300]}]"), flush=True)
    return bool(ok)


# ----------------------------------------------------------------------------- the two fake provider edges


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.mode = "normal"          # normal | http_500 | exception_in_200 | missing_version | no_verdict_after_split
        self.scans = []               # (source, text)
        self.scan_bodies = []
        self.model_bodies = []
        self.model_text = "the answer"
        self.model_parts = None
        self.model_tool = None        # the arguments of one tool call, as the JSON pieces the provider streams

    def reset(self, **kw):
        with self.lock:
            self.scans, self.scan_bodies, self.model_bodies = [], [], []
            self.mode, self.model_text, self.model_parts = "normal", "the answer", None
            self.model_tool = None
            for k, v in kw.items():
                setattr(self, k, v)


S = State()


def verdict(text):
    if "BLOCKME" in text or PII in text:
        return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "Sorry, blocked."}],
                "assessments": [{"topicPolicy": {"topics": [{"name": "t", "type": "DENY", "action": "BLOCKED"}]}}]}
    if "my email a@b.co" in text:
        return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "my email {EMAIL}"}],
                "assessments": [{"sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "action": "ANONYMIZED"}]}}]}
    return {"action": "NONE", "outputs": [], "assessments": []}


class Quiet(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Bedrock(Quiet):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        m = re.match(r"^/guardrail/([^/]+)/version/([^/]+)/apply$", self.path)
        if not m:
            return self.reply(404, {"message": "not found"})
        if S.mode == "missing_version":
            return self.reply(404, {"message": "ResourceNotFoundException"})
        if S.mode == "http_500":
            return self.reply(500, {"message": "internal"})
        if S.mode == "exception_in_200":
            return self.reply(200, {"Output": {"__type": "com.amazon.coral#InternalException"}})
        text = " ".join(c["text"]["text"] for c in body.get("content", []) if "text" in c)
        with S.lock:
            S.scans.append((body.get("source"), text))
            S.scan_bodies.append({"body": body, "auth": self.headers.get("Authorization", "")})
        if S.mode == "no_verdict_after_split" and body.get("source") == "INPUT":  # two items: too large together, then one answer without a verdict
            if len(body["content"]) > 1:
                return self.reply(400, {"message": "Input is too long"})
            return self.reply(200, {} if "second" in text else verdict(text))
        self.reply(200, verdict(text))


class Model(Quiet):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        with S.lock:
            S.model_bodies.append(body)
        if self.path.startswith("/v1/messages"):
            return self.messages(body)
        if self.path == "/v1/responses":
            return self.serve_responses(body)
        if body.get("stream"):
            def frame(delta, finish=None):
                return "data: " + json.dumps({"id": "s", "object": "chat.completion.chunk", "created": 1, "model": "m",
                                              "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}) + "\n\n"
            frames = "".join(frame({"content": p}) for p in (S.model_parts or [S.model_text])) + frame({}, "stop") + "data: [DONE]\n\n"
            return self.reply(200, frames.encode(), "text/event-stream")
        call = [{"id": "call_1", "type": "function", "function": {"name": "read_note", "arguments": "".join(S.model_tool)}}] if S.model_tool else None
        self.reply(200, {"id": "x", "object": "chat.completion", "created": 1, "model": "m",
                         "choices": [{"index": 0, "message": {"role": "assistant", "content": S.model_text, "tool_calls": call}, "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})


    def messages(self, body):
        """The Anthropic Messages provider: one text block or one tool call, whole or streamed."""
        tool = S.model_tool
        block = {"type": "tool_use", "id": "toolu_01", "name": "read_note", "input": json.loads("".join(tool))} if tool else {"type": "text", "text": S.model_text}
        stop, usage = "tool_use" if tool else "end_turn", {"input_tokens": 1, "output_tokens": 1}
        whole = {"id": "msg_01", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": [block], "stop_reason": stop, "stop_sequence": None, "usage": usage}
        if not body.get("stream"):
            return self.reply(200, whole)
        deltas = [{"type": "input_json_delta", "partial_json": t} for t in tool] if tool else [{"type": "text_delta", "text": t} for t in (S.model_parts or [S.model_text])]
        events = [{"type": "message_start", "message": {**whole, "content": [], "stop_reason": None}},
                  {"type": "content_block_start", "index": 0, "content_block": {**block, **({"input": {}} if tool else {"text": ""})}},
                  *({"type": "content_block_delta", "index": 0, "delta": d} for d in deltas),
                  {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 1}},
                  {"type": "message_stop"}]
        self.reply(200, "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode(), "text/event-stream")

    def serve_responses(self, body):
        inputs = body["input"]
        continued = isinstance(inputs, list) and any(item.get("type") == "function_call_output" for item in inputs)
        if continued:
            item = {"type": "message", "id": "msg_final", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": S.model_text, "annotations": []}]}
        else:
            item = {"type": "function_call", "id": "fc_probe", "name": "lookup", "call_id": "call_probe",
                    "arguments": json.dumps({"query": S.model_text}), "status": "completed"}
        response = {"id": "resp_probe", "object": "response", "model": "m", "created_at": 1,
                    "status": "completed", "output": [item]}
        events = [
            {"type": "response.created", "response": {**response, "status": "in_progress", "output": []}},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": response},
        ]
        wire = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
        self.reply(200, (wire + "data: [DONE]\n\n").encode(), "text/event-stream")


class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    with open(f"{WORK}/ca.pem", "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(f"{WORK}/key.pem", "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))


def start_fakes():
    os.makedirs(WORK, exist_ok=True)
    make_cert()
    tls = Threaded(("127.0.0.1", 443), Bedrock)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{WORK}/ca.pem", f"{WORK}/key.pem")
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    model = Threaded(("127.0.0.1", 9001), Model)
    for srv in (tls, model):
        threading.Thread(target=srv.serve_forever, daemon=True).start()


# ----------------------------------------------------------------------------- config as the stack renders it


def config(version=VER, revision=REV, mode="enforce"):
    return {
        "model_list": [{"model_name": "m", "litellm_params": {"model": "openai/m", "api_base": "http://127.0.0.1:9001/v1", "api_key": "x"}},
                       {"model_name": "responses-native", "model_info": {"ck_responses_stateless": True},
                        "litellm_params": {"model": "openai/m", "api_base": "http://127.0.0.1:9001/v1", "api_key": "x"}},
                       {"model_name": "claude", "litellm_params": {"model": "anthropic/claude-sonnet-4-5", "api_base": "http://127.0.0.1:9001", "api_key": "x"}}],
        "litellm_settings": {"allow_dynamic_callback_disabling": False, "turn_off_message_logging": True, "cache": True,
                             "cache_params": {"type": "local", "namespace": f"ck-gr:{GID}:v{version}:r{revision}"}},
        "general_settings": {"master_key": "sk-test-master"},
        "guardrails": [{"guardrail_name": "ck-mandatory", "litellm_params": {
            "guardrail": "ck_secure_guardrails.CKSecureBedrockGuardrail", "mode": ["pre_call", "post_call"], "default_on": True,
            "guardrailIdentifier": GID, "guardrailVersion": version, "ck_binding_revision": revision, "ck_mode": mode,
            "aws_region_name": "us-east-1"}}],
    }


def write_config(path, cfg):
    with open(path, "w") as fh:
        json.dump(cfg, fh)  # JSON is YAML: the container's PyYAML and LiteLLM read it unchanged


ENV = {
    "PATH": os.environ.get("PATH", ""), "HOME": "/tmp", "AWS_ACCESS_KEY_ID": "AKIDTESTONLY", "AWS_SECRET_ACCESS_KEY": "test-only",
    "AWS_REGION_NAME": "us-east-1", "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1", "AWS_EC2_METADATA_DISABLED": "true",
    "AWS_MAX_ATTEMPTS": "1", "LITELLM_MASTER_KEY": "sk-test-master", "LITELLM_LOCAL_MODEL_COST_MAP": "True",
    "SSL_CERT_FILE": f"{WORK}/ca.pem", "AWS_CA_BUNDLE": f"{WORK}/ca.pem", "REQUESTS_CA_BUNDLE": f"{WORK}/ca.pem",
}


def run(cmd, env=None, timeout=300, cwd="/"):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env or ENV, timeout=timeout, cwd=cwd)
    return p.returncode, (p.stdout + p.stderr)


# ----------------------------------------------------------------------------- HTTP to the proxy


def post(path, body, headers=None, timeout=180):
    req = urllib.request.Request("http://127.0.0.1:4000" + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **MASTER, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return 0, f"{type(exc).__name__}: {exc}"


def chat(content, headers=None, **body):
    return post("/chat/completions", {"model": "m", "messages": [{"role": "user", "content": content}], "caching": False, **body}, headers=headers)


def claude(result="the note is fine", **body):
    """The second turn of a coding client's tool loop: system, a typed tool, the earlier call and its result."""
    return post("/v1/messages", {
        "model": "claude", "max_tokens": 64, "caching": False,
        "system": [{"type": "text", "text": "You are a coding assistant."}],
        "tools": [{"name": "read_note", "description": "Read a note", "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}}}],
        "messages": [{"role": "user", "content": "read my note"},
                     {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_00", "name": "read_note", "input": {"q": "first note"}}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_00", "content": result}]}], **body}, headers={"anthropic-version": "2023-06-01"})


def wait_for(url, seconds):
    end = time.time() + seconds
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001
            time.sleep(2)
    return False


# ----------------------------------------------------------------------------- the checks


def identity():
    check("python is the image's own interpreter", True, sys.version.split()[0] + " " + sys.executable)
    try:
        v = md.version("litellm")
    except md.PackageNotFoundError:
        v = "missing"
    check(f"the image runs the pinned LiteLLM {PIN}", v == PIN, v)
    check("no PYTHONPATH and no source tree on the path", not os.environ.get("PYTHONPATH") and not any("platform/control_plane" in p for p in sys.path), str(sys.path))
    body = open(MOD, "rb").read() if os.path.isfile(MOD) else b""
    got = hashlib.sha256(body).hexdigest()
    check("the module is in the config directory and is byte-identical to git", got == EXPECT_SHA, f"image {got[:12]} git {EXPECT_SHA[:12]}")
    got = hashlib.sha256(open(PIN_FILE, "rb").read()).hexdigest() if os.path.isfile(PIN_FILE) else ""
    check("the upstream pin is in the config directory and is byte-identical to git", got == EXPECT_PIN_SHA, f"image {got[:12]} git {EXPECT_PIN_SHA[:12]}")
    rc, out = run([sys.executable, "-c", "import ck_secure_guardrails"], env={"PATH": ENV["PATH"], "HOME": "/tmp"}, cwd="/")
    check("it is NOT importable from the default path (it loads only through the config directory)", rc != 0, out[-200:])
    rc, out = run([sys.executable, "-c", "import sys; sys.path.insert(0, '/etc/litellm'); import ck_secure_guardrails as m; print(m.__file__, m.PINNED_LITELLM)"],
                  env={"PATH": ENV["PATH"], "HOME": "/tmp", "CK_GUARDRAIL_MARKER": f"{WORK}/m0"})
    check("imported through the config directory it is that exact file, pinned to the same release", rc == 0 and out.strip().startswith(f"{MOD} {PIN}"), out[-200:])


def startup_checks():
    write_config(CFG, config())
    rc, out = run([sys.executable, MOD, "--startup", CFG])
    check("--startup accepts the rendered config against the (fake) bound version", rc == 0, out[-300:])
    bad = f"{WORK}/draft.json"
    write_config(bad, config(version="DRAFT"))
    rc, out = run([sys.executable, MOD, "--startup", bad])
    check("--startup refuses a DRAFT binding (exit 2) so the container never serves unguarded", rc == 2 and "refusing to start" in out, f"rc={rc} {out[-200:]}")
    # The same module beside a pin that names other SDK bytes: the version still matches, the content does not.
    os.makedirs(f"{WORK}/tampered", exist_ok=True)
    for name in ("ck_secure_guardrails.py", "ck_coding_decision_event.py", "ck_responses_parser.py", "ck_responses_wire.py"):
        shutil.copy(f"{CFG_DIR}/{name}", f"{WORK}/tampered/{name}")
    pin = json.load(open(PIN_FILE))
    pin["sdk_files_sha256"] = {f: "0" * 64 for f in pin["sdk_files_sha256"]}
    write_config(f"{WORK}/tampered/litellm-upstream.json", pin)
    rc, out = run([sys.executable, f"{WORK}/tampered/ck_secure_guardrails.py", "--startup", CFG])
    check("--startup refuses SDK bytes other than the reviewed ones although the version matches (exit 4)", rc == 4 and "sdk_file_mismatch" in out and "sdk_version_mismatch" not in out, f"rc={rc} {out[-200:]}")
    S.reset(mode="missing_version")
    rc, out = run([sys.executable, MOD, "--startup", CFG])
    check("--startup refuses when the bound version cannot be applied (exit 3)", rc == 3, f"rc={rc} {out[-200:]}")
    S.reset()
    rc, out = run([sys.executable, MOD, "--ready", CFG])
    check("--ready is NOT healthy before the proxy has loaded the guardrail", rc == 1, f"rc={rc}")


def start_proxy():
    os.environ["CK_GUARDRAIL_MARKER"] = "/tmp/ck_guardrail_ready"  # the container's default
    log = open(f"{WORK}/litellm.log", "wb")
    worker_env = {**ENV, "PYTHONPATH": CFG_DIR, "LITELLM_WORKER_STARTUP_HOOKS": "ck_protected_readiness:install"}
    proc = subprocess.Popen(
        ["litellm", "--config", CFG, "--port", "4000", "--num_workers", "1", "--telemetry", "False"],
        env=worker_env, stdout=log, stderr=subprocess.STDOUT, cwd="/",
    )
    up = wait_for("http://127.0.0.1:4000/health/liveliness", 900)
    return proc, up


def proxy_checks():
    ok = lambda r: r  # noqa: E731
    rc, out = run([sys.executable, MOD, "--ready", CFG])
    check("--ready: the running proxy instantiated exactly the configured binding", rc == 0, f"rc={rc} {out[-200:]}")
    readiness_url = f"http://127.0.0.1:4000/ck/protected-readiness?nonce={'1' * 32}"
    for headers, statuses, label in (
        ({}, {401, 403}, "protected readback requires authentication"),
        (MASTER, {503}, "protected readback requires ECS task identity"),
    ):
        try:
            with urllib.request.urlopen(urllib.request.Request(readiness_url, headers=headers), timeout=8) as reply:
                status, body = reply.status, reply.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
        expected = not headers or b"ck_readiness_task_identity_unavailable" in body
        check(label, status in statuses and expected, f"HTTP {status}")
    write_config(f"{WORK}/rev8.json", config(revision=REV + 1))
    rc, _ = run([sys.executable, MOD, "--ready", f"{WORK}/rev8.json"])
    check("--ready is not healthy for a config naming a different revision", rc == 1, f"rc={rc}")

    S.reset()
    st, text = chat("hello there")
    check("an allowed request is scanned both ways and reaches the model", st == 200 and "the answer" in text and [s for s, _ in S.scans] == ["INPUT", "OUTPUT"] and len(S.model_bodies) == 1,
          f"{st} scans={[s for s, _ in S.scans]} model={len(S.model_bodies)} {text[:120]}")

    S.reset()
    st, text = chat("please BLOCKME")
    check("a blocked input never invokes the model", st == 400 and "Violated guardrail policy" in text and S.model_bodies == [], f"{st} model={len(S.model_bodies)} {text[:160]}")

    S.reset()
    st, text = chat("my email a@b.co")
    sent = json.dumps(S.model_bodies[0]["messages"]) if S.model_bodies else ""
    check("an anonymized input forwards only the transformed text", st == 200 and "a@b.co" not in sent and "{EMAIL}" in sent, f"{st} sent={sent[:160]}")

    bypasses = [
        ("empty guardrails list", {"guardrails": []}, None),
        ("another guardrail name", {"guardrails": ["some-other-guardrail"]}, None),
        ("disable_global_guardrails", {"disable_global_guardrails": True}, None),
        ("metadata opt-outs", {"metadata": {"guardrails": [], "disable_global_guardrails": True, "opted_out_global_guardrails": ["ck-mandatory"]}}, None),
        ("dynamic extra_body", {"guardrails": [{"ck-mandatory": {"extra_body": {"source": "OUTPUT", "outputScope": "INTERVENTIONS"}}}]}, None),
        ("bearer override", {"api_key": "ABSKbedrock-bearer-of-another-account"}, None),
        ("x-litellm-disable-callbacks", {}, {"x-litellm-disable-callbacks": "ck-mandatory,langfuse_otel"}),
        ("disable-guardrails + team headers", {}, {"x-litellm-disable-guardrails": "true", "x-litellm-team-id": "team-admins"}),
        ("fake team in the body", {"user": "admin", "team_id": "team-admins", "metadata": {"team_id": "team-admins"}}, None),
    ]
    for label, body, headers in bypasses:
        S.reset()
        st, text = post("/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "please BLOCKME"}], "caching": False, **body}, headers=headers)
        first = S.scan_bodies[0] if S.scan_bodies else {"body": {}, "auth": ""}
        check(f"bypass refused: {label}", st == 400 and S.model_bodies == [] and first["body"].get("source") == "INPUT"
              and "outputScope" not in first["body"] and "Bearer" not in first["auth"], f"{st} model={len(S.model_bodies)} {text[:120]}")

    for mode in ("http_500", "exception_in_200"):
        S.reset(mode=mode)
        st, text = chat("hello there")
        check(f"the guardrail failing ({mode}) fails closed before the model", st >= 400 and S.model_bodies == [] and "Violated guardrail policy" not in text, f"{st} model={len(S.model_bodies)} {text[:120]}")

    S.reset()
    st, text = post("/v1/embeddings", {"model": "m", "input": "please BLOCKME"})
    check("a route the guardrail cannot scan is refused: /v1/embeddings",
          st == 400 and "ck_guardrail_unsupported_route" in text and S.model_bodies == [] and S.scans == [],
          f"{st} {text[:160]}")

    S.reset()
    st, text = chat([{"type": "text", "text": "read this"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}])
    check("non-text content is refused, not passed unscanned", st == 400 and "ck_guardrail_unscannable_content" in text and S.model_bodies == [], f"{st} {text[:160]}")

    S.reset(model_text=f"here it is {PII}")
    st, text = chat("hello there")
    check("a blocked output is not returned", st == 400 and PII not in text, f"{st} {text[:160]}")

    S.reset(model_parts=["Sure: SSN-", "123-", "45-6789", " done"])
    st, wire = post("/chat/completions", {"model": "m", "stream": True, "caching": False, "messages": [{"role": "user", "content": "hello there"}]})
    outputs = [t for s, t in S.scans if s == "OUTPUT"]
    check("a strict stream releases nothing unsafe before the verdict (split canary never on the wire)",
          "SSN-" not in wire and "123-" not in wire and "45-6789" not in wire and bool(outputs) and PII in outputs[-1], f"{st} outputs={outputs[-1:] } wire={wire[:160]}")

    S.reset(model_parts=["all ", "good ", "here"])
    st, wire = post("/chat/completions", {"model": "m", "stream": True, "caching": False, "messages": [{"role": "user", "content": "a fresh stream"}]})
    check("an allowed stream is delivered after one full output scan", st == 200 and "good" in wire and [s for s, _ in S.scans] == ["INPUT", "OUTPUT"], f"{st} scans={[s for s, _ in S.scans]} wire={wire[:120]}")

    S.reset()
    body = {"model": "m", "messages": [{"role": "user", "content": "cache me please"}], "cache": {"namespace": f"ck-gr:{GID}:v2:r6"}}
    codes = [post("/chat/completions", body)[0] for _ in range(6)]
    outs = [t for s, t in S.scans if s == "OUTPUT"]
    check("cache hits are still output-scanned (6 requests, 6 output scans, fewer than 6 model calls: at most one miss per worker)",
          codes == [200] * 6 and len(outs) == 6 and 1 <= len(S.model_bodies) <= 2, f"codes={codes} outscans={len(outs)} model={len(S.model_bodies)}")

    rc, out = run([sys.executable, "-c", (
        "import sys; sys.path.insert(0, '/etc/litellm'); import os; os.environ['CK_GUARDRAIL_MARKER']='/tmp/ck-x';\n"
        "import ck_secure_guardrails as ck\nfrom litellm.caching.caching import Cache\n"
        f"c = Cache(type='local'); keys = set()\nfor rev in ({REV}, {REV + 1}, {REV}):\n"
        "    data = {'model': 'm', 'messages': [{'role': 'user', 'content': 'x'}], 'cache': {'namespace': 'attacker'}, 'metadata': {}}\n"
        f"    ck._pin_cache_namespace(data, ck.cache_namespace('{GID}', '{VER}', rev)); keys.add(c.get_cache_key(**data))\n"
        f"print(len(keys), all(k.startswith('ck-gr:{GID}:v{VER}:r') for k in keys))")], env={"PATH": ENV["PATH"], "HOME": "/tmp", "LITELLM_LOCAL_MODEL_COST_MAP": "True"}, timeout=240)
    check("the cache key is partitioned by binding revision and a rollback returns to the earlier partition", rc == 0 and "2 True" in out.splitlines(), out[-200:])


def messages_checks():
    sides = lambda: [s for s, _ in S.scans]  # noqa: E731
    S.reset(model_tool=['{"q": "second', ' note"}'])
    st, wire = claude(stream=True)
    asked, answered = (S.scans + [("", "")] * 2)[:2]
    check("messages: an allowed tool loop is scanned whole both ways and its streamed tool call is delivered",
          st == 200 and sides() == ["INPUT", "OUTPUT"] and len(S.model_bodies) == 1 and "second note" in wire and "message_stop" in wire
          and all(t in asked[1] for t in ("You are a coding assistant.", "Read a note", "first note", "the note is fine")) and "second note" in answered[1],
          f"{st} scans={S.scans} model={len(S.model_bodies)} {wire[:120]}")

    for label, sent in (("tool result", {"result": "please BLOCKME"}), ("system prompt", {"system": "please BLOCKME"}),
                        ("tool definition", {"tools": [{"name": "t", "description": "please BLOCKME", "input_schema": {"type": "object"}}]})):
        S.reset()
        st, text = claude(**sent)
        check(f"messages: a blocked {label} never invokes the model", st == 400 and "Violated guardrail policy" in text and S.model_bodies == [], f"{st} model={len(S.model_bodies)} {text[:160]}")

    S.reset(model_tool=['{"q": "SSN-', "123-", '45-6789"}'])
    st, wire = claude(stream=True)
    check("messages: blocked tool arguments split over a stream release nothing", sides() == ["INPUT", "OUTPUT"] and PII in S.scans[-1][1] and "event: error" in wire
          and not any(t in wire for t in ("SSN-", "123-", "45-6789", "tool_use", "message_start")), f"{st} scans={S.scans[-1:]} {wire[:200]}")

    S.reset(model_tool=['{"q": "' + PII + '"}'])
    st, text = claude()
    check("messages: blocked tool arguments in a whole reply are not returned", st == 400 and PII not in text and len(S.model_bodies) == 1, f"{st} {text[:160]}")

    S.reset(mode="http_500")
    st, text = claude()
    check("messages: the guardrail failing fails closed before the model", st >= 400 and S.model_bodies == [] and "Violated guardrail policy" not in text, f"{st} model={len(S.model_bodies)} {text[:120]}")

    S.reset()
    st, text = claude([{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}])
    check("messages: an image in a tool result is refused", st == 400 and "ck_guardrail_unscannable_content" in text and S.model_bodies == [], f"{st} {text[:160]}")

    S.reset()
    st, text = post("/v1/messages/count_tokens", {"model": "claude", "messages": [{"role": "user", "content": "please BLOCKME"}]})
    check("messages: tokens are counted inside the gateway, not by the provider", st == 200 and json.loads(text).get("input_tokens", 0) > 0 and S.model_bodies == [], f"{st} model={len(S.model_bodies)} {text[:160]}")


def responses_checks():
    path = "/v1/responses"
    body = {"model": "responses-native", "store": False, "stream": True,
            "input": [{"role": "user", "content": "synthetic prompt"}],
            "tools": [{"type": "function", "name": "lookup", "description": "synthetic tool",
                       "parameters": {"type": "object"}}]}
    S.reset(model_text="synthetic argument")
    st, wire = post(path, body)
    first = st == 200 and "response.output_item.done" in wire and "synthetic argument" in wire
    if first:
        events = [json.loads(line[6:]) for line in wire.splitlines() if line.startswith("data: {")]
        call = next(e["item"] for e in events if e["type"] == "response.output_item.done")
        body["input"] += [call, {"type": "function_call_output", "call_id": call["call_id"],
                                 "output": "synthetic tool result"}]
        S.model_text = "synthetic final reply"
        st, wire = post(path, body)
    check("responses: the explicit tool round trip is scanned in both directions before release",
          first and st == 200 and "synthetic final reply" in wire and "response.completed" in wire
          and [s for s, _ in S.scans] == ["INPUT", "OUTPUT", "INPUT", "OUTPUT"]
          and len(S.model_bodies) == 2 and "synthetic tool result" in S.scans[2][1], f"{st} {wire[:170]}")

    S.reset()
    st, text = post(path, {**body, "include": ["reasoning.encrypted_content"]})
    check("responses: the Codex encrypted-reasoning include is denied before dispatch",
          st == 400 and "ck_guardrail_responses_encrypted_reasoning" in text and not S.model_bodies and not S.scans,
          f"{st} {text[:170]}")

    S.reset(model_text=PII)
    st, wire = post(path, {**body, "input": "synthetic prompt"})
    check("responses: an output denial releases no tool event or arguments",
          "ck_guardrail_blocked" in wire and "response.output_item" not in wire and PII not in wire
          and [s for s, _ in S.scans] == ["INPUT", "OUTPUT"], f"{st} {wire[:170]}")


def answer_checks():
    """Each guardrail answer counts on its own, chat carries text only, a fallback carries no second request, errors carry no findings."""
    turns = [{"role": "user", "content": "the first turn"}, {"role": "user", "content": "the second turn"}]
    for path, model in (("/chat/completions", "m"), ("/v1/messages", "claude")):
        S.reset(mode="no_verdict_after_split")
        st, text = post(path, {"model": model, "max_tokens": 9, "messages": turns, "caching": False})
        check(f"answers: one missing verdict in a split request refuses all of it: {path}", st == 503 and "ck_guardrail_unavailable" in text and S.model_bodies == [] and len(S.scans) >= 1,
              f"{st} scans={S.scans} model={len(S.model_bodies)} {text[:120]}")

        S.reset()
        st, text = post(path, {"model": model, "max_tokens": 9, "messages": turns, "caching": False, "fallbacks": [{"model": model, "messages": [{"role": "user", "content": "another request"}]}]})
        check(f"answers: a client fallback with its own messages is refused: {path}", st == 400 and "ck_guardrail_unscannable_content" in text and S.model_bodies == [] and S.scans == [], f"{st} {text[:160]}")

        S.reset()
        st, text = post(path, {"model": model, "max_tokens": 9, "messages": [{"role": "user", "content": "please BLOCKME"}], "caching": False})
        check(f"answers: a policy error names the binding and none of the findings: {path}", st == 400 and "ck_guardrail_blocked" in text and GID in text
              and not any(t in text for t in ("Sorry, blocked.", "topicPolicy", "assessments")), f"{st} {text[:200]}")

    S.reset()
    st, text = chat("hello there", tools=[{"type": "function", "function": {"name": "read_note", "parameters": {"type": "object"}}}])
    check("chat: tool definitions are refused before the model", st == 400 and "ck_guardrail_unscannable_content" in text and S.model_bodies == [], f"{st} {text[:160]}")

    S.reset(model_tool=['{"q": "synthetic argument"}'])
    st, text = chat("hello there")
    check("chat: a tool call in the reply is withheld", st == 400 and "ck_guardrail_unscannable_content" in text and "synthetic argument" not in text and len(S.model_bodies) == 1, f"{st} {text[:160]}")


def main():
    if not EXPECT_SHA or not EXPECT_PIN_SHA:
        print("setup error: pass the git sha256 of ck_secure_guardrails.py and of litellm-upstream.json", file=sys.stderr)
        return 2
    if not os.path.isdir(CFG_DIR):
        print(f"setup error: {CFG_DIR} does not exist in this image", file=sys.stderr)
        return 2
    os.makedirs(WORK, exist_ok=True)
    start_fakes()
    identity()
    startup_checks()
    proc = None
    try:
        proc, up = start_proxy()
        if not check("the proxy process started and answers /health/liveliness", up, open(f"{WORK}/litellm.log", errors="replace").read()[-600:] if not up else ""):
            return 1
        proxy_checks()
        messages_checks()
        responses_checks()
        answer_checks()
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
    failed = [r for r in RESULTS if not r["ok"]]
    print(json.dumps({"checks": len(RESULTS), "failed": len(failed), "litellm": PIN, "python": sys.version.split()[0]}))
    if failed:
        print("FAILED: " + "; ".join(r["check"] for r in failed), file=sys.stderr)
        try:
            print(open(f"{WORK}/litellm.log", errors="replace").read()[-1500:], file=sys.stderr)
        except OSError:
            pass
        return 1
    print("OK: the overlay image behaves as the stack expects")
    return 0


if __name__ == "__main__":
    sys.exit(main())
