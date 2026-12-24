"""T02 / SEC-01: vendor admin edge code (LiteLLM CloudFront Function, Langfuse Lambda@Edge).

Runs the real template JS under Node with fake secrets. Skipped when `node` is absent
(the backend image has none); run it on a host with Node:

    cd platform/control_plane/backend && python3 -m pytest tests/test_secure_vendor_edge.py

Checks: a generic FSI token is refused, an admin-audience token passes, no master key or
shared admin credential is a template input, and no shared session cookie is minted.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve()
# Repo checkout: platform/control_plane/templates. Backend image: /app/templates.
ROOT = next(p / "templates" for p in (_HERE.parents[2], _HERE.parents[1]) if (p / "templates").is_dir())
LITELLM = ROOT / "llm-gateway/iac/terraform/modules/litellm"
LANGFUSE = ROOT / "foundation-stack/iac/terraform/modules/langfuse"
SIGNING = "edge-test-signing-secret"

node = shutil.which("node")
needs_node = pytest.mark.skipif(not node, reason="node not installed")


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _token(aud: str | None, exp_in: int = 600, key: str = SIGNING) -> str:
    payload = {"sub": "s", "email": "e@example.com", "iat": int(time.time()), "exp": int(time.time()) + exp_in}
    if aud is not None:
        payload["aud"] = aud
    h = _b64u(json.dumps({"alg": "HS256", "typ": "AVA"}).encode())
    p = _b64u(json.dumps(payload).encode())
    sig = _b64u(hmac.new(key.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def _render(path: Path, **vars_: str) -> str:
    text = path.read_text()
    for k, v in vars_.items():
        text = text.replace("${" + k + "}", v).replace("${jsonencode(" + k + ")}", json.dumps(v))
    left = re.findall(r"\$\{(?:jsonencode\()?[a-z_]+\)?\}", text)
    assert not left, f"unexpected template inputs {left} in {path.name}"
    return text


def _run(script: str, tmp_path: Path, name: str) -> dict:
    f = tmp_path / name
    f.write_text(script)
    out = subprocess.run([node, str(f)], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


# --- static: the secrets are not template inputs any more ------------------------

def test_cf_auth_takes_no_master_key_input():
    tf = (LITELLM / "cf_functions.tf").read_text()
    block = tf[tf.index("cf_auth.js.tftpl"):tf.index("})", tf.index("cf_auth.js.tftpl"))]
    assert "master_key" not in block
    js = (LITELLM / "cf_auth.js.tftpl").read_text()
    assert "litellm_master_key" not in js and "user_role" not in js and "LITELLM_MASTER_KEY" not in js


def test_langfuse_edge_takes_no_shared_admin_credentials():
    for tf_name, js_name in (("lambda_edge.tf", "lambda_auto_login.js"), ("cloudfront.tf", "lambda_origin_response.js")):
        tf = (LANGFUSE / tf_name).read_text()
        assert "langfuse_init_user_password" not in tf, tf_name
        js = (LANGFUSE / js_name).read_text()
        assert not re.search(r"\$\{[^}]*langfuse_(password|email)", js), js_name
        assert "/api/auth/callback/credentials" not in js, f"{js_name} still signs in as the shared admin"


# --- LiteLLM CloudFront Function ---------------------------------------------

def _cf_harness(event: dict) -> str:
    code = _render(LITELLM / "cf_auth.js.tftpl", signing_secret=SIGNING, login_url="https://ava.example/login")
    return code + f"\nconsole.log(JSON.stringify(handler({json.dumps(event)})));\n"


def _cf_event(uri: str, qs: dict | None = None, cookies: dict | None = None) -> dict:
    return {
        "request": {
            "uri": uri,
            "querystring": {k: {"value": v} for k, v in (qs or {}).items()},
            "cookies": {k: {"value": v} for k, v in (cookies or {}).items()},
            "headers": {},
        }
    }


@needs_node
@pytest.mark.parametrize("aud", [None, "fsi-app", "langfuse-admin"])
def test_litellm_edge_refuses_a_non_litellm_admin_token(tmp_path, aud):
    for event in (_cf_event("/ui/", qs={"ava_token": _token(aud)}), _cf_event("/ui/", cookies={"ava_session": _token(aud)})):
        out = _run(_cf_harness(event), tmp_path, "cf.mjs")
        assert out["statusCode"] == 302
        assert out["headers"]["location"]["value"] == "https://ava.example/login"
        assert "wrong_audience" in out["headers"]["x-ava-auth-fail"]["value"]
        assert "cookies" not in out


@needs_node
def test_litellm_edge_admin_token_opens_gate_without_a_shared_session(tmp_path):
    tok = _token("litellm-admin")
    out = _run(_cf_harness(_cf_event("/ui/", qs={"ava_token": tok, "x": "1"})), tmp_path, "cf.mjs")
    assert out["statusCode"] == 302 and out["headers"]["location"]["value"] == "/ui/?x=1"
    assert out["cookies"]["ava_session"]["value"] == tok
    # The old shared master-key cookie is actively expired, not minted.
    assert out["cookies"]["token"]["value"] == ""
    assert "Max-Age=0" in out["cookies"]["token"]["attributes"]

    passed = _run(_cf_harness(_cf_event("/ui/", cookies={"ava_session": tok})), tmp_path, "cf.mjs")
    assert passed["uri"] == "/ui/", "a valid admin session must reach LiteLLM's own login"


@needs_node
def test_litellm_edge_keeps_native_inference_key_paths_open(tmp_path):
    """Virtual-key inference is LiteLLM's own Bearer auth; the gate must not touch it."""
    out = _run(_cf_harness(_cf_event("/v1/chat/completions")), tmp_path, "cf.mjs")
    assert out["uri"] == "/v1/chat/completions"


# --- Langfuse Lambda@Edge --------------------------------------------------------

def _lf_harness(request: dict) -> str:
    code = _render(LANGFUSE / "lambda_auto_login.js", signing_secret=SIGNING, login_url="https://ava.example/login")
    return (
        "const https = require('https'); https.request = () => { throw new Error('edge made an HTTP call'); };\n"
        "const module_ = { exports: {} }; (function (module, exports) {\n" + code + "\n})(module_, module_.exports);\n"
        f"module_.exports.handler({{Records: [{{cf: {{request: {json.dumps(request)}}}}}]}})"
        ".then(r => console.log(JSON.stringify(r)));\n"
    )


def _lf_request(uri: str, qs: str = "", cookie: str | None = None) -> dict:
    headers = {"host": [{"key": "Host", "value": "lf.example"}]}
    if cookie:
        headers["cookie"] = [{"key": "Cookie", "value": cookie}]
    return {"uri": uri, "querystring": qs, "headers": headers}


@needs_node
@pytest.mark.parametrize("aud", [None, "fsi-app", "litellm-admin"])
def test_langfuse_edge_refuses_a_non_langfuse_admin_token(tmp_path, aud):
    for req in (_lf_request("/", qs="ava_token=" + _token(aud)), _lf_request("/", cookie="ava_session=" + _token(aud))):
        out = _run(_lf_harness(req), tmp_path, "lf.js")
        assert out["status"] == "302"
        assert "wrong_audience" in out["headers"]["x-ava-auth-fail"][0]["value"]


@needs_node
def test_langfuse_edge_admin_passes_to_langfuse_login_without_auto_login(tmp_path):
    tok = _token("langfuse-admin")
    boot = _run(_lf_harness(_lf_request("/project", qs="ava_token=" + tok)), tmp_path, "lf.js")
    cookies = [c["value"] for c in boot["headers"]["set-cookie"]]
    assert any(c.startswith("ava_session=" + tok) for c in cookies)
    assert any(c.startswith("__Secure-next-auth.session-token=;") and "Max-Age=0" in c for c in cookies)

    out = _run(_lf_harness(_lf_request("/project", cookie="ava_session=" + tok)), tmp_path, "lf.js")
    assert out["uri"] == "/project"
    # No NextAuth session injected: the request reaches Langfuse with only what the browser sent.
    assert out["headers"]["cookie"][0]["value"] == "ava_session=" + tok


# --- the key a template build holds -------------------------------------------------

@needs_node
def test_neither_console_opens_for_a_token_a_template_build_can_sign(tmp_path):
    """A build signs what it likes with the apps' key, the right audience included."""
    forged = {aud: _token(aud, key="key-of-the-apps") for aud in ("litellm-admin", "langfuse-admin")}
    out = _run(_cf_harness(_cf_event("/ui/", qs={"ava_token": forged["litellm-admin"]})), tmp_path, "cf.mjs")
    assert out["statusCode"] == 302 and out["headers"]["location"]["value"] == "https://ava.example/login" and "cookies" not in out
    out = _run(_lf_harness(_lf_request("/", cookie="ava_session=" + forged["langfuse-admin"])), tmp_path, "lf.js")
    assert out["status"] == "302" and out["headers"]["location"][0]["value"].startswith("https://ava.example/login")
