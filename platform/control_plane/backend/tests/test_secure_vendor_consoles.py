"""Which vendor consoles an admin can open. The gates are the real template code under Node where
it is present, and recorded answers otherwise. No network: `fetch` is always injected."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.routes import fsi_sso
from core import safe_fetch
from core.config import settings
from core.rbac import Role
from secure import access, vendor_consoles as vc
from test_secure_vendor_edge import SIGNING, _cf_event, _cf_harness, _lf_harness, _lf_request, _run, needs_node

LITELLM_URL, LANGFUSE_URL = "https://gwone.cloudfront.net/ui/", "https://lfone.cloudfront.net"
PLATFORM = "https://platform.example/"


def record(did, template="llm-gateway", status="deployed", **outputs):
    outputs = outputs or ({"gateway_endpoint": f"https://{did}.cloudfront.net"} if template == "llm-gateway"
                          else {"langfuse_host": f"https://{did}.cloudfront.net"})
    return {"deployment_id": did, "deployment_name": f"name-{did}", "aws_region": "us-east-1", "sk": "META",
            "template_id": template, "status": status, "outputs": outputs}


@pytest.fixture
def keys(monkeypatch):
    monkeypatch.setattr(settings, "FSI_APP_SIGNING_SECRET", "key-of-the-apps")
    monkeypatch.setattr(settings, "LANGFUSE_EDGE_SIGNING_SECRET", SIGNING)
    monkeypatch.setattr(settings, "LITELLM_EDGE_SIGNING_SECRET", SIGNING + "-litellm")


def accepted(url):
    return 302, [("location", "/"), ("set-cookie", "ava_session=t; Path=/"), ("set-cookie", "__Secure-next-auth.session-token=; Path=/")]


def refused(reason):
    return lambda url: (302, [("location", PLATFORM), ("x-ava-auth-fail", reason)])


def fail(reason):
    def fetch(url):
        raise safe_fetch.SafeFetchError(reason, "host=secret-detail")
    return fetch


@pytest.mark.parametrize("answer,state,reason", [
    (accepted, "ready", ""),
    (refused("bootstrap_bad_sig"), "gate_outdated", "other_key"),       # the gates that run today
    (refused("bootstrap_wrong_audience"), "gate_outdated", "token_refused"),
    (lambda url: (302, [("location", PLATFORM), ("set-cookie", "ava_session=t")]), "gate_outdated", "token_refused"),
    (lambda url: (200, []), "gate_outdated", "no_gate"),
    (lambda url: (302, [("location", "/login")]), "gate_outdated", "no_gate"),
    (lambda url: (302, [("location", "/"), ("set-cookie", "ava_session=; Max-Age=0")]), "gate_outdated", "no_gate"),
    (lambda url: (503, []), "unreachable", "server_error"),
    (fail("fetch_timeout"), "unreachable", "fetch_timeout"),
    (fail("unresolvable_host"), "unreachable", "unresolvable_host"),
])
def test_only_a_gate_that_took_the_token_is_ready(keys, answer, state, reason):
    assert vc.check_gate(LANGFUSE_URL, "langfuse-admin", lambda a, ttl: "tok", answer) == (state, reason)


@pytest.mark.parametrize("url", ["https://evil.example/ui/", "https://cloudfront.net.evil.example/", "https://10.0.0.5/",
                                 "https://xcloudfront.net/"])
def test_an_admin_token_goes_to_no_other_host(keys, url):
    def never(*_a):
        raise AssertionError("a token was made or sent")
    assert vc.check_gate(url, "langfuse-admin", never, never) == ("unreachable", "url_not_allowed")


def test_no_token_is_made_without_a_key_of_its_own(keys, monkeypatch):
    monkeypatch.setattr(settings, "LANGFUSE_EDGE_SIGNING_SECRET", "key-of-the-apps")
    def never(*_a):
        raise AssertionError("a token was made or sent")
    assert vc.check_gate(LANGFUSE_URL, "langfuse-admin", never, never) == ("not_configured", "signing_key_missing")


# ------------------------------------------------------------- against the real gate code


def _real_gate(kind, tmp_path, monkeypatch, gate_key):
    import test_secure_vendor_edge as edge
    monkeypatch.setattr(edge, "SIGNING", gate_key)

    def fetch(url):
        path, token = url.split(".cloudfront.net", 1)[1].split("?ava_token=")
        if kind == "litellm":
            out = _run(_cf_harness(_cf_event(path, qs={"ava_token": token})), tmp_path, "cf.mjs")
            headers = [(k, v["value"]) for k, v in out["headers"].items()]
            headers += [("set-cookie", f"{k}={v['value']}; {v['attributes']}") for k, v in out.get("cookies", {}).items()]
            return out["statusCode"], headers
        out = _run(_lf_harness(_lf_request(path, qs="ava_token=" + token)), tmp_path, "lf.js")
        return int(out["status"]), [(k, h["value"]) for k, hs in out["headers"].items() for h in hs]
    return fetch


@needs_node
@pytest.mark.parametrize("kind,url,audience,own", [
    ("litellm", LITELLM_URL, "litellm-admin", SIGNING + "-litellm"), ("langfuse", LANGFUSE_URL, "langfuse-admin", SIGNING)])
def test_the_deployed_gate_decides(keys, tmp_path, monkeypatch, kind, url, audience, own):
    mint = lambda a, ttl: fsi_sso._mint_handoff_token("s", "e@example.com", a, ttl)[0]  # noqa: E731
    assert vc.check_gate(url, audience, mint, _real_gate(kind, tmp_path, monkeypatch, own)) == ("ready", "")
    old = _real_gate(kind, tmp_path, monkeypatch, "key-of-the-apps")
    assert vc.check_gate(url, audience, mint, old) == ("gate_outdated", "other_key")


# --------------------------------------------------------------------------- the list


def test_every_deployment_is_listed_and_one_failure_hides_none(keys, caplog):
    def fetch(url):
        if "gwtwo" in url:
            raise RuntimeError(f"boom {url}")
        return accepted(url)
    rows = [record("gwtwo"), record("gwone"), record("lfone", "foundation-stack"), record("gone", status="destroyed"),
            record("noout", x="y"), record("gwbad", gateway_endpoint="javascript:alert(1)"), {"template_id": "other", "outputs": {"gateway_endpoint": "https://o"}}]
    with caplog.at_level(logging.DEBUG):
        items = vc.list_consoles(rows, lambda a, ttl: "THE-TOKEN", fetch)
    assert [(i["deployment_id"], i["state"]) for i in items] == [
        ("lfone", "ready"), ("gwbad", "unreachable"), ("gwone", "ready"), ("gwtwo", "unreachable")]
    by_id = {i["deployment_id"]: i for i in items}
    assert by_id["gwone"]["url"] == LITELLM_URL and by_id["gwone"]["audience"] == "litellm-admin"
    assert by_id["lfone"]["url"] == LANGFUSE_URL and by_id["gwbad"]["url"] == ""
    assert "THE-TOKEN" not in json.dumps(items) + caplog.text


@pytest.fixture
def http(monkeypatch, keys):
    app = FastAPI()
    app.include_router(fsi_sso.router)
    role = {"is": Role.ADMIN}
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(access, "_extract_role", lambda r: role["is"])
    monkeypatch.setattr(access, "_decode_jwt", lambda t: {"sub": "u-1", "email": "a@example.com"})
    client = TestClient(app, headers={"Authorization": "Bearer x"})
    client.role = role
    return client


@pytest.mark.parametrize("role", [Role.VIEWER, Role.OPERATOR])
def test_only_an_admin_can_list_or_probe(http, monkeypatch, role):
    http.role["is"] = role
    monkeypatch.setattr(fsi_sso, "_deployment_records", lambda: pytest.fail("the records were read"))
    assert http.get("/fsi/vendor-consoles").status_code == 403


def test_the_route_probes_with_a_one_minute_token_and_returns_none(http, monkeypatch):
    import base64

    sent = []
    monkeypatch.setattr(fsi_sso, "_deployment_records", lambda: [record("gwone"), record("gwtwo")])
    monkeypatch.setattr(safe_fetch, "first_response", lambda url, timeout: sent.append(url) or accepted(url))
    body = http.get("/fsi/vendor-consoles")
    assert body.status_code == 200 and [i["state"] for i in body.json()["items"]] == ["ready", "ready"]
    for url in sent:
        token = url.split("ava_token=")[1]
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        assert claims["exp"] - claims["iat"] == 60 and claims["aud"] == "litellm-admin"
        assert token not in body.text and "ava_token" not in body.text


def test_an_unreadable_table_is_an_error_not_an_empty_list(http, monkeypatch):
    def boom():
        raise RuntimeError("arn:aws:dynamodb:us-east-1:123456789012:table/x")
    monkeypatch.setattr(fsi_sso, "_deployment_records", boom)
    r = http.get("/fsi/vendor-consoles")
    assert r.status_code == 503 and r.json()["detail"]["code"] == "deployments_unavailable" and "arn:" not in r.text


# ---------------------------------------------------------------- the one-answer fetch


def test_first_response_refuses_private_addresses_and_plain_http(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 443))])
    with pytest.raises(safe_fetch.SafeFetchError):
        safe_fetch.first_response("https://gwone.cloudfront.net/ui/")
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 80))])
    with pytest.raises(safe_fetch.SafeFetchError) as exc:
        safe_fetch.first_response("http://gwone.cloudfront.net/")
    assert exc.value.reason == "blocked_scheme"


def test_first_response_returns_the_redirect_and_every_cookie(monkeypatch):
    """Over a local socket: the redirect is not followed and repeated cookies are kept."""
    import http.server
    import threading

    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/next")
            self.send_header("Set-Cookie", "ava_session=a")
            self.send_header("Set-Cookie", "other=b")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        target = safe_fetch._Target("https", "gwone.cloudfront.net", server.server_port, "/ui/?ava_token=t", ("127.0.0.1",), "")
        monkeypatch.setattr(safe_fetch, "validate_url", lambda url: target)
        monkeypatch.setattr(safe_fetch, "_PinnedHTTPSConnection", safe_fetch._PinnedHTTPConnection)  # no TLS locally
        status, headers = safe_fetch.first_response("https://gwone.cloudfront.net/ui/?ava_token=t")
    finally:
        server.shutdown()
        server.server_close()
    assert status == 302 and hits == ["/ui/?ava_token=t"]
    assert [v for k, v in headers if k == "set-cookie"] == ["ava_session=a", "other=b"]
