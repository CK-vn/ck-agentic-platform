"""OPT-IN live canary: one scoped-key request through a pilot gateway, linked to Langfuse.

Default: every test SKIPS. Nothing here runs in CI or in an offline suite. It runs only when
an operator sets CK_SECURE_CANARY=1 AND every target variable below, for a pilot gateway they
are authorized to test. It sends a few small Chat Completions with a SCOPED virtual key
(never the master key) and reads Langfuse with a project key. It creates, rotates and deletes
nothing; the scoped key is issued and revoked through the CK approval flow, outside this file.

    CK_SECURE_CANARY=1
    CK_CANARY_GATEWAY_URL        https origin of the pilot gateway
    CK_CANARY_SCOPED_KEY         the canary virtual key ($1 / 7d / 10 RPM / 20k TPM)
    CK_CANARY_MODEL              an allowed model (e.g. a Nova alias)
    CK_CANARY_DENIED_MODEL       a model the key is NOT allowed to call
    CK_CANARY_LANGFUSE_URL       https origin of Langfuse
    CK_CANARY_LANGFUSE_PUBLIC_KEY / CK_CANARY_LANGFUSE_SECRET_KEY   project API key
    CK_CANARY_TRACE_WAIT_S       optional, max seconds to wait for ingestion (default 180)

Verified contracts this relies on (LiteLLM v1.106.6 source): the proxy returns
`x-litellm-call-id` on every response, and the OTel logger sets the span attribute
`litellm.call_id` to that id. WHERE Langfuse surfaces that attribute on the observation is
not verified offline, so the link test searches the observation's metadata structurally and
reports the path it found. A failure here is evidence; it is never retried into a pass.

Evidence printed is sanitized: ids, counts, states and seconds. No key, prompt or response.
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("CK_SECURE_CANARY") != "1", reason="opt-in live canary: set CK_SECURE_CANARY=1 and the target variables",
)

_REQUIRED = ("CK_CANARY_GATEWAY_URL", "CK_CANARY_SCOPED_KEY", "CK_CANARY_MODEL", "CK_CANARY_DENIED_MODEL",
             "CK_CANARY_LANGFUSE_URL", "CK_CANARY_LANGFUSE_PUBLIC_KEY", "CK_CANARY_LANGFUSE_SECRET_KEY")
MARKER = "CKCANARYPII7731"  # must never appear in any exported trace


@pytest.fixture(scope="module")
def target() -> Dict[str, str]:
    missing = [k for k in _REQUIRED if not os.environ.get(k)]
    if missing:
        pytest.skip(f"canary target incomplete: {', '.join(missing)}")
    t = {k: os.environ[k].rstrip("/") for k in _REQUIRED}
    for k in ("CK_CANARY_GATEWAY_URL", "CK_CANARY_LANGFUSE_URL"):
        if not t[k].startswith("https://"):
            pytest.fail(f"{k} must be https")
    return t


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # a redirect would replay the bearer key
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method: str, url: str, headers: Dict[str, str], body: Optional[dict] = None, timeout: float = 60) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers=headers, data=json.dumps(body).encode() if body else None)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def _complete(t, *, model: Optional[str] = None, content: str = "Reply with the single word ok.", stream: bool = False):
    ck_request_id = f"ck-canary-{uuid.uuid4().hex}"
    body = {"model": model or t["CK_CANARY_MODEL"], "max_tokens": 16, "stream": stream,
            "messages": [{"role": "user", "content": content}],
            "metadata": {"spend_logs_metadata": {"ck_request_id": ck_request_id, "ck_is_test": True}}}
    status, headers, raw = _http("POST", f"{t['CK_CANARY_GATEWAY_URL']}/v1/chat/completions",
                                 {"Authorization": f"Bearer {t['CK_CANARY_SCOPED_KEY']}", "Content-Type": "application/json"}, body)
    return status, headers.get("x-litellm-call-id"), ck_request_id, raw


def _langfuse_observations(t, start: datetime) -> list:
    token = base64.b64encode(f"{t['CK_CANARY_LANGFUSE_PUBLIC_KEY']}:{t['CK_CANARY_LANGFUSE_SECRET_KEY']}".encode()).decode()
    q = f"type=GENERATION&fromStartTime={start.strftime('%Y-%m-%dT%H:%M:%S.000Z')}&limit=100&fields=core,basic,metadata"
    status, _, raw = _http("GET", f"{t['CK_CANARY_LANGFUSE_URL']}/api/public/v2/observations?{q}",
                           {"Authorization": f"Basic {token}", "Accept": "application/json"}, timeout=15)
    assert status == 200, f"langfuse observations read failed: http_{status}"
    return json.loads(raw).get("data") or []


def _find(value: Any, needle: str, path: str = "") -> Optional[str]:
    if isinstance(value, str):
        return path if needle in value else None
    if isinstance(value, dict):
        for k, v in value.items():
            hit = _find(v, needle, f"{path}.{k}")
            if hit:
                return hit
    if isinstance(value, list):
        for i, v in enumerate(value):
            hit = _find(v, needle, f"{path}[{i}]")
            if hit:
                return hit
    return None


def test_one_completion_returns_a_call_id(target):
    status, call_id, _, _ = _complete(target)
    assert status == 200 and call_id, f"http_{status} call_id_present={bool(call_id)}"
    print(json.dumps({"evidence": "completion", "status": status, "call_id": call_id}))


def test_a_denied_model_is_refused_by_the_key(target):
    status, _, _, _ = _complete(target, model=target["CK_CANARY_DENIED_MODEL"])
    assert status in (400, 401, 403), f"denied model answered http_{status}"
    print(json.dumps({"evidence": "denied_model", "status": status}))


def test_request_links_to_one_langfuse_generation_without_content(target):
    start = datetime.now(timezone.utc) - timedelta(seconds=5)
    status, call_id, _, _ = _complete(target, content=f"Reply ok. {MARKER}")
    assert status == 200 and call_id
    sent = time.monotonic()
    wait = int(os.environ.get("CK_CANARY_TRACE_WAIT_S", "180"))
    matches: list = []
    while time.monotonic() - sent < wait:
        obs = _langfuse_observations(target, start)
        matches = [(o, _find(o, call_id)) for o in obs if _find(o, call_id)]
        if matches:
            break
        time.sleep(10)
    lag = round(time.monotonic() - sent, 1)
    print(json.dumps({"evidence": "trace_link", "call_id": call_id, "matches": len(matches), "observed_lag_s": lag,
                      "path": matches[0][1] if matches else None}))
    assert len(matches) == 1, f"expected one generation for the call id, found {len(matches)} after {lag}s"
    assert MARKER not in json.dumps(matches[0][0]), "prompt content reached Langfuse"


def test_a_streamed_completion_is_still_one_generation(target):
    start = datetime.now(timezone.utc) - timedelta(seconds=5)
    status, call_id, _, raw = _complete(target, stream=True)
    assert status == 200 and call_id and raw.count(b"data:") > 1
    time.sleep(int(os.environ.get("CK_CANARY_TRACE_WAIT_S", "180")))
    n = sum(1 for o in _langfuse_observations(target, start) if _find(o, call_id))
    print(json.dumps({"evidence": "stream", "call_id": call_id, "generations": n}))
    assert n == 1
