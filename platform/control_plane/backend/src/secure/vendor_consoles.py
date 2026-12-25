"""The vendor admin consoles this platform deployed, and whether each one lets an admin in.

A console sits behind an edge gate that checks a token signed by this backend. A gate deployed
before the console got its own key refuses that token and redirects to the platform's home page.
The browser cannot see that: it is a cross-origin redirect in another tab. So the backend asks the
gate itself, once, with a token that lives one minute, and reports what it answered.

`ready` means the gate accepts this backend's tokens. It does not mean that the vendor's login works,
or that a gateway can serve model requests.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Tuple
from urllib.parse import quote, urljoin, urlsplit

from core import edge_signing, safe_fetch
from core.safe_url import safe_https_url

logger = logging.getLogger(__name__)

PROBE_TTL_SECONDS = 60
PROBE_TIMEOUT_S = 5.0
#: Both templates put their console behind CloudFront. The URL is a build output, so an admin token
#: is not sent anywhere else.
PROBE_HOST_SUFFIX = ".cloudfront.net"

READY, GATE_OUTDATED, UNREACHABLE, NOT_CONFIGURED = "ready", "gate_outdated", "unreachable", "not_configured"


class Console(NamedTuple):
    kind: str
    audience: str
    output: str
    path: str


#: By template. LiteLLM needs the trailing slash: without it /ui redirects through http.
CONSOLES: Dict[str, Console] = {
    "llm-gateway": Console("litellm", edge_signing.LITELLM, "gateway_endpoint", "/ui/"),
    "foundation-stack": Console("langfuse", edge_signing.LANGFUSE, "langfuse_host", ""),
}
_GONE = {"destroyed", "destroying"}

Mint = Callable[[str, int], str]
Fetch = Callable[[str], Tuple[int, List[Tuple[str, str]]]]


def _fetch(url: str) -> Tuple[int, List[Tuple[str, str]]]:
    return safe_fetch.first_response(url, timeout=PROBE_TIMEOUT_S)


def check_gate(url: str, audience: str, mint: Mint, fetch: Fetch = _fetch) -> Tuple[str, str]:
    """(state, reason) of the gate in front of `url`. The token is never logged or returned."""
    if not edge_signing.signing_key(audience):
        return NOT_CONFIGURED, "signing_key_missing"
    host = urlsplit(url).hostname or ""
    if not host.endswith(PROBE_HOST_SUFFIX):
        return UNREACHABLE, "url_not_allowed"
    probe = f"{url if urlsplit(url).path else url + '/'}?ava_token={quote(mint(audience, PROBE_TTL_SECONDS))}"
    try:
        status, headers = fetch(probe)
    except safe_fetch.SafeFetchError as exc:
        return UNREACHABLE, exc.reason
    if status >= 500:
        return UNREACHABLE, "server_error"
    first = dict(reversed(headers))
    if "x-ava-auth-fail" in first:
        return GATE_OUTDATED, "other_key" if first["x-ava-auth-fail"] == "bootstrap_bad_sig" else "token_refused"
    target = urlsplit(urljoin(probe, first.get("location", "")))
    session = any(k == "set-cookie" and v.startswith("ava_session=") and not v.startswith("ava_session=;") for k, v in headers)
    if target.hostname != host:  # the gate sent us away, whatever it calls the reason
        return GATE_OUTDATED, "token_refused"
    if status == 302 and "location" in first and target.scheme == "https" and session:
        return READY, ""
    return GATE_OUTDATED, "no_gate"


def list_consoles(records: List[Mapping[str, Any]], mint: Mint, fetch: Fetch = _fetch) -> List[Dict[str, Any]]:
    """One entry per deployment that has a console address, whatever its number: none is preferred
    and none is left out."""
    items: List[Dict[str, Any]] = []
    for rec in records:
        console = CONSOLES.get(str(rec.get("template_id")))
        raw = (rec.get("outputs") or {}).get(console.output) if console else None
        if not console or not raw or rec.get("sk", "META") != "META" or str(rec.get("status")) in _GONE:
            continue
        base = safe_https_url(raw)
        items.append({
            "deployment_id": str(rec.get("deployment_id") or ""), "deployment_name": str(rec.get("deployment_name") or ""),
            "region": str(rec.get("aws_region") or ""), "kind": console.kind, "audience": console.audience,
            "url": base.rstrip("/") + console.path if base else "",
        })
    items.sort(key=lambda i: (i["kind"], i["deployment_name"], i["deployment_id"]))

    def state(item: Dict[str, Any]) -> Tuple[str, str]:
        if not item["url"]:
            return UNREACHABLE, "url_not_allowed"
        try:
            return check_gate(item["url"], item["audience"], mint, fetch)
        except Exception as exc:  # noqa: BLE001 - one console must not hide the others; the text could hold the token
            logger.error("console check failed for %s: %s", item["deployment_id"], type(exc).__name__)
            return UNREACHABLE, "check_failed"

    with ThreadPoolExecutor(max_workers=4) as pool:
        for item, (st, reason) in zip(items, pool.map(state, items)):
            item["state"], item["reason"] = st, reason
    return items
