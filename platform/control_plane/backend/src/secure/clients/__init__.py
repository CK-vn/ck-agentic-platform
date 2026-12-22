"""Shared plumbing for the LiteLLM and Langfuse server clients.

Every call is bounded (timeout, response size, page count, page size), goes only to the
endpoint named by the binding, follows no redirect, and fails into a reason *code*:
`timeout`, `http_403`, `rate_limited`, `upstream_5xx`, `bad_response`, `response_too_large`,
`secret_unavailable`. No vendor body, URL, header or secret ever reaches a result.

The transport and the secret resolver are injected. Production uses `default_transport`
(core.safe_fetch.fetch_internal: pinned IP, no redirect, capped body) and
`AwsSecretResolver`; tests pass scripted fakes, so nothing here needs network or AWS.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlencode

from ..contracts import CapabilityState

HARD_MAX_PAGE_SIZE = 100
HARD_MAX_PAGES = 20
_CODE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,79}$")


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)
    truncated: bool = False


class TransportError(Exception):
    """Connection-level failure. `code` is one of timeout / connect_failed / tls_error."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class VendorFailure(Exception):
    """A failed vendor read. `code` is a sanitised reason code, never upstream text."""

    def __init__(self, code: str, status: Optional[int] = None):
        super().__init__(code)
        self.code = code if _CODE.match(code) else "transport_error"
        self.status = status


@dataclass(frozen=True)
class ClientConfig:
    timeout_s: float = 5.0
    max_bytes: int = 4 * 1024 * 1024
    max_pages: int = 5
    page_size: int = 100
    # Langfuse ingestion is eventually consistent. Left unset until measured by the canary;
    # never invented here.
    expected_delay_s: Optional[int] = None

    @property
    def pages(self) -> int:
        return max(1, min(self.max_pages, HARD_MAX_PAGES))

    @property
    def size(self) -> int:
        return max(1, min(self.page_size, HARD_MAX_PAGE_SIZE))


Transport = Callable[..., HttpResponse]
SecretResolver = Callable[[str], str]


def default_transport(method: str, url: str, *, headers: Mapping[str, str], timeout: float, max_bytes: int) -> HttpResponse:
    from core import safe_fetch  # lazy: keeps this package importable without the full backend

    try:
        resp = safe_fetch.fetch_internal(url, method=method, headers=dict(headers), timeout=timeout, max_bytes=max_bytes)
    except safe_fetch.SafeFetchError as exc:
        reason = getattr(exc, "reason", "")
        if reason == "fetch_timeout":
            raise TransportError("timeout") from None
        if reason == "tls_error":
            raise TransportError("tls_error") from None
        raise TransportError("connect_failed") from None
    return HttpResponse(status=resp.status, body=resp.body, headers=resp.headers, truncated=resp.truncated)


class AwsSecretResolver:
    """Resolve a Secrets Manager ARN to its SecretString using the ARN's own region."""

    def __init__(self, client_factory: Optional[Callable[[str], Any]] = None):
        self._factory = client_factory

    def __call__(self, arn: str) -> str:
        region = arn.split(":")[3]
        if self._factory:
            client = self._factory(region)
        else:
            from core import aws_clients

            client = aws_clients.client("secretsmanager", region)
        return client.get_secret_value(SecretId=arn)["SecretString"]


def status_code(status: int) -> Optional[str]:
    if 200 <= status < 300:
        return None
    if status == 429:
        return "rate_limited"
    if status >= 500:
        return "upstream_5xx"
    return f"http_{status}"


def get_json(transport: Transport, url: str, headers: Mapping[str, str], cfg: ClientConfig) -> Any:
    """GET and parse JSON. Raises VendorFailure(code) for anything but a complete 2xx JSON body."""
    try:
        resp = transport("GET", url, headers={"Accept": "application/json", **headers}, timeout=cfg.timeout_s, max_bytes=cfg.max_bytes)
    except TransportError as exc:
        raise VendorFailure(exc.code) from None
    code = status_code(resp.status)
    if code:
        raise VendorFailure(code, resp.status)
    if resp.truncated:
        raise VendorFailure("response_too_large", resp.status)
    try:
        return json.loads(resp.body)
    except (ValueError, UnicodeDecodeError):
        raise VendorFailure("bad_response", resp.status) from None


def load_secret(resolver: SecretResolver, arn: str) -> Any:
    """Secret as parsed JSON when it is JSON, else the raw string. Any failure is one code."""
    try:
        raw = resolver(arn)
    except Exception:  # noqa: BLE001 - the message may contain the ARN or the value
        raise VendorFailure("secret_unavailable") from None
    if not isinstance(raw, str) or not raw.strip():
        raise VendorFailure("secret_malformed")
    try:
        return json.loads(raw)
    except ValueError:
        return raw.strip()


def capability_state_for(status: int) -> tuple[CapabilityState, Optional[str]]:
    if 200 <= status < 300:
        return CapabilityState.AVAILABLE, None
    if status in (401, 403):
        return CapabilityState.PERMISSION_DENIED, f"http_{status}"
    if status in (404, 405, 501):
        return CapabilityState.UNSUPPORTED, f"http_{status}"
    return CapabilityState.UNAVAILABLE, status_code(status)


def query(**params: Any) -> str:
    return urlencode({k: v for k, v in params.items() if v is not None})


def iso_z(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
