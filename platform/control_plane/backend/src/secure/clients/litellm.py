"""Read-only LiteLLM admin client, pinned to v1.106.6.

Only supported admin HTTP APIs are used (no vendor admin session, no UI/tRPC routes, no
paid-tier feature). The master key is read through the injected resolver for the binding's
own secret, sent only to the binding's own endpoint, and never returned by any method.

Endpoint shapes follow the v1.106 documentation:
  GET /health/readiness              {"status","db"}  (unauthenticated, low detail)
  GET /health/readiness/details      {"status","db","litellm_version","success_callbacks":[...]}  (authenticated)
  GET /v1/models                     {"data":[{"id":...}]}
  GET /key/list, /guardrails/list    probed for availability only
  GET /spend/logs/v2                 {"data":[SpendLogs...],"total","page","page_size","total_pages"}
  GET /ck/protected-readiness        CK overlay only, authenticated live route marker

They are contract fixtures until the canary lane confirms them against the pinned image;
a 404 is reported as `unsupported` rather than falling back to another API.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..contracts import (
    Capability, CapabilityReport, CapabilityState, IntegrationBinding, SourceMeta, SourceResult,
    empty, live, partial, unavailable,
)
from ..telemetry import CK_IS_TEST, CK_REQUEST_ID, RowInvalid, UsageRecord, clean_id, flag, parse_ts, strict_cost, strict_int
from . import (
    ClientConfig, SecretResolver, Transport, VendorFailure, capability_state_for, default_transport,
    get_json, load_secret, query, utcnow, TransportError,
)

PINNED_VERSION = "1.106.6"
_PAGE = re.compile(r"^[1-9][0-9]{0,5}$")
_KEY_ID = re.compile(r"[0-9a-f]{64}")
_SESSION_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class LiteLLMClient:
    def __init__(
        self,
        binding: IntegrationBinding,
        *,
        resolve_secret: SecretResolver,
        transport: Optional[Transport] = None,
        config: Optional[ClientConfig] = None,
        clock: Callable[[], datetime] = utcnow,
    ):
        self._b = binding
        self._resolve = resolve_secret
        self._transport = transport or default_transport
        self._cfg = config or ClientConfig()
        self._clock = clock

    # ------------------------------------------------------------------ plumbing

    def _meta(self, **kw: Any) -> SourceMeta:
        return SourceMeta(
            system="litellm", gateway_id=self._b.gateway_id, region=self._b.region,
            fetched_at=self._clock(), complete=True, **kw,
        )

    def _url(self, path: str, **params: Any) -> str:
        q = query(**params)
        return f"{self._b.gateway_endpoint}{path}" + (f"?{q}" if q else "")

    def _headers(self) -> Dict[str, str]:
        secret = load_secret(self._resolve, self._b.master_secret_arn)
        key = secret.get("master_key") or secret.get("api_key") if isinstance(secret, dict) else secret
        if not isinstance(key, str) or not key:
            raise VendorFailure("secret_malformed")
        return {"Authorization": f"Bearer {key}"}

    def _get(self, path: str, **params: Any) -> Any:
        return get_json(self._transport, self._url(path, **params), self._headers(), self._cfg)

    def protected_readback(self, nonce: str) -> Any:
        return get_json(self._transport, self._url("/ck/protected-readiness", nonce=nonce),
                        {**self._headers(), "Cache-Control": "no-store"},
                        ClientConfig(timeout_s=min(self._cfg.timeout_s, 2.0), max_bytes=4096))

    # ------------------------------------------------------------------ models

    def list_models(self) -> SourceResult[Any]:
        try:
            body = self._get("/v1/models")
        except VendorFailure as exc:
            return unavailable(self._meta(), exc.code)
        rows = body.get("data") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return unavailable(self._meta(), "bad_response")
        ids = sorted({r["id"] for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"]})
        skipped = len(rows) - sum(1 for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"])
        meta = self._meta(last_success_at=self._clock())
        if skipped:
            return partial(ids, meta, f"skipped_rows:{skipped}")
        return live(ids, meta) if ids else empty(ids, meta)

    # ------------------------------------------------------------------ usage

    @staticmethod
    def _row(row: Any, *, session_scoped: bool = False) -> UsageRecord:
        if not isinstance(row, dict):
            raise RowInvalid("not_an_object")
        raw_id = row.get("request_id")
        rid = raw_id if session_scoped else clean_id(raw_id)
        if not isinstance(rid, str) or not rid:
            raise RowInvalid("no_request_id")
        if session_scoped:
            if not rid.isascii() or not rid.isprintable():
                raise RowInvalid("no_request_id")
            if not _SESSION_REQUEST_ID.fullmatch(rid):
                # Responses spend rows can carry a longer gateway envelope.
                # Use a stable reference without exporting the embedded routing data.
                rid = "gwreq-" + hashlib.sha256(rid.encode("ascii")).hexdigest()
        md = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
        # Named fields only. `metadata.additional_usage_values`, response bodies and any
        # other numeric field in the row are deliberately never read.
        model = row.get("model")
        return UsageRecord(
            source="litellm", attempt_id=rid,
            logical_request_id=rid if session_scoped else clean_id(md.get(CK_REQUEST_ID)) or rid,
            model=model if isinstance(model, str) and model else None,
            input_tokens=strict_int(row.get("prompt_tokens"), required=True),
            output_tokens=strict_int(row.get("completion_tokens"), required=True),
            total_tokens=strict_int(row.get("total_tokens"), required=True),
            cost_usd=strict_cost(row.get("spend")),
            started_at=parse_ts(row.get("startTime")), ended_at=parse_ts(row.get("endTime")),
            is_test=flag(md.get(CK_IS_TEST)),
        )

    def list_usage(
        self,
        window_start: datetime,
        window_end: datetime,
        cursor: Optional[str] = None,
        *,
        key_id: Optional[str] = None,
    ) -> SourceResult[Any]:
        """Read usage. For scoped views, require the exact stored key ID on every row."""
        def meta(**kw: Any) -> SourceMeta:
            return self._meta(window_start=window_start, window_end=window_end, **kw)

        if cursor is not None and not _PAGE.match(cursor):
            return unavailable(meta(), "bad_cursor")
        if key_id is not None and not _KEY_ID.fullmatch(key_id):
            return unavailable(meta(), "bad_key_id")
        fmt = lambda t: t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731
        page = int(cursor) if cursor else 1
        records: List[UsageRecord] = []
        skipped = pages_read = 0
        next_cursor: Optional[str] = None
        failure: Optional[str] = None

        while pages_read < self._cfg.pages:
            try:
                body = self._get("/spend/logs/v2", start_date=fmt(window_start), end_date=fmt(window_end),
                                 page=page, page_size=self._cfg.size, api_key=key_id)
            except VendorFailure as exc:
                failure = exc.code
                break
            rows = body.get("data") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                failure = "bad_response"
                break
            for row in rows:
                try:
                    if key_id is not None and (not isinstance(row, dict) or row.get("api_key") != key_id):
                        raise RowInvalid("key_scope_unverified")
                    records.append(self._row(row, session_scoped=key_id is not None))
                except RowInvalid:
                    skipped += 1
            pages_read += 1
            total_pages = body.get("total_pages")
            more = page < total_pages if isinstance(total_pages, int) and not isinstance(total_pages, bool) else len(rows) >= self._cfg.size
            if not more:
                next_cursor = None
                break
            page += 1
            next_cursor = str(page)

        if failure:
            if pages_read == 0:
                return unavailable(meta(), failure)
            return partial(records, meta(), f"{failure}_after_page_{pages_read}", next_cursor=str(page))
        ok = meta(last_success_at=self._clock())
        if next_cursor is not None:
            return partial(records, ok, "page_limit", next_cursor=next_cursor)
        if skipped:
            return partial(records, ok, f"skipped_rows:{skipped}")
        return live(records, ok) if records else empty(records, ok)

    # ------------------------------------------------------------------ capabilities

    def capabilities(self) -> CapabilityReport:
        """Read-only probes. Never raises. Health and version say the server is the pinned
        build; they say nothing about guardrail enforcement or trace delivery, which stay
        `unverified` until the end-to-end canary."""
        caps: Dict[str, Capability] = {}

        def put(name: str, state: CapabilityState, reason: Optional[str] = None, version: Optional[str] = None) -> None:
            caps[name] = Capability(name=name, state=state, reason=reason, observed_version=version)

        try:
            body = get_json(self._transport, self._url("/health/readiness"), {}, self._cfg)
        except VendorFailure as exc:
            state, reason = (capability_state_for(exc.status) if exc.status else (CapabilityState.UNAVAILABLE, exc.code))
            put("litellm.health", state, reason)
        else:
            healthy = isinstance(body, dict) and body.get("status") == "healthy"
            put("litellm.health", CapabilityState.AVAILABLE if healthy else CapabilityState.UNAVAILABLE, None if healthy else "not_healthy")

        # The pinned build reports version and callbacks only on the authenticated details route.
        try:
            details = self._get("/health/readiness/details")
        except VendorFailure as exc:
            unread = capability_state_for(exc.status) if exc.status else (CapabilityState.UNAVAILABLE, exc.code)
            put("litellm.version", *unread)
            put("litellm.otel_callback_declared", *unread)
        else:
            version = details.get("litellm_version") if isinstance(details, dict) else None
            if not isinstance(version, str) or not version:
                put("litellm.version", CapabilityState.UNAVAILABLE, "version_not_reported")
            else:
                v = version.lstrip("v")[:40]
                put("litellm.version", CapabilityState.AVAILABLE if v == PINNED_VERSION else CapabilityState.VERSION_MISMATCH,
                    None if v == PINNED_VERSION else "not_pinned_version", v)
            cb = details.get("success_callbacks") if isinstance(details, dict) else None
            declared = any(isinstance(c, str) and "langfuse" in c for c in (cb if isinstance(cb, list) else []))
            # A declared callback is configuration, not evidence of delivery.
            put("litellm.otel_callback_declared", CapabilityState.AVAILABLE if declared else CapabilityState.NOT_CONFIGURED,
                "declared_not_verified" if declared else None)

        try:
            headers = self._headers()
        except VendorFailure as exc:
            for name in ("litellm.keys_api", "litellm.spend_api", "litellm.guardrails_api"):
                put(name, CapabilityState.UNAVAILABLE, exc.code)
        else:
            end = self._clock()
            probes: List[Tuple[str, str]] = [
                ("litellm.keys_api", self._url("/key/list", page=1, size=1)),
                ("litellm.spend_api", self._url("/spend/logs/v2", page=1, page_size=1,
                                                start_date=end.strftime("%Y-%m-%d %H:%M:%S"), end_date=end.strftime("%Y-%m-%d %H:%M:%S"))),
                ("litellm.guardrails_api", self._url("/guardrails/list")),
            ]
            for name, url in probes:
                try:
                    resp = self._transport("GET", url, headers={"Accept": "application/json", **headers},
                                           timeout=self._cfg.timeout_s, max_bytes=self._cfg.max_bytes)
                except TransportError as exc:
                    put(name, CapabilityState.UNAVAILABLE, exc.code)
                    continue
                state, reason = capability_state_for(resp.status)
                put(name, state, reason)

        return CapabilityReport.merge(self._b.id, self._clock(), CapabilityReport(integration_id=self._b.id, probed_at=self._clock(), capabilities=caps))
