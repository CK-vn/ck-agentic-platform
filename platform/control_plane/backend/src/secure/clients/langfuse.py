"""Read-only Langfuse client for v4.79.0 using the project's Basic-auth API keys.

Uses the public REST API only: `/api/public/health`, `/api/public/projects`,
`/api/public/v2/observations` (cursor paginated) and `/api/public/v2/metrics`. The v2
endpoints are the self-hosted v4+ surface; a server older than v4 is reported as
`version_mismatch` and the v1 metrics API is never used as a silent fallback. No admin
session, tRPC route or paid feature is involved.

Request-parameter names for the v2 endpoints follow the published API reference and, like
the response fixtures in the tests, still need confirmation against the live 4.79.0 server
by the canary lane.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

from ..contracts import (
    Capability, CapabilityReport, CapabilityState, IntegrationBinding, SourceMeta, SourceResult,
    empty, live, not_configured, partial, unavailable,
)
from ..telemetry import (
    CK_ATTEMPT_ID, CK_IS_TEST, CK_REQUEST_ID, LITELLM_CALL_ID, RowInvalid, UsageRecord,
    clean_id, flag, parse_ts, strict_cost, strict_int, strict_number,
)
from . import (
    ClientConfig, SecretResolver, Transport, TransportError, VendorFailure, capability_state_for,
    default_transport, get_json, iso_z, load_secret, query, utcnow,
)

PINNED_VERSION = "4.79.0"
MIN_MAJOR = 4
_CURSOR = re.compile(r"^[A-Za-z0-9_=.\-]{1,512}$")
_VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")
_OBS_FIELDS = "core,basic,time,model,usage,metadata"


class MetricsQuery(BaseModel):
    """A Metrics API v2 query. Only the named measures/dimensions are read back."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    view: str = "observations"
    metrics: Tuple[Tuple[str, str], ...]
    dimensions: Tuple[str, ...] = ()
    from_ts: datetime
    to_ts: datetime
    row_limit: int = Field(default=100, ge=1, le=1000)

    @classmethod
    def tokens_by_model(cls, from_ts: datetime, to_ts: datetime, row_limit: int = 100) -> "MetricsQuery":
        return cls(metrics=(("totalTokens", "sum"), ("count", "count")), dimensions=("providedModelName",),
                   from_ts=from_ts, to_ts=to_ts, row_limit=row_limit)

    def keys(self) -> List[str]:
        return [f"{agg}_{measure}" for measure, agg in self.metrics]

    def to_json(self) -> str:
        return json.dumps({
            "view": self.view,
            "metrics": [{"measure": m, "aggregation": a} for m, a in self.metrics],
            "dimensions": [{"field": d} for d in self.dimensions],
            "filters": [],
            "fromTimestamp": iso_z(self.from_ts),
            "toTimestamp": iso_z(self.to_ts),
            "config": {"row_limit": self.row_limit},
        }, separators=(",", ":"))


def _major(version: Any) -> Optional[int]:
    m = _VERSION.match(version) if isinstance(version, str) else None
    return int(m.group(1)) if m else None


class LangfuseClient:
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
        self._version: Optional[str] = None  # observed once per client instance
        self._version_known = False

    @property
    def configured(self) -> bool:
        return self._b.langfuse_endpoint is not None

    # ------------------------------------------------------------------ plumbing

    def _meta(self, **kw: Any) -> SourceMeta:
        return SourceMeta(
            system="langfuse", gateway_id=self._b.gateway_id, project_id=self._b.langfuse_project_id,
            region=self._b.region, fetched_at=self._clock(), complete=True,
            expected_delay_s=self._cfg.expected_delay_s, **kw,
        )

    def _url(self, path: str, **params: Any) -> str:
        q = query(**params)
        return f"{self._b.langfuse_endpoint}{path}" + (f"?{q}" if q else "")

    def _headers(self) -> Dict[str, str]:
        secret = load_secret(self._resolve, self._b.langfuse_secret_arn or "")
        if not isinstance(secret, dict):
            raise VendorFailure("secret_malformed")
        pub, sec = secret.get(self._b.langfuse_public_key_field), secret.get(self._b.langfuse_secret_key_field)
        if not (isinstance(pub, str) and pub and isinstance(sec, str) and sec):
            raise VendorFailure("secret_malformed")
        token = base64.b64encode(f"{pub}:{sec}".encode()).decode()
        return {"Authorization": f"Basic {token}"}

    def _get(self, path: str, **params: Any) -> Any:
        return get_json(self._transport, self._url(path, **params), self._headers(), self._cfg)

    def _observe_version(self) -> Optional[str]:
        """Server version from the unauthenticated health endpoint, once per client.
        None when it cannot be read; the v2 call then reports its own failure."""
        if not self._version_known:
            self._version_known = True
            try:
                body = get_json(self._transport, self._url("/api/public/health"), {}, self._cfg)
                v = body.get("version") if isinstance(body, dict) else None
                self._version = v[:40] if isinstance(v, str) else None
            except VendorFailure:
                self._version = None
        return self._version

    def _guard(self) -> Optional[str]:
        """Reason code when this server cannot serve the v2 APIs, else None."""
        major = _major(self._observe_version())
        return "version_mismatch" if major is not None and major < MIN_MAJOR else None

    def _not_configured(self) -> SourceResult[Any]:
        return not_configured(self._meta(), "langfuse_not_configured")

    # ------------------------------------------------------------------ observations

    @staticmethod
    def _row(o: Any) -> Optional[UsageRecord]:
        if not isinstance(o, dict):
            raise RowInvalid("not_an_object")
        if o.get("type") != "GENERATION":
            return None  # spans/events are not usage
        usage = o.get("usageDetails") if isinstance(o.get("usageDetails"), dict) else {}
        cost = o.get("costDetails") if isinstance(o.get("costDetails"), dict) else {}
        md = o.get("metadata") if isinstance(o.get("metadata"), dict) else {}
        # `usageDetails` may carry provider-specific keys (cached, reasoning, audio...).
        # Only input / output / total are read; nothing else is summed.
        inp, out, total = strict_int(usage.get("input")), strict_int(usage.get("output")), strict_int(usage.get("total"))
        if total is None and inp is not None and out is not None:
            total = inp + out
        attempt = clean_id(md.get(CK_ATTEMPT_ID)) or clean_id(md.get(LITELLM_CALL_ID))
        logical = clean_id(md.get(CK_REQUEST_ID)) or attempt
        model = o.get("model")
        return UsageRecord(
            source="langfuse", attempt_id=attempt, logical_request_id=logical, trace_id=clean_id(o.get("traceId")),
            model=model if isinstance(model, str) and model else None,
            input_tokens=inp, output_tokens=out, total_tokens=total, cost_usd=strict_cost(cost.get("total")),
            started_at=parse_ts(o.get("startTime")), ended_at=parse_ts(o.get("endTime")), is_test=flag(md.get(CK_IS_TEST)),
        )

    def list_observations(self, window_start: datetime, window_end: datetime, cursor: Optional[str] = None) -> SourceResult[Any]:
        if not self.configured:
            return self._not_configured()

        def meta(**kw: Any) -> SourceMeta:
            return self._meta(window_start=window_start, window_end=window_end, **kw)

        if cursor is not None and not _CURSOR.match(cursor):
            return unavailable(meta(), "bad_cursor")
        blocked = self._guard()
        if blocked:
            return unavailable(meta(), blocked)

        records: List[UsageRecord] = []
        skipped = pages_read = 0
        next_cursor, failure = cursor, None
        while pages_read < self._cfg.pages:
            try:
                body = self._get(
                    "/api/public/v2/observations", type="GENERATION", fromStartTime=iso_z(window_start),
                    toStartTime=iso_z(window_end), limit=self._cfg.size, fields=_OBS_FIELDS, cursor=next_cursor,
                )
            except VendorFailure as exc:
                failure = exc.code
                break
            rows = body.get("data") if isinstance(body, dict) else None
            if not isinstance(rows, list):
                failure = "bad_response"
                break
            for o in rows:
                try:
                    rec = self._row(o)
                except RowInvalid:
                    skipped += 1
                    continue
                if rec is not None:
                    records.append(rec)
            pages_read += 1
            m = body.get("meta")
            nxt = m.get("cursor") if isinstance(m, dict) else None
            next_cursor = nxt if isinstance(nxt, str) and _CURSOR.match(nxt) else None
            if next_cursor is None:
                break

        if failure:
            if pages_read == 0:
                return unavailable(meta(), failure)
            return partial(records, meta(), f"{failure}_after_page_{pages_read}", next_cursor=next_cursor)
        ok = meta(last_success_at=self._clock())
        if next_cursor is not None:
            return partial(records, ok, "page_limit", next_cursor=next_cursor)
        if skipped:
            return partial(records, ok, f"skipped_rows:{skipped}")
        return live(records, ok) if records else empty(records, ok)

    # ------------------------------------------------------------------ metrics

    def metrics(self, q: MetricsQuery) -> SourceResult[Any]:
        if not self.configured:
            return self._not_configured()

        def meta(**kw: Any) -> SourceMeta:
            return self._meta(window_start=q.from_ts, window_end=q.to_ts, **kw)

        blocked = self._guard()
        if blocked:
            return unavailable(meta(), blocked)
        try:
            body = self._get("/api/public/v2/metrics", query=q.to_json())
        except VendorFailure as exc:
            return unavailable(meta(), exc.code)
        rows = body.get("data") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return unavailable(meta(), "bad_response")

        parsed: List[Dict[str, Any]] = []
        skipped = 0
        for r in rows:
            try:
                if not isinstance(r, dict):
                    raise RowInvalid("not_an_object")
                item: Dict[str, Any] = {}
                for d in q.dimensions:
                    v = r.get(d)
                    if v is not None and not isinstance(v, str):
                        raise RowInvalid("bad_dimension")
                    item[d] = v
                for k in q.keys():  # requested measures only; extra keys are dropped
                    if k not in r:
                        raise RowInvalid("missing_measure")
                    item[k] = strict_number(r[k])
                parsed.append(item)
            except RowInvalid:
                skipped += 1
        ok = meta(last_success_at=self._clock())
        if len(rows) >= q.row_limit:
            return partial(parsed, ok, "row_limit_reached")
        if skipped:
            return partial(parsed, ok, f"skipped_rows:{skipped}")
        return live(parsed, ok) if parsed else empty(parsed, ok)

    # ------------------------------------------------------------------ capabilities

    def capabilities(self) -> CapabilityReport:
        caps: Dict[str, Capability] = {}

        def put(name: str, state: CapabilityState, reason: Optional[str] = None, version: Optional[str] = None) -> None:
            caps[name] = Capability(name=name, state=state, reason=reason, observed_version=version)

        names = ("langfuse.health", "langfuse.project_auth", "langfuse.metrics_v2", "langfuse.observations_v2")
        if not self.configured:
            for n in names:
                put(n, CapabilityState.NOT_CONFIGURED, "langfuse_not_configured")
            return CapabilityReport.merge(self._b.id, self._clock(), CapabilityReport(integration_id=self._b.id, probed_at=self._clock(), capabilities=caps))

        def probe(name: str, path: str, **params: Any) -> Optional[Any]:
            try:
                headers = self._headers()
            except VendorFailure as exc:
                put(name, CapabilityState.UNAVAILABLE, exc.code)
                return None
            try:
                resp = self._transport("GET", self._url(path, **params), headers={"Accept": "application/json", **headers},
                                       timeout=self._cfg.timeout_s, max_bytes=self._cfg.max_bytes)
            except TransportError as exc:
                put(name, CapabilityState.UNAVAILABLE, exc.code)
                return None
            state, reason = capability_state_for(resp.status)
            put(name, state, reason)
            if state is not CapabilityState.AVAILABLE or resp.truncated:
                return None
            try:
                return json.loads(resp.body)
            except ValueError:
                put(name, CapabilityState.UNAVAILABLE, "bad_response")
                return None

        version = self._observe_version()
        major = _major(version)
        if version is None:
            put("langfuse.health", CapabilityState.UNAVAILABLE, "health_unreadable")
        elif major is not None and major < MIN_MAJOR:
            put("langfuse.health", CapabilityState.VERSION_MISMATCH, "not_v4", version)
        else:
            put("langfuse.health", CapabilityState.AVAILABLE, None if version.lstrip("v") == PINNED_VERSION else "version_not_pinned", version)

        projects = probe("langfuse.project_auth", "/api/public/projects")
        if projects is not None:
            data = projects.get("data") if isinstance(projects, dict) else None
            ids = {p.get("id") for p in data if isinstance(p, dict)} if isinstance(data, list) else set()
            if self._b.langfuse_project_id in ids:
                put("langfuse.project_auth", CapabilityState.AVAILABLE)
            else:
                put("langfuse.project_auth", CapabilityState.SCOPE_MISMATCH, "project_id_mismatch")

        if self._guard():
            for n in ("langfuse.metrics_v2", "langfuse.observations_v2"):
                put(n, CapabilityState.VERSION_MISMATCH, "not_v4", version)
        else:
            now = self._clock()
            probe("langfuse.metrics_v2", "/api/public/v2/metrics", query=MetricsQuery(
                metrics=(("count", "count"),), from_ts=now, to_ts=now, row_limit=1).to_json())
            probe("langfuse.observations_v2", "/api/public/v2/observations", limit=1)

        return CapabilityReport.merge(self._b.id, self._clock(), CapabilityReport(integration_id=self._b.id, probed_at=self._clock(), capabilities=caps))


def fetch_project_id(
    endpoint: str,
    secret_arn: str,
    *,
    resolve_secret: SecretResolver,
    transport: Optional[Transport] = None,
    public_key_field: str = "langfuse_public_key",
    secret_key_field: str = "langfuse_secret_key",
    config: Optional[ClientConfig] = None,
) -> Optional[str]:
    """The project id the given API key belongs to, or None when it is not exactly one.

    Project API keys are scoped to one project, so `/api/public/projects` returns that
    project. Anything else (several rows, an error, a malformed secret) is not guessed."""
    secret = load_secret(resolve_secret, secret_arn)
    pub, sec = (secret.get(public_key_field), secret.get(secret_key_field)) if isinstance(secret, dict) else (None, None)
    if not (isinstance(pub, str) and pub and isinstance(sec, str) and sec):
        return None
    token = base64.b64encode(f"{pub}:{sec}".encode()).decode()
    try:
        body = get_json(transport or default_transport, f"{endpoint}/api/public/projects", {"Authorization": f"Basic {token}"}, config or ClientConfig())
    except VendorFailure:
        return None
    data = body.get("data") if isinstance(body, dict) else None
    if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict):
        return clean_id(data[0].get("id"))
    return None
