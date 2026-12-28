"""Shared builders for the Secure integration tests.

Everything here is synthetic. Accounts, hosts and secret names are placeholders
(RFC 2606 hosts, account 111111111111) and no value is a real credential. The vendor
payload shapes in `test_secure_vendor_contracts.py` are authored from the documented
LiteLLM v1.106.6 / Langfuse v4.79.0 API shapes; they are contract fixtures, not captures
from a live gateway.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

from secure.clients import HttpResponse
from secure.contracts import IntegrationBinding
from secure.registry import StoreError, _binding_storage_fields

ACCOUNT = "111111111111"
NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def make_binding(
    gateway_id: str = "gw-alpha",
    region: str = "us-east-1",
    *,
    langfuse: bool = True,
    host: Optional[str] = None,
    **overrides: Any,
) -> IntegrationBinding:
    """A valid binding whose every reference is derived from `gateway_id` and `region`."""
    host = host or f"{gateway_id}.gateway.example.com"
    fields: Dict[str, Any] = dict(
        gateway_id=gateway_id,
        gateway_endpoint=f"https://{host}",
        region=region,
        cluster_arn=f"arn:aws:ecs:{region}:{ACCOUNT}:cluster/{gateway_id}-cluster",
        service_arn=f"arn:aws:ecs:{region}:{ACCOUNT}:service/{gateway_id}-cluster/{gateway_id}-svc",
        config_parameter_arn=f"arn:aws:ssm:{region}:{ACCOUNT}:parameter/{gateway_id}/config.yaml",
        master_secret_arn=f"arn:aws:secretsmanager:{region}:{ACCOUNT}:secret:{gateway_id}-master-AbCdEf",
    )
    if langfuse:
        fields.update(
            langfuse_endpoint="https://langfuse.example.com",
            langfuse_project_id=f"proj-{gateway_id}",
            langfuse_secret_arn=f"arn:aws:secretsmanager:{region}:{ACCOUNT}:secret:{gateway_id}-langfuse-GhIjKl",
        )
    fields.update(overrides)
    return IntegrationBinding.create(**fields)


class FakeTransport:
    """Scripted transport. `routes` maps a URL path to a response, a list of responses
    consumed in order, or an exception to raise. Every call is recorded."""

    def __init__(self, routes: Dict[str, Any]):
        self.routes = {k: (list(v) if isinstance(v, list) else v) for k, v in routes.items()}
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, method, url, *, headers, timeout, max_bytes):
        from urllib.parse import urlsplit

        path = urlsplit(url).path
        self.calls.append({"method": method, "url": url, "path": path, "headers": dict(headers), "timeout": timeout})
        if path not in self.routes:
            return HttpResponse(status=404, body=b"{}")
        item = self.routes[path]
        if isinstance(item, list):
            item = item.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def json_response(payload: Any, status: int = 200, *, truncated: bool = False) -> HttpResponse:
    import json

    return HttpResponse(status=status, body=json.dumps(payload).encode(), truncated=truncated)


def secrets_for(binding: IntegrationBinding, master: str = "sk-test-master", pub: str = "pk-lf-test", sec: str = "sk-lf-test"):
    """A resolver that serves only this binding's two secrets and records every request."""
    import json

    requested: List[str] = []

    def resolve(arn: str) -> str:
        requested.append(arn)
        if arn == binding.master_secret_arn:
            return json.dumps({"master_key": master})
        if arn == binding.langfuse_secret_arn:
            return json.dumps({"langfuse_public_key": pub, "langfuse_secret_key": sec})
        raise AssertionError(f"unexpected secret requested for another binding: {arn}")

    resolve.requested = requested  # type: ignore[attr-defined]
    return resolve


class FakeStore:
    """In-memory store. Mutation is only possible through put(); reads never write."""

    def __init__(self, *bindings: IntegrationBinding, fail: Optional[StoreError] = None, raw: Optional[List[dict]] = None):
        self.items: Dict[str, dict] = {b.id: {"id": b.id, **_binding_storage_fields(b)} for b in bindings}
        for r in raw or []:
            self.items[r["id"]] = r
        self.fail, self.puts, self.reads, self.race = fail, [], 0, None
        self.put_script: List[Dict[str, Any]] = []  # per-put fault injection: {commit, error, reads_fail}
        self.put_calls: List[str] = []
        self.late_commits: Dict[str, IntegrationBinding] = {}

    def read_page(self, *, after: Optional[str], limit: int) -> List[Mapping[str, Any]]:
        self.reads += 1
        if self.fail:
            raise self.fail
        ids = sorted(i for i in self.items if after is None or i > after)  # honours the sorted-by-id contract
        return [self.items[i] for i in ids[:limit]]

    def get(self, integration_id: str):
        if self.fail:
            raise self.fail
        result = self.items.get(integration_id)
        late = self.late_commits.pop(integration_id, None)
        if late is not None:  # the timed-out write lands just AFTER this read observed the old state
            self.items[integration_id] = {"id": integration_id, **_binding_storage_fields(late)}
            self.puts.append(integration_id)
        return result

    def put(self, binding: IntegrationBinding) -> None:
        """Mirrors DynamoIntegrationStore.put: conditional on binding_version. `race`, when set,
        runs once just before the write to simulate a concurrent writer."""
        self.put_calls.append(binding.id)
        if self.race:
            hook, self.race = self.race, None
            hook()
        step = self.put_script.pop(0) if self.put_script else None
        if step and not step.get("commit"):
            if step.get("late_commit"):
                self.late_commits[binding.id] = binding
            if step.get("reads_fail"):
                self.fail = StoreError("store_unreachable")
            raise step["error"]
        current = self.items.get(binding.id)
        if binding.binding_version == 1:
            ok = current is None
        else:
            ok = current is not None and IntegrationBinding.model_validate_json(current["binding_json"]).binding_version == binding.binding_version - 1
        if not ok:
            raise StoreError("store_conflict")
        self.puts.append(binding.id)
        self.items[binding.id] = {"id": binding.id, **_binding_storage_fields(binding)}
        if step:  # committed, then the caller still sees an error (timeout after commit)
            if step.get("reads_fail"):
                self.fail = StoreError("store_unreachable")
            raise step["error"]
